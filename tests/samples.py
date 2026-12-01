import hashlib
import io
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

STAMP = "2026-12-01T00:00:00Z"
ORIGINS = {"fileMirrors": [], "mediaOrigins": []}


def core_module():
    def section(number, payload):
        return bytes((number, len(payload))) + payload

    exports = [b"horizon_layout", b"horizon_in", b"horizon_hook"]
    export_section = bytes((len(exports),)) + b"".join(
        bytes((len(name),)) + name + bytes((0, number)) for number, name in enumerate(exports)
    )
    return (b"\0asm\x01\0\0\0" + section(0, b"\x08dylink.0\x01\x04\0\0\0\0")
            + section(1, b"\x01\x60\0\0") + section(3, b"\x03\0\0\0")
            + section(7, export_section) + section(10, b"\x03\x02\0\x0b\x02\0\x0b\x02\0\x0b"))


def archive(path, *, module=None, checksum=None, extra=(), manifest_tail="", streaming=False, with_source=True):
    if module is None:
        module = core_module()
    sha512 = checksum or hashlib.sha512(module).hexdigest()
    manifest = f'''id = "sample_mod"
name = "Unit test input"
version = "1.0.0"
api = "0.2"
side = "client"
license = "MIT"
capabilities = ["registries"]

[wasm]
sha512 = "{sha512}"
toolchain = "test-toolchain"
{manifest_tail}
'''
    class StreamingBuffer(io.BytesIO):
        def seek(self, *_args):
            raise io.UnsupportedOperation()

    target = StreamingBuffer() if streaming else io.BytesIO()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("horizon-mod.toml", manifest)
        package.writestr("mod.wasm", module)
        if with_source:
            package.writestr("Cargo.toml", '[package]\nname = "synthetic-input"\nversion = "1.0.0"\n')
            package.writestr("src/lib.rs", "// synthetic input for static archive validation\n")
        for info, data in extra:
            package.writestr(info, data)
    path.write_bytes(target.getvalue())
    return path


def version(project_id="sample", value="1.0.0"):
    filename = f"{project_id}-{value}.hmod"
    return {
        "version": value, "gameVersions": ["26.3"], "apiVersion": "0.2", "platforms": ["ios"],
        "wasm": {"sha512": hashlib.sha512(core_module()).hexdigest(), "side": "client", "toolchain": "test-toolchain"},
        "capabilities": ["registries"], "dependencies": [], "conflicts": [], "channel": "stable",
        "changelog": "", "publishedAt": STAMP,
        "file": {"id": f"{project_id}-{value.replace('.', '-').replace('+', '-')}", "name": filename, "size": 150,
                 "sha256": "a" * 64, "url": f"https://github.com/example/{project_id}/releases/download/v{value}/{filename}", "mirrors": []},
    }


def project(project_id="sample", internal="sample_mod"):
    return {
        "id": project_id, "internalId": internal, "name": "测试包", "summary": "Unit test input", "description": "",
        "type": "mod", "authors": [{"name": "Unit tester"}], "maintainers": [{"name": "Unit tester", "githubId": "123"}],
        "categories": [], "tags": [], "license": "MIT", "screenshots": [], "status": "published",
        "createdAt": STAMP, "updatedAt": STAMP, "versions": [version(project_id)],
    }


def revocations(*rows):
    return {"schemaVersion": 1, "revocations": list(rows)}
