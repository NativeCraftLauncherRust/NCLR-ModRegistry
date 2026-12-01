import hashlib
import re
import stat
import struct
import tempfile
import tomllib
import zipfile
import zlib
from pathlib import Path

from .common import (MAX_PACKAGE_SIZE, WINDOWS_DEVICE, RegistryError, require, semver_queries,
                     strict_json, validator_command)
from .downloads import detect_image

MANIFEST = "horizon-mod.toml"
WASM = "mod.wasm"
MAX_WASM = 64 << 20
MAX_TOTAL = 160 << 20
MAX_ENTRIES = 8192
MAX_RATIO = 256
MAX_MANIFEST = 256 << 10
CHUNK = 64 << 10
SPECIAL_LIMITS = {MANIFEST: MAX_MANIFEST, WASM: MAX_WASM, "icon.png": 256 << 10,
                  "uses.json": 4 << 20, "layouts.json": 1 << 20}
PATH_PART = re.compile(r"[A-Za-z0-9._ +()@\-]+")
CONTENT_PART = re.compile(r"[a-z0-9_.-]+")
NAMESPACE = re.compile(r"[a-z0-9_.-]{1,64}")
INTERNAL_ID = re.compile(r"[a-z0-9_]{1,64}")
SHA512 = re.compile(r"[0-9a-f]{128}")
SIDES = {"client", "server", "both"}
API_VERSION = "0.2"
MANIFEST_FIELDS = frozenset({"id", "name", "version", "description", "authors", "license", "license_url",
                             "credits", "homepage", "issues", "api", "side", "capabilities", "namespaces",
                             "dependencies", "incompatible", "discouraged", "load_before", "wasm",
                             "wasm_memory_mib", "properties"})
UNPACKAGED_PATHS = {".git", "target", ".horizon", "native", "rust", "horizon-native.json", "horizon-mixin.toml"}
EXEC_SUFFIXES = {"wasm", "exe", "dll", "so", "dylib", "class", "jar", "com", "bat", "cmd", "ps1"}
EXEC_MAGICS = {b"\0asm", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
               b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}


def internal_id(value):
    return isinstance(value, str) and INTERNAL_ID.fullmatch(value) and not WINDOWS_DEVICE.fullmatch(value)


def source_path(name):
    return (name in {"Cargo.toml", "Cargo.lock", "build.rs"}
            or (name.startswith("src/") and name.endswith((".rs", ".toml")))
            or ("/" not in name and name.startswith(("README", "LICENSE", "LICENCE", "COPYING", "NOTICE"))))


def central_directory(file, size):
    # Read the ZIP32 footer and cap its declared record count before ZipFile allocates its directory.
    file.seek(max(0, size - 65557))
    trailer = file.read()
    offset = trailer.rfind(b"PK\x05\x06")
    require(offset >= 0 and len(trailer) - offset >= 22, "missing ZIP central directory footer")
    _, disk, first_disk, disk_count, count, directory_size, start, comment = struct.unpack_from("<4s4H2IH", trailer, offset)
    require(disk == first_disk == 0 and disk_count == count and 0 < count <= MAX_ENTRIES,
            "unsupported multi-disk/ZIP64 archive or too many entries")
    require(offset + 22 + comment == len(trailer) and start + directory_size == size - len(trailer) + offset,
            "invalid ZIP directory offsets or trailing bytes")
    require(46 * count <= directory_size <= 4 << 20, "invalid ZIP directory size")
    # Cross-check the real count before passing the central directory to the standard ZIP reader.
    end = start + directory_size
    file.seek(start)
    for _ in range(count):
        header = file.read(46)
        require(len(header) == 46 and header.startswith(b"PK\x01\x02"), "invalid ZIP directory record")
        filename, extra, note, disk_number = struct.unpack_from("<4H", header, 28)
        require(disk_number == 0 and 0 < filename <= 240 and extra <= 1024 and note <= 1024,
                "ZIP directory entry exceeds name or metadata limits")
        require(file.seek(filename + extra + note, 1) <= end, "ZIP directory record exceeds directory bounds")
    require(file.tell() == end, "ZIP directory record count mismatch")
    return start, count


def safe_extra_fields(data):
    allowed = {0x000A, 0x5455, 0x7875}  # Timestamp and POSIX ownership fields only.
    while data:
        require(len(data) >= 4, "truncated ZIP extra field")
        kind, size = struct.unpack_from("<HH", data)
        require(kind in allowed and size + 4 <= len(data), "unsupported ZIP extra field")
        data = data[size + 4:]


def local_record(file, entry, next_offset):
    file.seek(entry.header_offset)
    header = file.read(30)
    require(len(header) == 30 and header.startswith(b"PK\x03\x04"), "invalid ZIP local record")
    _, _, flags, compression, _, _, crc, compressed, size, name_len, extra_len = struct.unpack("<4s5H3I2H", header)
    require(flags == entry.flag_bits and compression == entry.compress_type and name_len <= 240 and extra_len <= 1024,
            "ZIP local headers differ from central directory")
    encoded_name = entry.orig_filename.encode("utf-8" if flags & 0x800 else "cp437")
    require(file.read(name_len) == encoded_name, "ZIP local filename differs from central directory")
    safe_extra_fields(file.read(extra_len))
    data_start = file.tell()
    data_end = data_start + entry.compress_size
    require(data_end <= next_offset, "overlapping ZIP entries")
    expected = (entry.CRC, entry.compress_size, entry.file_size)
    if flags & 8:
        require((crc, compressed, size) in ((0, 0, 0), expected), "ZIP data-descriptor header mismatch")
        file.seek(data_end)
        descriptor_size = next_offset - data_end
        require(descriptor_size in (12, 16), "invalid ZIP data descriptor size")
        descriptor = file.read(descriptor_size)
        if descriptor_size == 16:
            require(descriptor[:4] == b"PK\x07\x08", "invalid ZIP data descriptor signature")
            descriptor = descriptor[4:]
        require(struct.unpack("<3I", descriptor) == expected, "ZIP data descriptor differs from central directory")
    else:
        require(data_end == next_offset and (crc, compressed, size) == expected, "ZIP record size or CRC mismatch")
    return data_start


def check_paths(entries):
    paths = {}
    records = set()
    files = set()
    total = source_total = source_count = 0
    for entry in entries:
        name = entry.orig_filename
        directory = entry.is_dir()
        plain = name[:-1] if directory else name
        parts = plain.split("/")
        require(len(parts) <= 32 and all(PATH_PART.fullmatch(part) and part not in (".", "..")
                    and not part.endswith((".", " ")) and not WINDOWS_DEVICE.fullmatch(part)
                    and part.lower() not in UNPACKAGED_PATHS for part in parts), f"unsafe package path {name!r}")
        require(plain not in records, f"duplicate package path {name!r}")
        records.add(plain)
        for index in range(1, len(parts) + 1):
            part_path = "/".join(parts[:index])
            path_info = (part_path, directory or index < len(parts))
            require(paths.setdefault(part_path.lower(), path_info) == path_info,
                    f"case collision or file/directory collision at {name!r}")
        mode = entry.external_attr >> 16
        expected_type = stat.S_IFDIR if directory else stat.S_IFREG
        require(stat.S_IFMT(mode) in (0, expected_type) and (directory or not mode & 0o7111),
                f"unsupported file type or executable permissions at {name!r}")
        require(not entry.external_attr & 0x0400, f"unsupported reparse-point attribute at {name!r}")
        allowed_flags = 0x808 | (6 if entry.compress_type == zipfile.ZIP_DEFLATED else 0)
        require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and not entry.flag_bits & ~allowed_flags, "unsupported ZIP compression or flags")
        require(entry.file_size <= max(CHUNK, entry.compress_size * MAX_RATIO), "ZIP expansion ratio exceeds limit")
        safe_extra_fields(entry.extra)
        if directory:
            require(entry.file_size == 0, "ZIP directory contains data")
            require(parts[0] in {"assets", "data", "src"}, f"unsupported directory {name!r}")
            continue
        files.add(name)
        total += entry.file_size
        require(total <= MAX_TOTAL and entry.file_size <= SPECIAL_LIMITS.get(name, 16 << 20),
                f"ZIP expanded size limit exceeded at {name!r}")
        if source_path(name):
            source_count += 1
            source_total += entry.file_size
            require(source_count <= 511 and source_total <= 64 << 20, "source bundle exceeds size limits")
        elif parts[0] in {"assets", "data"}:
            require(len(parts) >= 3 and all(CONTENT_PART.fullmatch(part) for part in parts), f"invalid resource path {name!r}")
        else:
            require(name in SPECIAL_LIMITS, f"unexpected package member {name!r}")
        require(name == WASM or name.rpartition(".")[2].lower() not in EXEC_SUFFIXES,
                f"unexpected executable member {name!r}")
    require({MANIFEST, WASM} <= files, "package requires root horizon-mod.toml and mod.wasm")
    return files


def stream_member(file, entry, start, collect):
    file.seek(start)
    compressed = entry.compress_size
    inflated = 0
    crc = 0
    header = b""

    def consume(chunk):
        nonlocal inflated, crc, header
        inflated += len(chunk)
        require(inflated <= entry.file_size, "ZIP member expands beyond its declared size")
        crc = zlib.crc32(chunk, crc)
        if len(header) < 12:
            header += chunk[:12 - len(header)]
        if collect:
            collect(chunk)

    decoder = zlib.decompressobj(-zlib.MAX_WBITS) if entry.compress_type == zipfile.ZIP_DEFLATED else None
    while compressed:
        chunk = file.read(min(CHUNK, compressed))
        require(chunk, "truncated ZIP member")
        compressed -= len(chunk)
        if decoder is None:
            consume(chunk)
            continue
        while True:
            limit = min(CHUNK, entry.file_size - inflated + 1)
            unpacked = decoder.decompress(chunk, limit)
            consume(unpacked)
            require(not decoder.unused_data and not (decoder.eof and compressed), "trailing compressed member data")
            chunk = decoder.unconsumed_tail
            if not chunk and (len(unpacked) < limit or decoder.eof):
                break
    require((decoder is None or decoder.eof) and inflated == entry.file_size and crc == entry.CRC,
            f"ZIP member size, stream or checksum is invalid at {entry.filename!r}")
    return header


def check_header(name, header):
    if name == WASM:
        require(header[:8] == b"\0asm\x01\0\0\0", "mod.wasm is not a core WASM v1 module")
    else:
        require(header[:4] not in EXEC_MAGICS and not header.startswith(b"MZ")
                and (not header.startswith(b"#!") or header.startswith(b"#![")),
                f"unexpected executable contents at {name!r}")
    if name == "icon.png":
        require(detect_image(header) == "image/png", "icon.png has the wrong format")


def manifest_text_field(table, key, limit, *, required=False):
    if required or key in table:
        value = table.get(key)
        require(isinstance(value, str) and len(value) <= limit and (value.strip() or not required),
                f"invalid manifest field {key}")


def manifest_rules(table, key, kind):
    rows = table.get(key, {})
    require(isinstance(rows, dict) and len(rows) <= 64, f"invalid [{key}] table")
    result = []
    for target, rule in sorted(rows.items()):
        require(internal_id(target) and target != table["id"], f"invalid [{key}] mod ID")
        if isinstance(rule, str):
            rule = {"version": rule}
        allowed = {"version", "side", "reason", "url"} | ({"optional", "order"} if key == "dependencies" else set())
        require(isinstance(rule, dict) and rule.keys() <= allowed, f"invalid [{key}] rule")
        if key == "dependencies":
            require(type(rule.get("optional", False)) is bool and rule.get("order", "after") in ("after", "before", "none"),
                    "invalid manifest dependency options")
            manifest_text_field(rule, "version", 128, required=True)
        version = rule.get("version", "*")
        side = rule.get("side", "both")
        require(isinstance(version, str) and 1 <= len(version) <= 128 and side in ("client", "both", "server"),
                f"invalid [{key}] requirement or side")
        manifest_text_field(rule, "reason", 512)
        manifest_text_field(rule, "url", 2048)
        require("reason" not in rule or len(rule["reason"].encode()) <= 512, "manifest rule reason exceeds byte limit")
        require("url" not in rule or rule["url"].startswith("https://"), "manifest rule URL must use HTTPS")
        result.append({"internalId": target, "version": version, "side": side,
                       "kind": "optional" if rule.get("optional") else kind})
    return result


def parse_manifest(raw, validator):
    manifest = tomllib.loads(raw.decode("utf-8"))
    require(manifest.keys() <= MANIFEST_FIELDS, "unsupported manifest fields for Registry v1")
    require(internal_id(manifest.get("id")) and manifest["id"] not in {"std", "minecraft", "c", "horizon"},
            "invalid or reserved Horizon internal ID")
    for key, limit in {"name": 120, "version": 96, "api": 16}.items():
        manifest_text_field(manifest, key, limit, required=True)
    for key, limit in {"description": 24000, "license": 200, "license_url": 2048,
                       "credits": 4000, "homepage": 2048, "issues": 2048}.items():
        manifest_text_field(manifest, key, limit)
    for key in ("license_url", "homepage", "issues"):
        if key in manifest:
            require(manifest[key].startswith(("http://", "https://")), f"manifest {key} must use HTTP or HTTPS")
    require(manifest.get("api") == API_VERSION, f"Registry v1 supports Horizon API {API_VERSION}")
    side = manifest.get("side", "client")
    require(side in ("client", "server", "both"), "invalid Horizon package side")
    caps = manifest.get("capabilities")
    require(caps == ["registries"], "Horizon API 0.2 requires capabilities = [registries]")
    authors = manifest.get("authors", [])
    require(isinstance(authors, list) and len(authors) <= 32
            and all(isinstance(author, str) and 1 <= len(author) <= 120 for author in authors), "invalid manifest authors")
    for key in ("namespaces", "load_before"):
        values = manifest.get(key, [])
        validate = (lambda value: isinstance(value, str) and NAMESPACE.fullmatch(value)) if key == "namespaces" else internal_id
        require(isinstance(values, list) and len(values) <= 64 and all(validate(value) for value in values)
                and len(set(values)) == len(values), f"invalid manifest {key}")
    require(not set(manifest.get("namespaces", [])) & {manifest["id"], "minecraft", "c", "horizon"},
            "invalid or reserved manifest resource namespace")
    wasm = manifest.get("wasm")
    require(isinstance(wasm, dict) and wasm.keys() <= {"sha512", "toolchain", "linked", "built_with"}, "invalid [wasm] table")
    for key, limit, required in (("sha512", 128, True), ("toolchain", 240, True), ("built_with", 200, False)):
        manifest_text_field(wasm, key, limit, required=required or key in wasm)
    require(SHA512.fullmatch(wasm["sha512"]), "invalid WASM SHA-512")
    result = {"sha512": wasm["sha512"], "toolchain": wasm["toolchain"], "side": side}
    if "built_with" in wasm:
        result["builtWith"] = wasm["built_with"]
    linked = wasm.get("linked", {})
    require(isinstance(linked, dict) and len(linked) <= 64 and all(internal_id(key) and isinstance(value, str)
            and SHA512.fullmatch(value) for key, value in linked.items()), "invalid [wasm.linked] table")
    if linked:
        result["linked"] = linked
    if "wasm_memory_mib" in manifest:
        memory = manifest["wasm_memory_mib"]
        require(type(memory) is int and 1 <= memory <= 4096, "invalid manifest wasm_memory_mib")
        result["memoryMiB"] = memory
    properties = manifest.get("properties", {})
    require(isinstance(properties, dict) and len(properties) <= 64 and all(type(value) in (bool, int, float, str)
            for value in properties.values()), "invalid public manifest properties")
    require(sum(len(key.encode()) + (len(value.encode()) if isinstance(value, str) else 8)
                for key, value in properties.items()) <= 8 << 10, "manifest properties exceed byte limit")
    dependencies = manifest_rules(manifest, "dependencies", "required")
    conflicts = manifest_rules(manifest, "incompatible", "incompatible") + manifest_rules(manifest, "discouraged", "discouraged")
    semver_queries(validator, [{"requirement": "*", "versions": [manifest["version"]]}] + [
        {"requirement": rule["version"], "versions": []} for rule in dependencies + conflicts
    ])
    return manifest, result, dependencies, conflicts


def check_resource_names(files, manifest):
    owned = {manifest["id"], *manifest.get("namespaces", [])}
    for name in files:
        if not name.startswith(("assets/", "data/")):
            continue
        top, namespace, path = name.split("/", 2)
        shared_tag = top == "data" and namespace in {"minecraft", "c"} and path.startswith("tags/")
        shared_atlas = top == "assets" and namespace == "minecraft" and path.startswith("atlases/")
        require(namespace in owned or shared_tag or shared_atlas, f"unclaimed resource namespace in {name!r}")


def check_package_metadata(files, entries, selected, wasm, validator):
    source_expected = "builtWith" not in wasm
    cargo = "Cargo.toml" in files
    source = any(entry.filename.startswith("src/") for entry in entries)
    require(cargo == source == source_expected, "Horizon requires matching Cargo.toml and src/ for a source-built mod")
    if "icon.png" in files:
        validator_command(validator, "png", data=bytes(selected["icon.png"]))
    if "layouts.json" in files:
        layouts = strict_json(selected["layouts.json"], "layouts.json")
        require(isinstance(layouts, dict) and all(isinstance(types, dict) and all(
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{16}", value) for value in types.values())
            for types in layouts.values()), "invalid Horizon layout fingerprints")
    if "uses.json" in files:
        uses = strict_json(selected["uses.json"], "uses.json")
        require(isinstance(uses, dict) and set(uses) == {"schema", "made_for", "entries"}
                and type(uses["schema"]) is int and uses["schema"] == 1 and isinstance(uses["made_for"], str)
                and isinstance(uses["entries"], list), "invalid Horizon uses metadata")
        ids = set()
        for entry in uses["entries"]:
            require(isinstance(entry, dict) and isinstance(entry.get("id"), str) and isinstance(entry.get("hash"), str)
                    and entry["id"] not in ids, "invalid or repeated Horizon uses entry")
            ids.add(entry["id"])


def inspect_package(path, validator):
    require(path.is_file() and not path.is_symlink(), "package must be a regular file")
    try:
        with path.open("rb") as file, tempfile.TemporaryDirectory(prefix="nclr-wasm-") as directory:
            size = file.seek(0, 2)
            require(22 <= size <= MAX_PACKAGE_SIZE, "package archive exceeds size limits")
            central_start, count = central_directory(file, size)
            with zipfile.ZipFile(file) as archive:
                entries = sorted(archive.infolist(), key=lambda item: item.header_offset)
            require(len(entries) == count and entries[0].header_offset == 0, "invalid ZIP directory or archive prefix")
            files = check_paths(entries)
            selected = {name: bytearray() for name in (MANIFEST, "icon.png", "layouts.json", "uses.json")}
            wasm_path = Path(directory) / WASM
            with wasm_path.open("xb") as wasm_file:
                writers = {name: data.extend for name, data in selected.items()} | {WASM: wasm_file.write}
                for index, entry in enumerate(entries):
                    next_offset = entries[index + 1].header_offset if index + 1 < len(entries) else central_start
                    offset = local_record(file, entry, next_offset)
                    header = stream_member(file, entry, offset, writers.get(entry.filename))
                    if not entry.is_dir():
                        check_header(entry.filename, header)
            manifest, wasm, dependencies, conflicts = parse_manifest(bytes(selected[MANIFEST]), validator)
            check_resource_names(files, manifest)
            check_package_metadata(files, entries, selected, wasm, validator)
            with wasm_path.open("rb") as module:
                require(hashlib.file_digest(module, "sha512").hexdigest() == wasm["sha512"],
                        "mod.wasm does not match manifest SHA-512")
            validator_command(validator, "wasm", str(wasm_path), timeout=45)
            file.seek(0)
            digest = hashlib.file_digest(file, "sha256").hexdigest()
    except (OSError, zipfile.BadZipFile, UnicodeError, tomllib.TOMLDecodeError, zlib.error, RecursionError) as error:
        raise RegistryError(f"invalid .hmod container or manifest ({type(error).__name__})") from error
    return {"internalId": manifest["id"], "name": manifest["name"], "version": manifest["version"],
            "authors": manifest.get("authors", []), "description": manifest.get("description", ""),
            "license": manifest.get("license", ""), "apiVersion": manifest["api"],
            "capabilities": manifest["capabilities"], "wasm": wasm, "dependencies": dependencies,
            "conflicts": conflicts, "file": {"size": size, "sha256": digest}}
