import base64
import binascii
import fcntl
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import zstandard as zstd
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .common import (MAX_ROOT, MAX_SAFE_INTEGER, MAX_SNAPSHOT_FILE, RegistryError, canonical_json,
                     read_bounded, require, sha256, strict_json, timestamp_key, validate_schema)


@dataclass(frozen=True)
class Snapshot:
    payload: dict
    payload_sha256: str
    catalog: dict
    revocations: dict


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_b64url(value):
    require(isinstance(value, str) and value.isascii(), "expected base64url text")
    try:
        result = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as error:
        raise RegistryError("invalid base64url") from error
    require(b64url(result) == value, "base64url must be unpadded and canonical")
    return result


def load_public_key(value):
    data = decode_b64url(value)
    require(len(data) == 32, "public key must be raw 32-byte Ed25519, encoded as base64url")
    return Ed25519PublicKey.from_public_bytes(data)


def load_private_key(value):
    data = decode_b64url(value)
    require(len(data) == 32, "signing key must be a raw 32-byte Ed25519 seed encoded as base64url")
    return Ed25519PrivateKey.from_private_bytes(data)


def check_payload_paths(payload):
    prefix = f"snapshots/{payload['revision']}/"
    for key, filename in (("catalog", "catalog.json.zst"), ("catalogJson", "catalog.json"),
                          ("revocations", "revocations.json")):
        require(payload[key]["path"] == prefix + filename, f"unexpected {key} path")
    for project_id, descriptor in payload["mods"].items():
        require(descriptor["path"] == prefix + f"mods/{project_id}.json.zst", "unexpected project descriptor path")
    timestamp_key(payload["generatedAt"])


def verify_root(root, public_key, *, accepted=None):
    require(len(root) <= MAX_ROOT, "root exceeds byte limit")
    envelope = strict_json(root, "root envelope")
    validate_schema("root", envelope, "root envelope")
    raw = decode_b64url(envelope["payload"])
    signature = decode_b64url(envelope["signature"])
    require(len(signature) == 64, "invalid Ed25519 signature length")
    try:
        public_key.verify(signature, raw)
    except InvalidSignature as error:
        raise RegistryError("invalid Registry signature") from error
    payload = strict_json(raw, "signed payload")
    validate_schema("root-payload", payload, "signed payload")
    check_payload_paths(payload)
    digest = sha256(raw)
    if accepted is not None:
        revision, last_digest = accepted
        require(payload["revision"] >= revision, "signed revision rollback")
        require(payload["revision"] != revision or digest == last_digest, "different payload at an accepted revision")
    return payload, digest


def compress(raw):
    return zstd.ZstdCompressor(level=12, threads=0, write_checksum=True,
                               write_content_size=True, write_dict_id=False).compress(raw)


def decompress(data):
    try:
        frame = zstd.get_frame_parameters(data)
        require(0 < frame.content_size <= MAX_SNAPSHOT_FILE and frame.window_size <= MAX_SNAPSHOT_FILE
                and frame.dict_id == 0, "Zstandard frame exceeds snapshot limits")
        return zstd.ZstdDecompressor().decompress(data, max_output_size=frame.content_size, allow_extra_data=False)
    except zstd.ZstdError as error:
        raise RegistryError("invalid Zstandard snapshot frame") from error


def build_index(catalog, revocations, generated_at, private_key):
    validate_schema("catalog", catalog, "catalog")
    validate_schema("revocations", revocations, "revocations")
    timestamp_key(generated_at)
    revision = catalog["revision"]
    prefix = f"snapshots/{revision}/"
    files = {}

    def add(filename, data):
        path = prefix + filename
        require(0 < len(data) <= MAX_SNAPSHOT_FILE, f"{path}: snapshot object exceeds byte limit")
        files[path] = data
        return {"path": path, "sha256": sha256(data), "size": len(data)}

    catalog_bytes = canonical_json(catalog)
    catalog_json = add("catalog.json", catalog_bytes)
    catalog_zst = add("catalog.json.zst", compress(catalog_bytes))
    revoked = add("revocations.json", canonical_json(revocations))
    mods = {}
    for project in catalog["mods"]:
        project_id = project["id"]
        require(project_id not in mods, "duplicate catalog project ID")
        raw_project = canonical_json(project)
        require(len(raw_project) <= MAX_SNAPSHOT_FILE, "detail document exceeds byte limit")
        mods[project_id] = add(f"mods/{project_id}.json.zst", compress(raw_project))
    payload = {
        "schemaVersion": 1, "revision": revision, "generatedAt": generated_at, "catalog": catalog_zst,
        "catalogJson": catalog_json, "revocations": revoked, "mods": mods,
    }
    validate_schema("root-payload", payload, "signed payload")
    raw = canonical_json(payload)
    files["root.json"] = canonical_json({"payload": b64url(raw), "signature": b64url(private_key.sign(raw))})
    require(len(files["root.json"]) <= MAX_ROOT, "root exceeds byte limit")
    return files


def validate_projection(catalog, revocations, payload):
    require(catalog["revision"] == payload["revision"], "catalog revision differs from signed root")
    projects = {project["id"]: project for project in catalog["mods"]}
    require(len(projects) == len(catalog["mods"]) and set(projects) == payload["mods"].keys(),
            "catalog project IDs differ from root descriptors")
    versions = {project_id: {row["version"] for row in project["versions"]} for project_id, project in projects.items()}
    unique = set()
    for row in revocations["revocations"]:
        key = (row["projectId"], row.get("version"))
        project_id, version = key
        require(key not in unique and project_id in projects and (version is None or version in versions[project_id]),
                "revocation is duplicated or names an unknown project/version")
        timestamp_key(row["revokedAt"])
        unique.add(key)
    return projects


def verify_index(directory, public_key, *, accepted=None):
    root = read_bounded(directory / "root.json", MAX_ROOT)
    payload, digest = verify_root(root, public_key, accepted=accepted)

    def verified_blob(descriptor):
        path = directory
        for part in descriptor["path"].split("/"):
            path = path / part
            require(not path.is_symlink(), "snapshot contains a symlink")
        data = read_bounded(path, descriptor["size"])
        require(len(data) == descriptor["size"] and sha256(data) == descriptor["sha256"],
                f"{descriptor['path']}: snapshot length or SHA-256 mismatch")
        return data

    catalog_bytes = verified_blob(payload["catalogJson"])
    require(decompress(verified_blob(payload["catalog"])) == catalog_bytes, "catalog transports differ")
    catalog = strict_json(catalog_bytes, "catalog")
    revocations = strict_json(verified_blob(payload["revocations"]), "revocations")
    validate_schema("catalog", catalog, "catalog")
    validate_schema("revocations", revocations, "revocations")
    projects = validate_projection(catalog, revocations, payload)
    for project_id, descriptor in payload["mods"].items():
        detail = decompress(verified_blob(descriptor))
        require(detail == canonical_json(projects[project_id]), f"{project_id}: detail differs from catalog")
    return Snapshot(payload, digest, catalog, revocations)


def install_index(directory, files, public_key):
    """Place and verify an immutable snapshot before atomically replacing the current root."""
    directory.mkdir(parents=True, exist_ok=True)
    require(not directory.is_symlink(), "index directory cannot be a symlink")
    with (directory.parent / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous_path = directory / "root.json"
        revision = 0
        if os.path.lexists(previous_path):
            previous = verify_index(directory, public_key)
            revision = previous.payload["revision"]
        require(revision < MAX_SAFE_INTEGER, "Registry revision counter exhausted")
        staging_parent = directory / "snapshots"
        staging_parent.mkdir(exist_ok=True)
        require(not staging_parent.is_symlink(), "snapshot directory cannot be a symlink")
        new_revision = str(revision + 1)
        with tempfile.TemporaryDirectory(prefix=".snapshot-", dir=directory) as staging:
            stage = Path(staging)
            for filename, data in files.items():
                # The typed builder and verified root are internal. Still constrain all writes to staging.
                relative = PurePosixPath(filename)
                require(not relative.is_absolute() and ".." not in relative.parts, "invalid output path")
                path = stage / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            verified = verify_index(stage, public_key)
            require(verified.payload["revision"] == revision + 1, "next snapshot revision must equal previous revision plus one")
            new_snapshot = staging_parent / new_revision
            if os.path.lexists(new_snapshot):
                expected = stage / "snapshots" / new_revision
                require(same_snapshot(new_snapshot, expected), "existing immutable snapshot differs")
            else:
                os.rename(stage / "snapshots" / new_revision, new_snapshot)
            os.replace(stage / "root.json", previous_path)
            return verified


def same_snapshot(existing, expected):
    if not existing.is_dir() or existing.is_symlink():
        return False
    actual_files = {path.relative_to(existing): path for path in existing.rglob("*")}
    expected_files = {path.relative_to(expected): path for path in expected.rglob("*")}
    if actual_files.keys() != expected_files.keys():
        return False
    for name, path in actual_files.items():
        expected_path = expected_files[name]
        if path.is_symlink() or (path.is_dir() != expected_path.is_dir()):
            return False
        if path.is_file() and read_bounded(path, MAX_SNAPSHOT_FILE) != expected_path.read_bytes():
            return False
        if not path.is_file() and not path.is_dir():
            return False
    return True
