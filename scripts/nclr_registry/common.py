import hashlib
import json
import re
import resource
import subprocess
import sys
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

REPO = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO / "schemas"
SCHEMA_URL = "https://registry.nclr.invalid/v1/"
VALIDATOR = REPO / "tools/validator/target/debug/nclr-registry-validator"
MAX_DATA_FILE = 1 << 20
MAX_SNAPSHOT_FILE = 16 << 20
MAX_REGISTRY_BYTES = 24 << 20
MAX_ROOT = 2 << 20
MAX_PACKAGE_SIZE = 32 << 20
MAX_SAFE_INTEGER = (1 << 53) - 1
MAX_PROJECTS = 1024
MAX_VERSIONS = 4096
MAX_RECORDS = MAX_PROJECTS + MAX_VERSIONS + 3
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,9}))?Z", re.ASCII)
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?", re.IGNORECASE)


class RegistryError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise RegistryError(message)


def strict_json(raw, label):
    def object_from_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, f"{label}: duplicate JSON member {key!r}")
            result[key] = value
        return result

    def integers_only(_value):
        raise RegistryError(f"{label}: expected integer JSON numbers")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=object_from_pairs,
                           parse_float=integers_only, parse_constant=integers_only)
        # Reject unpaired surrogates introduced through JSON escape sequences.
        canonical_json(value)
        return value
    except RegistryError:
        raise
    except (ValueError, RecursionError) as error:
        raise RegistryError(f"{label}: invalid UTF-8 JSON") from error


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                       separators=(",", ":")) + "\n").encode("utf-8")


def read_bounded(path, limit):
    require(path.is_file() and not path.is_symlink(), f"{path}: expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"{path}: file exceeds {limit} bytes")
    return data


@lru_cache
def schemas():
    documents = {}
    references = Registry()
    for file in sorted(SCHEMA_DIR.glob("*.schema.json")):
        document = strict_json(read_bounded(file, MAX_DATA_FILE), file.name)
        Draft202012Validator.check_schema(document)
        documents[file.name.removesuffix(".schema.json")] = document
        references = references.with_resource(document["$id"], Resource.from_contents(document))
    return {
        name: Draft202012Validator(document, registry=references)
        for name, document in documents.items()
    }


def validate_schema(name, data, label):
    error = next(schemas()[name].iter_errors(data), None)
    if error:
        raise RegistryError(f"{label} {error.json_path}: {error.message[:360]}")


def timestamp_key(value):
    match = TIMESTAMP.fullmatch(value)
    require(match, "expected an ISO UTC date and time")
    try:
        return datetime.fromisoformat(value[:19]), (match[1] or "").ljust(9, "0")
    except ValueError as error:
        raise RegistryError(f"invalid UTC date {value!r}") from error


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def limit_validator():
    for kind, budget in ((resource.RLIMIT_AS, 1 << 30), (resource.RLIMIT_CPU, 50)):
        _, hard = resource.getrlimit(kind)
        soft = budget if hard == resource.RLIM_INFINITY else min(budget, hard)
        resource.setrlimit(kind, (soft, hard))


def validator_command(validator, *command, data=None, timeout=30):
    try:
        result = subprocess.run([str(validator), *command], input=data, capture_output=True,
                                timeout=timeout, check=False, preexec_fn=limit_validator if sys.platform == "linux" else None)
    except FileNotFoundError as error:
        raise RegistryError("build tools/validator with cargo build --locked first") from error
    except subprocess.TimeoutExpired as error:
        raise RegistryError("static validator exceeded its time limit") from error
    if result.returncode:
        error = result.stderr.decode("utf-8", "replace").splitlines()
        detail = " ".join(error)[:500] if error else f"process status {result.returncode}"
        raise RegistryError(f"static validator rejected input: {detail}")
    return result.stdout


def semver_queries(validator, queries):
    if not queries:
        return []
    return strict_json(validator_command(validator, "semver", data=canonical_json(queries)), "SemVer result")
