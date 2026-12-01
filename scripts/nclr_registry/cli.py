import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .common import (MAX_DATA_FILE, MAX_SAFE_INTEGER, REPO, VALIDATOR, RegistryError, canonical_json,
                     read_bounded, require, sha256, strict_json, timestamp_key)
from .downloads import validate_origin_policy
from .git_source import git_files, names_in_diff
from .index import build_index, install_index, load_private_key, load_public_key, verify_index
from .package import inspect_package
from .registry import (EMPTY_REVOCATIONS, State, check_transition, load_state, local_files, snapshot_state,
                       validate_state, verify_changes)

EPOCH = "1970-01-01T00:00:00Z"


def origin_policy():
    file = REPO / "policy/trusted-origins.json"
    value = strict_json(read_bounded(file, MAX_DATA_FILE), file.name)
    validate_origin_policy(value)
    return value


def verify_build(state):
    ephemeral = Ed25519PrivateKey.generate()
    files = build_index(state.catalog(1), state.revocations, EPOCH, ephemeral)
    with tempfile.TemporaryDirectory(prefix="nclr-index-ci-") as directory:
        install_index(Path(directory) / "index", files, ephemeral.public_key())


def github_ids(value):
    ids = {token.strip() for token in value.split(",") if token.strip()}
    require(all(re.fullmatch(r"[1-9][0-9]{0,19}", token) for token in ids), "configured GitHub IDs must be numeric")
    return ids


def validate_worktree(args):
    origins = origin_policy()
    state = load_state(local_files(args.registry))
    empty = State([], {}, EMPTY_REVOCATIONS)
    previous = load_state(git_files(args.base), allow_uninitialized=True) if args.base else empty
    changes = check_transition(previous, state)
    validate_state(state, origins, args.validator, new_versions=changes[0] if args.base else ())
    if args.verify_downloads:
        verify_changes(state, changes, origins, args.validator)
    verify_build(state)
    print(f"Validated {len(state.projects)} projects and signed a temporary test snapshot")


def validate_pull_request(args):
    origins = origin_policy()
    changed = names_in_diff(args.base, args.merge)
    metadata = [path for path in changed if path.startswith(b"registry/") or path == b"registry"]
    if not metadata:
        state = load_state(git_files(args.base))
        validate_state(state, origins, args.validator)
        verify_build(state)
        print("Registry data unchanged. Validation used only trusted base tools. Maintainer review covers tooling changes.")
        return
    require(len(changed) == len(metadata), "separate Registry data submissions from tooling and policy changes")
    actor_ids = github_ids(args.actor_id)
    require(len(actor_ids) == 1, "missing the GitHub pull request author ID")
    state = load_state(git_files(args.merge))
    previous = load_state(git_files(args.base))
    changes = check_transition(previous, state, actor=next(iter(actor_ids)),
                               stewards=github_ids(os.getenv("REGISTRY_STEWARD_GITHUB_IDS", "")),
                               automation=github_ids(os.getenv("REGISTRY_AUTOMATION_GITHUB_IDS", "")))
    validate_state(state, origins, args.validator, new_versions=changes[0])
    verify_changes(state, changes, origins, args.validator)
    verify_build(state)
    print(f"Validated submission using base tools and verified {len(changes[0])} new releases")


def publication_state(args):
    origins = origin_policy()
    source = load_state(local_files(args.registry))
    public_key = load_public_key(os.getenv("REGISTRY_PUBLIC_KEY", ""))
    require(not args.index.is_symlink(), "index directory may not be a symlink")
    previous = None
    if os.path.lexists(args.index / "root.json"):
        previous = verify_index(args.index, public_key)
    else:
        require(args.bootstrap, "missing previous signed index; explicit first-time bootstrap required")
    baseline = snapshot_state(previous) if previous else State([], {}, EMPTY_REVOCATIONS)
    changes = check_transition(baseline, source)
    generated_at = args.generated_at
    timestamp_key(generated_at)
    if previous:
        generated_at = max((generated_at, previous.payload["generatedAt"]), key=timestamp_key)
    revision = 1 if previous is None else previous.payload["revision"] + 1
    require(revision <= MAX_SAFE_INTEGER, "Registry revision counter exhausted")
    unchanged = (previous is not None and source.catalog(1) == baseline.catalog(1)
                 and source.revocations == baseline.revocations)
    plan = {
        "changed": not unchanged, "revision": revision, "generatedAt": generated_at,
        "catalogSha256": sha256(canonical_json(source.catalog(revision))),
        "revocationsSha256": sha256(canonical_json(source.revocations)),
        "policySha256": sha256(canonical_json(origins)),
        "previousPayloadSha256": previous.payload_sha256 if previous else None,
    }
    return source, origins, changes, public_key, plan


def prepare_publication(args):
    state, origins, changes, _public_key, plan = publication_state(args)
    validate_state(state, origins, args.validator, new_versions=changes[0])
    verify_changes(state, changes, origins, args.validator)
    verify_build(state)
    with args.plan.open("xb") as file:
        file.write(canonical_json(plan))
    if plan["changed"]:
        print(f"Verified publication inputs for revision {plan['revision']}")
    else:
        print("Public Registry data unchanged")


def publish(args):
    state, _origins, _changes, public_key, plan = publication_state(args)
    stored = strict_json(read_bounded(args.plan, 4096), "publication preflight record")
    require(plan == stored, "publication inputs changed after preflight")
    if not plan["changed"]:
        print("Public Registry data unchanged")
        return
    private_key = load_private_key(os.getenv("REGISTRY_SIGNING_KEY", ""))
    require(private_key.public_key().public_bytes_raw() == public_key.public_bytes_raw(),
            "signing key does not match the pinned public key")
    files = build_index(state.catalog(plan["revision"]), state.revocations, plan["generatedAt"], private_key)
    installed = install_index(args.index, files, public_key)
    print(f"Installed signed revision {installed.payload['revision']} ({installed.payload_sha256})")


def verify(args):
    public_key = load_public_key(os.getenv("REGISTRY_PUBLIC_KEY", ""))
    accepted = None
    if args.accepted_revision is not None or args.accepted_digest is not None:
        require(args.accepted_revision is not None and 0 < args.accepted_revision <= MAX_SAFE_INTEGER
                and args.accepted_digest is not None and re.fullmatch(r"[0-9a-f]{64}", args.accepted_digest),
                "provide both a valid accepted revision and payload SHA-256")
        accepted = args.accepted_revision, args.accepted_digest
    snapshot = verify_index(args.index, public_key, accepted=accepted)
    print(canonical_json({"revision": snapshot.payload["revision"], "payloadSha256": snapshot.payload_sha256}).decode(), end="")


def inspect(args):
    result = inspect_package(args.package, args.validator)
    print(canonical_json(result).decode(), end="")


def parser():
    root = argparse.ArgumentParser(description="Validate and publish NCLR Registry v1 metadata")
    root.add_argument("--validator", type=Path, default=VALIDATOR, help="path to compiled static validator")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate")
    validate.add_argument("--registry", type=Path, default=REPO / "registry")
    validate.add_argument("--base", help="compare against this fixed local Git commit")
    validate.add_argument("--verify-downloads", action="store_true")
    validate.set_defaults(run=validate_worktree)
    pr = commands.add_parser("validate-pr")
    pr.add_argument("--base", required=True)
    pr.add_argument("--merge", required=True)
    pr.add_argument("--actor-id", required=True)
    pr.set_defaults(run=validate_pull_request)
    for name, handler in (("prepare-publication", prepare_publication), ("publish", publish)):
        command = commands.add_parser(name)
        command.add_argument("--registry", type=Path, default=REPO / "registry")
        command.add_argument("--index", type=Path, required=True)
        command.add_argument("--plan", type=Path, required=True)
        command.add_argument("--generated-at", required=True)
        command.add_argument("--bootstrap", action="store_true")
        command.set_defaults(run=handler)
    check = commands.add_parser("verify-index")
    check.add_argument("index", type=Path)
    check.add_argument("--accepted-revision", type=int)
    check.add_argument("--accepted-digest")
    check.set_defaults(run=verify)
    package = commands.add_parser("inspect-package")
    package.add_argument("package", type=Path)
    package.set_defaults(run=inspect)
    return root


def main():
    args = parser().parse_args()
    try:
        args.run(args)
    except (RegistryError, OSError) as error:
        print(f"Registry error: {error}", file=sys.stderr)
        return 1
    return 0
