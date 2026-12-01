import os
import re
import tempfile
from collections import defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from license_expression import get_spdx_licensing

from .common import (MAX_DATA_FILE, MAX_PROJECTS, MAX_RECORDS, MAX_REGISTRY_BYTES, MAX_VERSIONS,
                     WINDOWS_DEVICE, RegistryError, canonical_json, read_bounded, require, semver_queries,
                     strict_json, timestamp_key, validate_schema)
from .downloads import approved_prefix, https_url, media_source, validate_file_policy, verify_file, verify_image
from .package import API_VERSION, inspect_package, internal_id

ID_PART = r"[a-z0-9]+(?:[-_][a-z0-9]+)*"
PROJECT_FILE = re.compile(rf"mods/({ID_PART})/manifest\.json")
VERSION_FILE = re.compile(rf"mods/({ID_PART})/versions/([A-Za-z0-9.+-]+)\.json")
EMPTY_REVOCATIONS = {"schemaVersion": 1, "revocations": []}


@dataclass(frozen=True)
class State:
    categories: list
    projects: dict
    revocations: dict

    def catalog(self, revision):
        return {"schemaVersion": 1, "revision": revision, "categories": sorted(self.categories, key=lambda row: row["id"]),
                "mods": [self.projects[project_id] for project_id in sorted(self.projects)]}

    def revoked(self, project_id, version):
        revoked = revocation_map(self.revocations)
        return (project_id, None) in revoked or (project_id, version) in revoked


def revocation_map(revocations):
    return {(row["projectId"], row.get("version")): row for row in revocations["revocations"]}


def active_version_keys(state):
    revoked = revocation_map(state.revocations)
    return {(project_id, row["version"]) for project_id, project in state.projects.items() for row in project["versions"]
            if (project_id, None) not in revoked and (project_id, row["version"]) not in revoked}


def snapshot_state(snapshot):
    return State(snapshot.catalog["categories"], {row["id"]: row for row in snapshot.catalog["mods"]}, snapshot.revocations)


def local_files(registry):
    require(registry.is_dir() and not registry.is_symlink(), "registry source must be a regular directory")
    for directory, names, files in os.walk(registry):
        for name in names:
            require(not (Path(directory) / name).is_symlink(), "symlink in registry data")
        for filename in sorted(files):
            path = Path(directory) / filename
            yield path.relative_to(registry).as_posix(), read_bounded(path, MAX_DATA_FILE)


def data_file_path(path):
    return (path in {"categories.json", "revocations.json", "mods/.gitkeep"}
            or bool(PROJECT_FILE.fullmatch(path) or VERSION_FILE.fullmatch(path)))


def load_state(files, *, allow_uninitialized=False):
    manifests = {}
    versions = defaultdict(list)
    categories = None
    revocations = None
    seen = set()
    total = 0
    for path, raw in files:
        total += len(raw)
        require(len(seen) < MAX_RECORDS and total <= MAX_REGISTRY_BYTES, "registry source exceeds record or byte budget")
        require(path not in seen and len(path) <= 192 and data_file_path(path), f"invalid registry source path {path!r}")
        require(len(raw) <= MAX_DATA_FILE, f"{path}: registry input exceeds byte budget")
        seen.add(path)
        if path == "mods/.gitkeep":
            require(not raw, "mods/.gitkeep must be empty")
            continue
        row = strict_json(raw, path)
        if path == "categories.json":
            validate_schema("categories", row, path)
            categories = row
        elif path == "revocations.json":
            validate_schema("revocations", row, path)
            revocations = row
        elif match := PROJECT_FILE.fullmatch(path):
            validate_schema("manifest", row, path)
            require(match[1] == row["id"], f"{path}: directory differs from project ID")
            row.pop("schemaVersion")
            row.setdefault("type", "mod")
            manifests[match[1]] = row
        elif match := VERSION_FILE.fullmatch(path):
            validate_schema("version", row, path)
            require(match[2] == row["version"], f"{path}: filename differs from version")
            versions[match[1]].append(row)
    if not seen and allow_uninitialized:
        return State([], {}, EMPTY_REVOCATIONS)
    require(categories is not None and revocations is not None, "registry needs categories.json and revocations.json")
    require(versions.keys() == manifests.keys(), "each project needs a manifest and at least one published version")
    require(len(manifests) <= MAX_PROJECTS and sum(map(len, versions.values())) <= MAX_VERSIONS, "too many projects or versions")
    for project_id, project in manifests.items():
        project["versions"] = sorted(versions[project_id], key=lambda row: row["version"])
        validate_schema("project", project, project_id)
    revocations["revocations"].sort(key=lambda item: (item["projectId"], item.get("version", "")))
    return State(categories, manifests, revocations)


@lru_cache(maxsize=1024)
def spdx(license_expression):
    try:
        result = get_spdx_licensing().validate(license_expression, strict=True)
    except (TypeError, ValueError) as error:
        raise RegistryError("invalid SPDX license expression") from error
    require(not result.errors and result.normalized_expression, "invalid or unknown SPDX license expression")
    return result.normalized_expression


def validate_state(state, origins, validator, *, new_versions=()):
    categories = {row["id"] for row in state.categories}
    require(len(categories) == len(state.categories), "duplicate category ID")
    internal_ids = set()
    file_ids = set()
    release_urls = set()
    for project_id, project in state.projects.items():
        mod_id = project["internalId"]
        require(not WINDOWS_DEVICE.fullmatch(project_id) and internal_id(mod_id) and mod_id not in {"std", "minecraft", "c", "horizon"}
                and mod_id not in internal_ids, f"{project_id}: invalid, reserved or duplicate Horizon internal ID")
        internal_ids.add(mod_id)
        created = timestamp_key(project["createdAt"])
        require(created <= timestamp_key(project["updatedAt"]), f"{project_id}: updatedAt precedes createdAt")
        require(project["name"].strip() and project["summary"].strip(), f"{project_id}: name and summary are required")
        require(set(project["categories"]) <= categories, f"{project_id}: unknown category")
        for people in (project["authors"], project["maintainers"]):
            ids = [person["githubId"] for person in people if "githubId" in person]
            require(len(ids) == len(set(ids)) and all(person["name"].strip() for person in people),
                    f"{project_id}: duplicate identity or blank display name")
        spdx(project["license"])
        for key in ("sourceUrl", "issuesUrl"):
            if key in project:
                https_url(project[key])
        for image in project_images(project):
            media_source(image["url"], origins["mediaOrigins"], image["sha256"])
        seen_versions = set()
        for row in project["versions"]:
            precedence = row["version"].partition("+")[0]
            require(precedence not in seen_versions, f"{project_id}: duplicate version or SemVer precedence")
            seen_versions.add(precedence)
            require(timestamp_key(row["publishedAt"]) >= created, f"{project_id}: version predates project creation")
            require(row["apiVersion"] == API_VERSION and row["capabilities"] == ["registries"],
                    f"{project_id}: unsupported Horizon API or capabilities")
            file = row["file"]
            validate_file_policy(file, origins)
            require(file["id"] not in file_ids and file["url"].lower() not in release_urls,
                    f"{project_id}: reused download identifier or primary release URL")
            file_ids.add(file["id"])
            release_urls.add(file["url"].lower())
    revoked = revocation_map(state.revocations)
    require(len(revoked) == len(state.revocations["revocations"]), "duplicate revocation record")
    for (project_id, version), row in revoked.items():
        require(project_id in state.projects and (version is None or any(item["version"] == version
                for item in state.projects[project_id]["versions"])), "revocation names an unknown project/version")
        timestamp_key(row["revokedAt"])
        require(row["reason"].strip(), "revocation reason is required")
    validate_dependencies(state, validator, set(new_versions))


def rule_key(row, default):
    return row["projectId"], row.get("kind", default), row.get("side", "both")


def validate_dependencies(state, validator, new_versions):
    versions = {project_id: project["versions"] for project_id, project in state.projects.items()}
    nodes = {(project_id, row["version"]): row for project_id, rows in versions.items() for row in rows}
    queries = {(project_id, "*") for project_id in versions}
    required_edges = defaultdict(list)
    rules = []
    for node, row in nodes.items():
        linked = dict(row["wasm"].get("linked", {}))
        linked.pop("std", None)
        targets = set()
        for field, default in (("dependencies", "required"), ("conflicts", "incompatible")):
            seen = set()
            for rule in row[field]:
                target, kind, side = rule_key(rule, default)
                slot = (target, "dependency" if field == "dependencies" else kind)
                require(target in versions and target != node[0] and slot not in seen,
                        f"{node[0]} {node[1]}: invalid, duplicate, or self-referencing {field} target {target}")
                seen.add(slot)
                requirement = rule.get("version", "*")
                queries.add((target, requirement))
                if field == "dependencies":
                    targets.add(state.projects[target]["internalId"])
                    rules.append((node, target, kind, side, requirement))
        require(linked.keys() <= targets, f"{node[0]} {node[1]}: WASM link names an undeclared dependency")
    query_keys = sorted(queries)
    answers = semver_queries(validator, [{"requirement": requirement, "versions": [row["version"] for row in versions[target]]}
                                        for target, requirement in query_keys])
    match_by_key = dict(zip(query_keys, (answer["matches"] for answer in answers)))
    checks = 0
    for node, target, kind, side, requirement in rules:
        row = nodes[node]
        wasm = row["wasm"]
        pin = wasm.get("linked", {}).get(state.projects[target]["internalId"])
        owner_sides = {"client", "server"} if wasm["side"] == "both" else {wasm["side"]}
        applicable = owner_sides if side == "both" else owner_sides & {side}
        candidates = [(target, dep["version"]) for dep, matches in zip(versions[target], match_by_key[target, requirement])
                      if matches and dep["apiVersion"] == row["apiVersion"] and dep["wasm"]["toolchain"] == wasm["toolchain"]
                      and (not pin or pin == dep["wasm"]["sha512"])]
        if pin:
            require(candidates, f"{node[0]} {node[1]}: linked WASM digest or toolchain has no matching version of {target}")
        if kind == "required":
            checks += len(applicable) * len(row["gameVersions"]) * len(row["platforms"]) * max(1, len(candidates))
            require(checks <= 150000, "required dependency graph exceeds its validation budget")
            for mode in sorted(applicable):
                for game in row["gameVersions"]:
                    for platform in row["platforms"]:
                        compatible = {candidate for candidate in candidates if game in nodes[candidate]["gameVersions"]
                                      and platform in nodes[candidate]["platforms"]
                                      and nodes[candidate]["wasm"]["side"] in (mode, "both")}
                        require(compatible, f"{node[0]} {node[1]}: no {target} version matches on {game}/{platform}/{mode}")
                        required_edges[node].append(compatible)
    viable = viable_versions(set(nodes), required_edges)
    require(viable == set(nodes), "required dependency cycle cannot be resolved")
    if new_versions:
        available = viable_versions(active_version_keys(state), required_edges)
        require(new_versions <= available, "new version is revoked or depends on a revoked release without a replacement")


def viable_versions(active, edges):
    # An edge group has alternatives. A group becomes satisfiable when its first viable version appears.
    dependents = defaultdict(list)
    remaining = {}
    for owner, groups in edges.items():
        if owner not in active:
            continue
        remaining[owner] = len(groups)
        for index, group in enumerate(groups):
            for target in group & active:
                dependents[target].append((owner, index))
    ready = deque(active - remaining.keys())
    viable = set(ready)
    satisfied = set()
    while ready:
        for group in dependents[ready.popleft()]:
            if group in satisfied:
                continue
            satisfied.add(group)
            owner, _ = group
            remaining[owner] -= 1
            if remaining[owner] == 0:
                viable.add(owner)
                ready.append(owner)
    return viable


def maintainers(project):
    return {person["githubId"] for person in project["maintainers"] if "githubId" in person}


def project_images(project):
    return ([project["icon"]] if "icon" in project else []) + project["screenshots"]


def check_transition(previous, candidate, *, actor=None, stewards=(), automation=()):
    added = set()
    media = {}
    require(previous.projects.keys() <= candidate.projects.keys(), "published projects must be retained; use a revocation")
    previous_revocations = revocation_map(previous.revocations)
    next_revocations = revocation_map(candidate.revocations)
    require(all(next_revocations.get(key) == row for key, row in previous_revocations.items()), "revocations are append-only")
    if actor is not None and (previous.catalog(1)["categories"] != candidate.catalog(1)["categories"]
                              or previous_revocations != next_revocations):
        require(actor in stewards, "only Registry stewards may change categories or revoke releases")
    for project_id, project in candidate.projects.items():
        old_project = previous.projects.get(project_id)
        old_versions = {} if old_project is None else {row["version"]: row for row in old_project["versions"]}
        new_versions = {row["version"]: row for row in project["versions"]}
        require(all(new_versions.get(version) == row for version, row in old_versions.items()),
                f"{project_id}: published versions are immutable; submit a new version or revocation")
        added.update((project_id, version) for version in new_versions.keys() - old_versions.keys())
        if old_project == project:
            continue
        if old_project is not None:
            require(project["internalId"] == old_project["internalId"] and project["createdAt"] == old_project["createdAt"],
                    f"{project_id}: project identity and creation time are immutable")
            require(timestamp_key(project["updatedAt"]) >= timestamp_key(old_project["updatedAt"]),
                    f"{project_id}: project update time went backwards")
        if actor is not None and actor not in stewards:
            owners = maintainers(old_project if old_project is not None else project)
            require(actor in owners or actor in automation, f"{project_id}: PR account is not an authorized maintainer")
        old_media = {(item["url"], item["sha256"]) for item in project_images(old_project)} if old_project else set()
        for item in project_images(project):
            key = (item["url"], item["sha256"])
            if key not in old_media:
                media[key] = item
    return added, list(media.values())


def compare_package(project, version, package, state, validator):
    for name, actual, expected in (
        ("Horizon internal ID", package["internalId"], project["internalId"]),
        ("version", package["version"], version["version"]),
        ("API", package["apiVersion"], version["apiVersion"]),
        ("capabilities", package["capabilities"], version["capabilities"]),
        ("WASM compatibility", package["wasm"] | {"linked": package["wasm"].get("linked", {})},
         version["wasm"] | {"linked": version["wasm"].get("linked", {})}),
        ("file length and SHA-256", package["file"], {key: version["file"][key] for key in ("size", "sha256")}),
    ):
        require(actual == expected, f".hmod {name} differs from Registry metadata")
    if package["license"]:
        require(spdx(package["license"]) == spdx(project["license"]), ".hmod license differs from Registry metadata")
    project_ids = {item["internalId"]: item["id"] for item in state.projects.values()}
    for field, default in (("dependencies", "required"), ("conflicts", "incompatible")):
        actual = [(project_ids.get(rule["internalId"]), rule["kind"], rule["side"], rule["version"]) for rule in package[field]]
        require(all(item[0] for item in actual), f".hmod {field} references an unregistered Horizon ID")
        expected = [(*rule_key(rule, default), rule.get("version", "*")) for rule in version[field]]
        texts = sorted({row[3] for row in actual + expected})
        results = semver_queries(validator, [{"requirement": value, "versions": []} for value in texts])
        requirements = dict(zip(texts, (result["requirement"] for result in results)))
        require(sorted((*row[:3], requirements[row[3]]) for row in actual)
                == sorted((*row[:3], requirements[row[3]]) for row in expected), f".hmod {field} differ from Registry metadata")


def verify_changes(state, changes, origins, validator):
    added, images = changes
    version_rows = [(state.projects[project_id], next(row for row in state.projects[project_id]["versions"]
                    if row["version"] == version)) for project_id, version in sorted(added)]
    requests = len(images) + sum(1 + len(row["file"]["mirrors"]) for _, row in version_rows)
    require(requests <= 40, "split the publication into batches of at most 40 asset checks")
    with tempfile.TemporaryDirectory(prefix="nclr-registry-assets-") as directory:
        target = Path(directory) / "attachment.hmod"
        for project, version in version_rows:
            file = version["file"]
            verify_file(file["url"], target, file)
            compare_package(project, version, inspect_package(target, validator), state, validator)
            for mirror in file["mirrors"]:
                prefix = approved_prefix(mirror["url"], origins["fileMirrors"])
                verify_file(mirror["url"], target, file, prefix=prefix)
        for image in images:
            verify_image(image, target, origins)
