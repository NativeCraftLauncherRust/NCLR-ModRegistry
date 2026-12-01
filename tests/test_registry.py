import copy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from samples import ORIGINS, STAMP, archive, project, revocations, version
from nclr_registry.common import VALIDATOR, RegistryError, canonical_json, schemas, sha256, strict_json, validate_schema
from nclr_registry.downloads import (approved_prefix, media_source, primary_url, public_addresses, redirected_url,
                                     validate_file_policy, verify_image)
from nclr_registry.git_source import git_files
from nclr_registry.registry import State, check_transition, load_state, validate_state, verify_changes


def source(state):
    yield "categories.json", canonical_json(state.categories)
    yield "revocations.json", canonical_json(state.revocations)
    for project_id, value in state.projects.items():
        manifest = {key: data for key, data in value.items() if key != "versions"}
        yield f"mods/{project_id}/manifest.json", canonical_json(manifest | {"schemaVersion": 1})
        for row in value["versions"]:
            yield f"mods/{project_id}/versions/{row['version']}.json", canonical_json(row)


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.item = project()
        self.state = State([], {"sample": self.item}, revocations())

    def test_all_schemas_and_wire_projection(self):
        self.assertEqual(len(schemas()), 10)
        files = list(source(self.state))
        path, raw = files[2]
        manifest = strict_json(raw, "test manifest")
        manifest.pop("type")
        files[2] = path, canonical_json(manifest)
        state = load_state(reversed(files))
        self.assertEqual(state.catalog(1), self.state.catalog(1))
        validate_schema("catalog", state.catalog(1), "test catalog")
        validate_state(state, ORIGINS, VALIDATOR)

    def test_schema_rejects_unknown_fields_and_non_safe_revision(self):
        with self.assertRaisesRegex(RegistryError, "Additional properties"):
            validate_schema("version", version() | {"unexpected": True}, "version")
        for revision in (0, 2 ** 53, True):
            with self.subTest(revision=revision), self.assertRaises(RegistryError):
                validate_schema("catalog", self.state.catalog(revision), "catalog")

    def test_strict_json_rejects_ambiguous_values(self):
        for data in (b'{"revision":1,"revision":2}', b'{"revision":1.0}', b'{"value":"\\ud800"}'):
            with self.subTest(data=data), self.assertRaises(RegistryError):
                strict_json(data, "test")

    def test_path_names_must_match_the_content(self):
        files = list(source(self.state))
        files[-1] = "mods/sample/versions/2.0.0.json", files[-1][1]
        with self.assertRaisesRegex(RegistryError, "filename differs"):
            load_state(files)

    def test_duplicate_internal_ids_file_ids_and_license_validation(self):
        other = project("other")
        pair = State([], {"sample": self.item, "other": other}, revocations())
        with self.assertRaisesRegex(RegistryError, "duplicate Horizon internal ID"):
            validate_state(pair, ORIGINS, VALIDATOR)
        other["internalId"] = "other_mod"
        other["versions"][0]["file"]["id"] = self.item["versions"][0]["file"]["id"]
        with self.assertRaisesRegex(RegistryError, "reused download identifier"):
            validate_state(pair, ORIGINS, VALIDATOR)
        self.item["license"] = "Unknown-Text-Not-SPDX"
        with self.assertRaisesRegex(RegistryError, "SPDX"):
            validate_state(self.state, ORIGINS, VALIDATOR)

    def test_project_ownership_and_immutable_versions(self):
        new = copy.deepcopy(self.state)
        new.projects["sample"]["versions"].append(version("sample", "1.1.0"))
        with self.assertRaisesRegex(RegistryError, "authorized maintainer"):
            check_transition(self.state, new, actor="456")
        self.assertEqual(check_transition(self.state, new, actor="123")[0], {("sample", "1.1.0")})
        self.assertEqual(check_transition(self.state, new, actor="456", automation={"456"})[0], {("sample", "1.1.0")})
        new.projects["sample"]["versions"][0]["file"]["sha256"] = "b" * 64
        with self.assertRaisesRegex(RegistryError, "published versions are immutable"):
            check_transition(self.state, new, actor="123")

    def test_revocation_is_authorized_append_only_and_references_existing_version(self):
        row = {"projectId": "sample", "version": "1.0.0", "reason": "Test case", "revokedAt": STAMP}
        revoked = State([], self.state.projects, revocations(row))
        with self.assertRaisesRegex(RegistryError, "only Registry stewards"):
            check_transition(self.state, revoked, actor="123")
        self.assertEqual(check_transition(self.state, revoked, actor="789", stewards={"789"})[0], set())
        self.assertTrue(revoked.revoked("sample", "1.0.0"))
        self.assertFalse(revoked.revoked("sample", "2.0.0"))
        with self.assertRaisesRegex(RegistryError, "append-only"):
            check_transition(revoked, self.state)
        with self.assertRaisesRegex(RegistryError, "unknown project/version"):
            validate_state(State([], self.state.projects, revocations(row | {"version": "9.0.0"})), ORIGINS, VALIDATOR)

    def test_dependencies_use_horizon_semver_and_link_pin(self):
        dep = project("library", "dep_lib")
        pair = State([], {"sample": self.item, "library": dep}, revocations())
        release = self.item["versions"][0]
        release["dependencies"] = [{"projectId": "library", "version": ">=1.0.0, <2"}]
        release["wasm"]["linked"] = {"dep_lib": dep["versions"][0]["wasm"]["sha512"]}
        validate_state(pair, ORIGINS, VALIDATOR, new_versions={("sample", "1.0.0")})
        release["wasm"]["linked"]["dep_lib"] = "b" * 128
        with self.assertRaisesRegex(RegistryError, "linked WASM digest"):
            validate_state(pair, ORIGINS, VALIDATOR)

    def test_required_cycles_and_new_dependencies_on_revoked_releases(self):
        dep = project("library", "dep_lib")
        pair = State([], {"sample": self.item, "library": dep}, revocations())
        self.item["versions"][0]["dependencies"] = [{"projectId": "library"}]
        dep["versions"][0]["dependencies"] = [{"projectId": "sample"}]
        with self.assertRaisesRegex(RegistryError, "dependency cycle"):
            validate_state(pair, ORIGINS, VALIDATOR)
        dep["versions"][0]["dependencies"] = []
        pair.revocations["revocations"].append({"projectId": "library", "reason": "Test case", "revokedAt": STAMP})
        validate_state(pair, ORIGINS, VALIDATOR)
        with self.assertRaisesRegex(RegistryError, "revoked release"):
            validate_state(pair, ORIGINS, VALIDATOR, new_versions={("sample", "1.0.0")})

    def test_git_reads_data_blobs_without_checkout_and_rejects_symlinks(self):
        def git(repo, *args):
            return subprocess.check_output(["git", "-C", str(repo), "-c", "user.name=CI Test", "-c",
                                            "user.email=ci@example.invalid", *args], stderr=subprocess.DEVNULL).strip()

        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            git(repo, "init")
            for name, data in source(self.state):
                path = repo / "registry" / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)
            git(repo, "add", "registry")
            git(repo, "commit", "-m", "Synthetic Registry input")
            commit = git(repo, "rev-parse", "HEAD").decode()
            categories = repo / "registry/categories.json"
            categories.unlink()
            categories.symlink_to("revocations.json")
            git(repo, "add", "registry")
            git(repo, "commit", "-m", "Exercise symlink rejection")
            unsafe = git(repo, "rev-parse", "HEAD").decode()
            with patch("nclr_registry.git_source.REPO", repo):
                self.assertEqual(load_state(git_files(commit)), self.state)
                with self.assertRaisesRegex(RegistryError, "non-executable blobs"):
                    load_state(git_files(unsafe))


class AssetTests(unittest.TestCase):
    def test_download_hosts_and_redirects(self):
        base = "https://github.com/owner/repo/releases/download/v1/file.hmod"
        primary_url(base, "file.hmod")
        for value in (base.replace("/download/v1/", "/latest/download/"), base + "?ref=mutable",
                      base.replace("github.com", "github.com.invalid"), base.replace("https:", "http:")):
            with self.subTest(value=value), self.assertRaises(RegistryError):
                primary_url(value, "file.hmod")
        self.assertEqual(redirected_url("https://release-assets.githubusercontent.com/object?sig=value", True, None),
                         "release-assets.githubusercontent.com")
        with self.assertRaisesRegex(RegistryError, "outside trusted"):
            redirected_url("https://example.invalid/attachment", True, None)

    def test_private_address_and_bad_mirror_digest_are_rejected(self):
        record = (2, 1, 6, "", ("127.0.0.1", 443))
        with patch("nclr_registry.downloads.socket.getaddrinfo", return_value=[record]), self.assertRaisesRegex(RegistryError, "public addresses"):
            public_addresses("private-test.invalid")
        mirror_prefix = "https://assets.example.invalid/packages/"
        self.assertIsNone(approved_prefix("https://assets.example.invalid/untrusted/mod.hmod", [mirror_prefix]))
        file = version()["file"]
        file["mirrors"] = [{"url": mirror_prefix + "mod.hmod", "sha256": "b" * 64}]
        with self.assertRaisesRegex(RegistryError, "mirror SHA-256"):
            validate_file_policy(file, ORIGINS | {"fileMirrors": [mirror_prefix]})

    def test_media_path_is_commit_pinned_to_assets_and_matches_content(self):
        png = b"\x89PNG\r\n\x1a\nsynthetic-image-header"
        digest = sha256(png)
        url = f"https://raw.githubusercontent.com/NativeCraftLauncherRust/NCLR-ModAssets/{'a' * 40}/media/{digest}.png"
        self.assertEqual(media_source(url, [], digest), (url, "png"))
        for invalid in (url.replace("a" * 40, "main"), url.replace("NCLR-ModAssets", "another-repo"),
                        url.replace(digest, "b" * 64)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(RegistryError, "pinned asset repository"):
                media_source(invalid, [], digest)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "image"

            def fetch(_url, path, _maximum, **_kwargs):
                path.write_bytes(png)
                return "image/png"

            with patch("nclr_registry.downloads.fetch_asset", side_effect=fetch):
                verify_image({"url": url, "sha256": digest}, target, ORIGINS)
                with self.assertRaisesRegex(RegistryError, "extension differs"):
                    verify_image({"url": url.removesuffix(".png") + ".jpg", "sha256": digest}, target, ORIGINS)

    def test_new_release_verifies_download_against_size_hash_and_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = archive(Path(directory) / "origin.hmod")
            content = path.read_bytes()
            item = project()
            file = item["versions"][0]["file"]
            file["size"] = len(content)
            file["sha256"] = sha256(content)
            state = State([], {"sample": item}, revocations())

            def fetch(_url, destination, _maximum, **_kwargs):
                destination.write_bytes(content)
                return "application/octet-stream"

            with patch("nclr_registry.downloads.fetch_asset", side_effect=fetch):
                verify_changes(state, ({("sample", "1.0.0")}, []), ORIGINS, VALIDATOR)
                item["internalId"] = "different_mod"
                with self.assertRaisesRegex(RegistryError, "internal ID differs"):
                    verify_changes(state, ({("sample", "1.0.0")}, []), ORIGINS, VALIDATOR)
