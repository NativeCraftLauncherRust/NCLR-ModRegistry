import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from samples import archive, core_module
from nclr_registry.common import VALIDATOR, RegistryError, sha256
from nclr_registry.package import inspect_package


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.package = Path(temp.name) / "generated-in-test.hmod"

    def test_checks_outer_digest_and_static_horizon_member(self):
        archive(self.package, extra=(("assets/sample_mod/lang/en_us.json", "{}"),))
        result = inspect_package(self.package, VALIDATOR)
        self.assertEqual(result["internalId"], "sample_mod")
        self.assertEqual(result["wasm"]["toolchain"], "test-toolchain")
        self.assertEqual(result["file"], {"size": self.package.stat().st_size, "sha256": sha256(self.package.read_bytes())})

    def test_streaming_zip_layout(self):
        archive(self.package, streaming=True)
        self.assertEqual(inspect_package(self.package, VALIDATOR)["version"], "1.0.0")

    def test_horizon_source_pair_and_converter_declaration(self):
        archive(self.package, with_source=False)
        with self.assertRaisesRegex(RegistryError, "Cargo.toml and src"):
            inspect_package(self.package, VALIDATOR)
        archive(self.package, with_source=False, manifest_tail='built_with = "test-converter"')
        self.assertEqual(inspect_package(self.package, VALIDATOR)["wasm"]["builtWith"], "test-converter")

    def test_checks_optional_horizon_layout_and_decodes_icon(self):
        archive(self.package, extra=(("layouts.json", '{"library":{"SomeType":"0123"}}'),))
        with self.assertRaisesRegex(RegistryError, "layout fingerprints"):
            inspect_package(self.package, VALIDATOR)
        archive(self.package, extra=(("icon.png", b"\x89PNG\r\n\x1a\n"),))
        with self.assertRaisesRegex(RegistryError, "static validator rejected input"):
            inspect_package(self.package, VALIDATOR)

    def test_invalid_wasm_hash_fails_before_static_parser(self):
        archive(self.package, checksum="f" * 128)
        with self.assertRaisesRegex(RegistryError, "SHA-512"):
            inspect_package(self.package, VALIDATOR)

    def test_bare_core_wasm_is_not_a_horizon_member(self):
        archive(self.package, module=b"\0asm\x01\0\0\0")
        with self.assertRaisesRegex(RegistryError, "Horizon shared-member"):
            inspect_package(self.package, VALIDATOR)

    def test_truncated_wasm_body_is_rejected_by_static_validator(self):
        archive(self.package, module=core_module()[:-1])
        with self.assertRaisesRegex(RegistryError, "static validator rejected input"):
            inspect_package(self.package, VALIDATOR)

    def test_symlink_and_ambiguous_member_paths_are_rejected(self):
        link = zipfile.ZipInfo("assets/sample_mod/link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for member in (link, "assets/sample_mod/../outside", "assets/sample_mod/invalid\\name"):
            with self.subTest(member=member):
                archive(self.package, extra=((member, "placeholder"),))
                with self.assertRaisesRegex(RegistryError, "unsafe package path|unsupported file type"):
                    inspect_package(self.package, VALIDATOR)

    def test_reserved_path_and_unclaimed_namespace_are_rejected(self):
        for member in ("assets/sample_mod/con.txt", "assets/different_mod/lang/en_us.json"):
            with self.subTest(member=member):
                archive(self.package, extra=((member, "{}"),))
                with self.assertRaisesRegex(RegistryError, "unsafe package path|unclaimed resource namespace"):
                    inspect_package(self.package, VALIDATOR)

    def test_size_and_compression_limits(self):
        archive(self.package, extra=(("assets/sample_mod/language.txt", "a" * 150000),))
        with self.assertRaisesRegex(RegistryError, "expansion ratio"):
            inspect_package(self.package, VALIDATOR)
        archive(self.package)
        with patch("nclr_registry.package.MAX_PACKAGE_SIZE", 64), self.assertRaisesRegex(RegistryError, "size limits"):
            inspect_package(self.package, VALIDATOR)

    def test_rejects_invalid_archive_and_nested_manifest(self):
        self.package.write_bytes(b"not a ZIP package" * 20)
        with self.assertRaisesRegex(RegistryError, "ZIP central directory"):
            inspect_package(self.package, VALIDATOR)
        with zipfile.ZipFile(self.package, "w") as package:
            package.writestr("src/horizon-mod.toml", "")
            package.writestr("mod.wasm", core_module())
        with self.assertRaisesRegex(RegistryError, "requires root horizon-mod.toml"):
            inspect_package(self.package, VALIDATOR)
