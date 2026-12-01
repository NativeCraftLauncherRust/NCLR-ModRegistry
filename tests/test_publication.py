import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from samples import STAMP
from nclr_registry.cli import parser
from nclr_registry.common import RegistryError
from nclr_registry.index import b64url, verify_index


class PublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.registry = self.directory / "registry"
        self.registry.mkdir()
        (self.registry / "categories.json").write_text("[]", encoding="utf-8")
        (self.registry / "revocations.json").write_text('{"schemaVersion":1,"revocations":[]}', encoding="utf-8")
        self.index = self.directory / "index"
        self.key = Ed25519PrivateKey.generate()
        environment = patch.dict(os.environ, {"REGISTRY_PUBLIC_KEY": b64url(self.key.public_key().public_bytes_raw()),
                                              "REGISTRY_SIGNING_KEY": ""})
        environment.start()
        self.addCleanup(environment.stop)

    def run_command(self, command, plan="plan.json", *, bootstrap=False, key=None):
        args = [command, "--registry", str(self.registry), "--index", str(self.index),
                "--plan", str(self.directory / plan), "--generated-at", STAMP]
        if bootstrap:
            args.append("--bootstrap")
        parsed = parser().parse_args(args)
        seed = b64url(key.private_bytes_raw()) if key else ""
        with contextlib.redirect_stdout(io.StringIO()), patch.dict(os.environ, {"REGISTRY_SIGNING_KEY": seed}):
            parsed.run(parsed)

    def test_protected_bootstrap_and_successive_publication(self):
        with self.assertRaisesRegex(RegistryError, "first-time bootstrap"):
            self.run_command("prepare-publication")
        self.run_command("prepare-publication", bootstrap=True)
        with self.assertRaisesRegex(RegistryError, "does not match"):
            self.run_command("publish", bootstrap=True, key=Ed25519PrivateKey.generate())
        self.assertFalse((self.index / "root.json").exists())
        self.run_command("publish", bootstrap=True, key=self.key)
        first = verify_index(self.index, self.key.public_key())
        self.assertEqual(first.payload["revision"], 1)
        self.run_command("prepare-publication", "no-op.json")
        self.run_command("publish", "no-op.json")
        self.assertEqual(verify_index(self.index, self.key.public_key()), first)
        (self.registry / "categories.json").write_text('[{"id":"utility","name":"Utility"}]', encoding="utf-8")
        self.run_command("prepare-publication", "change.json")
        self.run_command("publish", "change.json", key=self.key)
        second = verify_index(self.index, self.key.public_key(), accepted=(1, first.payload_sha256))
        self.assertEqual(second.payload["revision"], 2)
        self.assertTrue((self.index / "snapshots/1/catalog.json").is_file())

    def test_changed_input_after_preflight_cannot_be_signed(self):
        self.run_command("prepare-publication", bootstrap=True)
        (self.registry / "categories.json").write_text('[{"id":"utility","name":"Utility"}]', encoding="utf-8")
        with self.assertRaisesRegex(RegistryError, "changed after preflight"):
            self.run_command("publish", bootstrap=True, key=self.key)
        self.assertFalse((self.index / "root.json").exists())
