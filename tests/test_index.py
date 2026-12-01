import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from samples import STAMP, project, revocations
from nclr_registry.common import RegistryError, canonical_json, sha256, strict_json
from nclr_registry.index import (b64url, build_index, decode_b64url, install_index, verify_index, verify_root)
from nclr_registry.registry import State


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.project = project()
        self.state = State([{"id": "utility", "name": "Utility", "nameZh": "工具"}], {"sample": self.project}, revocations())
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.index = Path(temp.name) / "index"

    def build(self, revision=1, generated_at=STAMP, revoked=None):
        return build_index(self.state.catalog(revision), revoked or self.state.revocations, generated_at, self.key)

    def test_deterministic_signature_and_wire_shapes(self):
        files = self.build()
        self.assertEqual(files, self.build())
        self.assertEqual(set(files), {"root.json", "snapshots/1/catalog.json", "snapshots/1/catalog.json.zst",
                                      "snapshots/1/revocations.json", "snapshots/1/mods/sample.json.zst"})
        root = strict_json(files["root.json"], "test root")
        self.assertEqual(set(root), {"payload", "signature"})
        payload = decode_b64url(root["payload"])
        signature = decode_b64url(root["signature"])
        self.assertEqual(len(signature), 64)
        self.key.public_key().verify(signature, payload)
        verified = install_index(self.index, files, self.key.public_key())
        self.assertEqual(verified.payload_sha256, sha256(payload))
        self.assertEqual(verified.catalog["mods"][0]["internalId"], "sample_mod")
        self.assertIn(b"\xe6\xb5\x8b", files["snapshots/1/catalog.json"])

    def test_rejects_invalid_key_and_tampered_signature(self):
        files = self.build()
        wrong_key = Ed25519PrivateKey.generate().public_key()
        with self.assertRaisesRegex(RegistryError, "signature"):
            verify_root(files["root.json"], wrong_key)
        root = strict_json(files["root.json"], "test root")
        signature = bytearray(decode_b64url(root["signature"]))
        signature[0] ^= 1
        root["signature"] = b64url(bytes(signature))
        with self.assertRaisesRegex(RegistryError, "signature"):
            verify_root(canonical_json(root), self.key.public_key())

    def test_rejects_even_correctly_signed_bad_paths(self):
        payload, _ = verify_root(self.build()["root.json"], self.key.public_key())
        payload["catalogJson"]["path"] = "snapshots/1/another.json"
        data = canonical_json(payload)
        envelope = canonical_json({"payload": b64url(data), "signature": b64url(self.key.sign(data))})
        with self.assertRaisesRegex(RegistryError, "unexpected catalogJson path"):
            verify_root(envelope, self.key.public_key())

    def test_verifier_detects_modified_snapshot_bytes(self):
        snapshot = self.build()
        install_index(self.index, snapshot, self.key.public_key())
        path = self.index / "snapshots/1/catalog.json"
        path.write_bytes(path.read_bytes().replace(b"sample_mod", b"sample_zod"))
        with self.assertRaisesRegex(RegistryError, "SHA-256"):
            verify_index(self.index, self.key.public_key())

    def test_atomic_revoke_and_block_signed_rollback_or_equivocation(self):
        early = self.build()
        install_index(self.index, early, self.key.public_key())
        row = {"projectId": "sample", "version": "1.0.0", "reason": "Test case", "revokedAt": STAMP}
        late = self.build(2, revoked=revocations(row))
        latest = install_index(self.index, late, self.key.public_key())
        self.assertEqual(latest.revocations["revocations"], [row])
        self.assertEqual((self.index / "snapshots/1/catalog.json").read_bytes(), early["snapshots/1/catalog.json"])
        accepted = latest.payload["revision"], latest.payload_sha256
        self.assertEqual(verify_index(self.index, self.key.public_key(), accepted=accepted), latest)
        with self.assertRaisesRegex(RegistryError, "rollback"):
            verify_root(early["root.json"], self.key.public_key(), accepted=accepted)
        with self.assertRaisesRegex(RegistryError, "different payload"):
            verify_root(self.build(2)["root.json"], self.key.public_key(), accepted=accepted)
        with self.assertRaisesRegex(RegistryError, "next snapshot"):
            install_index(self.index, early, self.key.public_key())
        self.assertEqual((self.index / "root.json").read_bytes(), late["root.json"])

    def test_failed_update_leaves_previous_root_active(self):
        first = self.build()
        install_index(self.index, first, self.key.public_key())
        invalid = self.build(2)
        invalid["snapshots/2/catalog.json"] = b"{}"
        with self.assertRaises(RegistryError):
            install_index(self.index, invalid, self.key.public_key())
        self.assertEqual((self.index / "root.json").read_bytes(), first["root.json"])

    def test_interrupted_publication_reuses_identical_immutable_snapshot(self):
        first = self.build()
        install_index(self.index, first, self.key.public_key())
        second = self.build(2)
        for name, data in second.items():
            if name == "root.json":
                continue
            path = self.index / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        with self.assertRaisesRegex(RegistryError, "immutable snapshot"):
            install_index(self.index, self.build(2, revoked=revocations({
                "projectId": "sample", "reason": "Test case", "revokedAt": STAMP,
            })), self.key.public_key())
        self.assertEqual(install_index(self.index, second, self.key.public_key()).payload["revision"], 2)

    def test_base64url_encoding(self):
        self.assertEqual(decode_b64url("_w"), b"\xff")
        for value in ("_w==", "/w", "_x"):
            with self.subTest(value=value), self.assertRaises(RegistryError):
                decode_b64url(value)
