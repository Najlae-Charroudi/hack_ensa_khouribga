import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from tests._stubs import install_crypto_stub
install_crypto_stub()

from app import hklib
from app.domain.integrity_logic import decide_integrity, sha256_hex_bytes, verify_custody_chain


class IntegrityLogicTests(unittest.TestCase):
    def test_integrity_match_is_valid(self):
        data = b"archive-bytes"
        digest = sha256_hex_bytes(data)
        d = decide_integrity(expected_sha256=digest, found_sha256=digest)
        self.assertEqual(d.status, "valid")
        self.assertEqual(d.action, "none")

    def test_integrity_mismatch_requests_restore(self):
        d = decide_integrity(expected_sha256="a" * 64, found_sha256="b" * 64)
        self.assertEqual(d.status, "corrupt")
        self.assertEqual(d.action, "restore_from_n2")

    def test_custody_chain_uses_hklib(self):
        row = {
            "previous_hash": hklib.GENESIS_HASH,
            "batch_id": "89b8a6a0-c8c0-417c-8814-db98eab7658c",
            "payload_hash": "b5e7e0346cb9b3786d10622c64cc350ae249e965f237a775ce4e6e4945246e1d",
            "merkle_root": "84bb350593d5cf8f60327812ea504644b7f98e04b4bb6ff8d8f789006a110095",
            "created_at": "2026-01-15T10:00:00Z",
            "source_module": "hk2026-generator-dev",
            "pow_nonce": 120,
            "pow_difficulty": 6,
        }
        row["current_hash"] = hklib.custody_hash(**row)
        self.assertTrue(verify_custody_chain([row]))
        broken = dict(row)
        broken["payload_hash"] = "0" * 64
        self.assertFalse(verify_custody_chain([broken]))


if __name__ == "__main__":
    unittest.main()
