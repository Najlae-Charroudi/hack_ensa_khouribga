import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.domain.forensic_proof import build_forensic_proof


class ForensicProofTests(unittest.TestCase):
    def test_builds_schema_shaped_proof(self):
        p = build_forensic_proof(
            query="ACTION=login",
            log_id="89b8a6a0-c8c0-417c-8814-db98eab7658c",
            content='{"log_id":"x","action":"login"}',
            leaf_hash="a" * 64,
            siblings=[{"position": "right", "hash": "b" * 64}],
            root="c" * 64,
            valid=True,
            batch_id="a60f6707-47e7-4c7e-8d44-efb891d3d201",
            source_module="blue_team",
            received_at="2026-01-15T10:00:00Z",
            storage_nodes=["n1", "n2", "n3"],
            chain_valid=True,
            signature_valid=True,
            integrity_status="valid",
        )
        self.assertEqual(p["query"], "ACTION=login")
        self.assertTrue(p["merkle_proof"]["valid"])
        self.assertEqual(p["custody"]["storage_nodes"], ["n1", "n2", "n3"])

    def test_rejects_invalid_node_or_hash(self):
        with self.assertRaises(ValueError):
            build_forensic_proof(
                query="q",
                log_id="id",
                content="c",
                leaf_hash="zzz",
                siblings=[],
                root="c" * 64,
                valid=True,
                batch_id="b",
                source_module="m",
                received_at="2026-01-15T10:00:00Z",
                storage_nodes=["n1"],
                chain_valid=True,
                signature_valid=True,
                integrity_status="valid",
            )


if __name__ == "__main__":
    unittest.main()
