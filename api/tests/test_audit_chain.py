import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from tests._stubs import install_crypto_stub
install_crypto_stub()

from app import hklib
from app.domain.audit_chain import build_audit_payload, compute_audit_hash, verify_audit_chain


class AuditChainTests(unittest.TestCase):
    def test_audit_hash_genesis_deterministic(self):
        payload = build_audit_payload(
            action="forensic_search",
            role="investigator",
            case_id="C1",
            reason="authorized investigation case 001",
            result="denied",
            details={"endpoint": "/forensics/search", "http_status": 403},
            at=None,
        )
        payload["at"] = "2026-01-01T00:00:00Z"
        h1 = compute_audit_hash(hklib.GENESIS_HASH, payload)
        h2 = compute_audit_hash(hklib.GENESIS_HASH, payload)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_audit_chain_detects_tamper(self):
        p1 = build_audit_payload(
            action="erase",
            role="jury",
            case_id=None,
            reason="erase approved by two operators",
            result="success",
            details={"subject_pseudo": "abc123", "scope": "subject_key"},
            at=None,
        )
        p1["at"] = "2026-01-01T00:00:00Z"
        e1 = {
            "previous_hash": hklib.GENESIS_HASH,
            "payload": p1,
            "current_hash": compute_audit_hash(hklib.GENESIS_HASH, p1),
        }
        p2 = build_audit_payload(
            action="integrity_restore",
            role="system",
            case_id=None,
            reason="integrity restore after corruption",
            result="success",
            details={"node": "n1", "source": "n2"},
            at=None,
        )
        p2["at"] = "2026-01-01T00:00:01Z"
        e2 = {
            "previous_hash": e1["current_hash"],
            "payload": p2,
            "current_hash": compute_audit_hash(e1["current_hash"], p2),
        }
        self.assertTrue(verify_audit_chain([e1, e2]))
        tampered = {**e2, "payload": {**p2, "result": "failed"}}
        self.assertFalse(verify_audit_chain([e1, tampered]))

    def test_rejects_forbidden_detail_keys(self):
        with self.assertRaises(ValueError):
            build_audit_payload(
                action="erase",
                result="failed",
                details={"subject_id": "raw-person-id"},
            )


if __name__ == "__main__":
    unittest.main()
