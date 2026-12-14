import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from tests._stubs import install_crypto_stub
install_crypto_stub()

from app.domain.audit_chain import build_audit_payload, compute_audit_hash


class _FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self._last = None
        self._fetchone = None

    async def execute(self, sql, params=None):
        sqln = " ".join(sql.split())
        self.conn.executed.append((sqln, params))
        if sqln.startswith("SELECT current_hash FROM audit_log"):
            self._fetchone = (self.conn.last_hash,) if self.conn.last_hash else None
        elif sqln.startswith("INSERT INTO audit_log"):
            # params: at,action,role,case_id,reason,result,details_json,previous_hash,current_hash
            at, action, role, case_id, reason, result, details, previous_hash, current_hash = params
            self.conn.last_hash = current_hash
            self.conn.seq += 1
            self._fetchone = (self.conn.seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash)
        else:
            self._fetchone = None

    async def fetchone(self):
        return self._fetchone

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeConn:
    def __init__(self):
        self.executed = []
        self.last_hash = None
        self.seq = 0

    async def execute(self, sql, params=None):
        self.executed.append((" ".join(sql.split()), params))

    def cursor(self):
        return _FakeCursor(self)


class AuditRepoContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_append_uses_advisory_lock_and_chains(self):
        from app.infra.repositories.audit_repo import append_audit_event

        conn = _FakeConn()
        row1 = await append_audit_event(conn, action="erase", result="success", role="jury", details={"subject_pseudo": "abc"}, at=datetime(2026,1,1,tzinfo=timezone.utc))
        row2 = await append_audit_event(conn, action="integrity_restore", result="success", role="system", details={"node": "n1"}, at=datetime(2026,1,1,0,0,1,tzinfo=timezone.utc))

        lock_calls = [c for c in conn.executed if "pg_advisory_xact_lock" in c[0]]
        self.assertEqual(len(lock_calls), 2)
        self.assertEqual(lock_calls[0][1], ("hk_audit_chain",))
        self.assertEqual(row1["previous_hash"], "0" * 64)
        self.assertEqual(row2["previous_hash"], row1["current_hash"])

        # verify hash matches pure computation
        payload = build_audit_payload(action="erase", result="success", role="jury", details={"subject_pseudo": "abc"}, at=datetime(2026,1,1,tzinfo=timezone.utc))
        self.assertEqual(row1["current_hash"], compute_audit_hash("0" * 64, payload))


if __name__ == "__main__":
    unittest.main()
