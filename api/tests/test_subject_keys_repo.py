import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.infra.repositories import subject_keys_repo


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self._row = None
        self._rows = []

    async def execute(self, sql, params=None):
        self.conn.calls.append((" ".join(sql.split()), params))
        sqln = " ".join(sql.split())
        if sqln.startswith("SELECT subject_pseudo, (wrapped_key IS NOT NULL)"):
            self._row = self.conn.status_row
        elif "FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE" in sqln:
            self._row = self.conn.key_row
        elif sqln.startswith("INSERT INTO subject_keys (subject_pseudo, wrapped_key, created_at, destroyed_at)"):
            self.conn.inserted = params
            self._row = self.conn.returning_row
        elif sqln.startswith("UPDATE subject_keys SET wrapped_key = NULL"):
            self.conn.updated = params
            self._row = self.conn.returning_row
        elif sqln.startswith("INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES"):
            self.conn.inserted = params
            self._row = None
        else:
            self._row = None

    async def fetchone(self):
        return self._row

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class FakeConn:
    def __init__(self, *, status_row=None, key_row=None, returning_row=None):
        self.calls = []
        self.status_row = status_row
        self.key_row = key_row
        self.returning_row = returning_row
        self.inserted = None
        self.updated = None

    async def execute(self, sql, params=None):
        self.calls.append((" ".join(sql.split()), params))

    def cursor(self):
        return FakeCursor(self)


class SubjectKeysRepoTests(unittest.IsolatedAsyncioTestCase):
    async def test_erase_takes_subject_lock_and_is_idempotent_shape(self):
        conn = FakeConn(returning_row=("subj", False, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
        row = await subject_keys_repo.erase_subject_key(conn, "subj")
        self.assertFalse(row["has_key"])
        # lock must happen before update/insert
        lock_idx = next(i for i,c in enumerate(conn.calls) if "pg_advisory_xact_lock" in c[0])
        write_idx = next(i for i,c in enumerate(conn.calls) if c[0].startswith("UPDATE subject_keys") or c[0].startswith("INSERT INTO subject_keys"))
        self.assertLess(lock_idx, write_idx)

    async def test_get_subject_status_none(self):
        conn = FakeConn(status_row=None)
        row = await subject_keys_repo.get_subject_status(conn, "missing")
        self.assertIsNone(row)

    async def test_ensure_refuses_erased_key(self):
        # wrapped_key NULL means erased
        conn = FakeConn(key_row=(None, "2026-01-01T00:00:00Z"))
        with self.assertRaises(subject_keys_repo.SubjectKeyErased):
            await subject_keys_repo.ensure_subject_key(conn, "subj", master_key="m")

    async def test_read_refuses_missing(self):
        conn = FakeConn(key_row=None)
        with self.assertRaises(subject_keys_repo.SubjectKeyErased):
            await subject_keys_repo.read_subject_key(conn, "subj", master_key="m")

    async def test_ensure_creates_new_key_when_missing(self):
        conn = FakeConn(key_row=None)
        # monkeypatch crypto
        calls = {}
        def fake_wrap(key, *, master_key, subject_pseudo):
            calls['wrap'] = (key, master_key, subject_pseudo)
            return b"wrapped"
        def fake_unwrap(data, *, master_key, subject_pseudo):
            return b"k"*32
        orig = subject_keys_repo._crypto
        subject_keys_repo._crypto = lambda: (fake_wrap, fake_unwrap)
        try:
            key, created = await subject_keys_repo.ensure_subject_key(conn, "subj", master_key="master")
        finally:
            subject_keys_repo._crypto = orig
        self.assertTrue(created)
        self.assertEqual(len(key), 32)
        self.assertEqual(calls['wrap'][1], 'master')
        self.assertIsNotNone(conn.inserted)

    async def test_ensure_does_not_reactivate_destroyed_row(self):
        conn = FakeConn(key_row=(b"wrapped", "2026-01-01T00:00:00Z"))
        orig = subject_keys_repo._crypto
        subject_keys_repo._crypto = lambda: (lambda *a, **k: b"w", lambda *a, **k: b"k"*32)
        try:
            with self.assertRaises(subject_keys_repo.SubjectKeyErased):
                await subject_keys_repo.ensure_subject_key(conn, "subj", master_key="master")
        finally:
            subject_keys_repo._crypto = orig
        # no insert
        self.assertIsNone(conn.inserted)


if __name__ == "__main__":
    unittest.main()
