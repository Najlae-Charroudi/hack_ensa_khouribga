"""Tests unitaires ; les courses réelles exigent PostgreSQL."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.repositories.subject_keys_repo import SubjectKeyErased, ensure_subject_key, read_subject_key


class Cursor:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        pass

    async def execute(self, sql, params=None):
        self.conn.calls.append((sql, params))

    async def fetchone(self):
        return self.conn.row


class Connection:
    def __init__(self, row=None):
        self.row = row
        self.calls = []

    async def execute(self, sql, params=None):
        self.calls.append((sql, params))

    def cursor(self):
        return Cursor(self)


class SubjectKeyTests(unittest.IsolatedAsyncioTestCase):
    async def test_create_and_reuse(self):
        conn = Connection()
        key, created = await ensure_subject_key(conn, "pseudo", master_key="master")
        self.assertTrue(created)
        self.assertEqual(len(key), 32)
        self.assertIn("pg_advisory_xact_lock", conn.calls[0][0])
        wrapped = conn.calls[-1][1][1]
        self.assertNotIn(key, wrapped)
        existing = Connection(row=(wrapped, None))
        same, created = await ensure_subject_key(existing, "pseudo", master_key="master")
        self.assertFalse(created)
        self.assertEqual(same, key)
        self.assertEqual(await read_subject_key(existing, "pseudo", master_key="master"), key)

    async def test_erased_key_never_recreated(self):
        conn = Connection(row=(None, "destroyed"))
        with self.assertRaises(SubjectKeyErased):
            await ensure_subject_key(conn, "pseudo", master_key="master")
        self.assertFalse(any(sql.startswith("INSERT") for sql, _ in conn.calls))

    async def test_missing_read_is_not_created(self):
        conn = Connection()
        with self.assertRaises(SubjectKeyErased):
            await read_subject_key(conn, "pseudo", master_key="master")
        self.assertFalse(any(sql.startswith("INSERT") for sql, _ in conn.calls))
