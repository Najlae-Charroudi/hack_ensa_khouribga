"""Cycle de vie du verrou de réplication avec connexions simulées."""

import sys
import unittest
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.repositories.replication_lock import try_replication_lock


class Cursor:
    def __init__(self, value):
        self.value = value

    async def fetchone(self):
        return (self.value,)


class Connection:
    def __init__(self, acquired=True, unlock=True):
        self.acquired, self.unlock = acquired, unlock
        self.calls, self.closed = [], False

    async def execute(self, sql, params):
        self.calls.append((sql, params))
        return Cursor(self.acquired if "try_advisory" in sql else self.unlock)

    async def commit(self):
        self.calls.append(("commit", None))

    async def close(self):
        self.closed = True


class Pool:
    def __init__(self, conn):
        self.conn, self.returned = conn, False

    async def getconn(self):
        return self.conn

    async def putconn(self, conn):
        assert conn is self.conn
        self.returned = True


class LockTests(unittest.IsolatedAsyncioTestCase):
    async def test_lock_and_unlock_session(self):
        conn = Connection()
        pool = Pool(conn)
        async with try_replication_lock(pool, UUID(int=1)) as acquired:
            self.assertTrue(acquired)
            self.assertEqual(conn.calls[-1][0], "commit")
            self.assertFalse(pool.returned)
        self.assertTrue(pool.returned)
        self.assertFalse(conn.closed)
        self.assertIn("pg_advisory_unlock", conn.calls[-2][0])

    async def test_busy_lock_does_not_unlock(self):
        conn = Connection(acquired=False)
        pool = Pool(conn)
        async with try_replication_lock(pool, UUID(int=1)) as acquired:
            self.assertFalse(acquired)
        self.assertTrue(pool.returned)
        self.assertFalse(any("pg_advisory_unlock" in sql for sql, _ in conn.calls))

    async def test_exception_unlocks_and_discards_connection(self):
        conn = Connection()
        pool = Pool(conn)
        with self.assertRaises(RuntimeError):
            async with try_replication_lock(pool, UUID(int=1)):
                raise RuntimeError("failed")
        self.assertTrue(conn.closed)
        self.assertTrue(pool.returned)
