"""Tests isolés du staging ; PostgreSQL réel reste à tester en intégration."""

import hashlib
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.repositories.staging_repo import (
    StagedArchive, StagingIntegrityError, delete_staging_if_replicated,
    get_staged_archive, insert_staged_archive, list_staged_batch_ids,
)


ID = UUID("89b8a6a0-c8c0-417c-8814-db98eab7658c")


def staged():
    archive, manifest = b"encrypted-archive", b"manifest"
    return StagedArchive(ID, archive, hashlib.sha256(archive).hexdigest(), manifest,
                         hashlib.sha256(manifest).hexdigest())


class Cursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    async def fetchone(self):
        return self.row

    async def fetchall(self):
        return self.rows


class Connection:
    def __init__(self, *, row=None, storage=None, exists=True):
        self.calls = []
        self.row = row
        self.storage = storage
        self.exists = exists

    async def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if sql.startswith("SELECT batch_id, archive_bytes"):
            return Cursor(self.row)
        if sql.startswith("SELECT storage"):
            return Cursor((self.storage,) if self.storage is not None else None)
        if sql.startswith("SELECT s.batch_id FROM"):
            return Cursor(rows=[(ID,)])
        if sql.startswith("DELETE"):
            return Cursor((ID,) if self.exists else None)
        return Cursor()


class StagingTests(unittest.IsolatedAsyncioTestCase):
    async def test_insert_checks_hashes_before_writing(self):
        conn = Connection()
        item = staged()
        await insert_staged_archive(conn, item)
        self.assertEqual(conn.calls[0][1][1], item.archive_bytes)
        self.assertNotIn("encrypted-archive", repr(item))
        invalid = StagedArchive(ID, b"tampered", item.archive_sha256, item.manifest_bytes, item.manifest_sha256)
        other = Connection()
        with self.assertRaises(StagingIntegrityError):
            await insert_staged_archive(other, invalid)
        self.assertEqual(other.calls, [])

    async def test_read_verifies_hash_and_handles_missing(self):
        item = staged()
        row = (ID, item.archive_bytes, item.archive_sha256, item.manifest_bytes,
               item.manifest_sha256, datetime.now(timezone.utc))
        self.assertEqual((await get_staged_archive(Connection(row=row), ID)).archive_bytes, item.archive_bytes)
        self.assertIsNone(await get_staged_archive(Connection(), ID))
        broken = list(row)
        broken[3] = b"tampered"
        with self.assertRaises(StagingIntegrityError):
            await get_staged_archive(Connection(row=tuple(broken)), ID)

    async def test_delete_requires_all_nodes_ok(self):
        for statuses, expected in ((("ok", "ok", "ok"), True), (("ok", "pending", "ok"), False),
                                   (("ok", "failed", "ok"), False)):
            storage = {"nodes": {node: {"status": status} for node, status in zip(("n1", "n2", "n3"), statuses)}}
            conn = Connection(storage=storage)
            self.assertEqual(await delete_staging_if_replicated(conn, ID), expected)
            self.assertIn("FOR UPDATE", conn.calls[0][0])
            self.assertEqual(any(sql.startswith("DELETE") for sql, _ in conn.calls), expected)

    async def test_list_requires_positive_limit(self):
        conn = Connection()
        self.assertEqual(await list_staged_batch_ids(conn, limit=2), [ID])
        for limit in (0, -1, True):
            with self.assertRaises(ValueError):
                await list_staged_batch_ids(conn, limit=limit)
