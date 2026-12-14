"""Tests unitaires des repositories ; ne remplacent pas les tests PostgreSQL."""

import sys
import unittest
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.infra.repositories.custody_repo import (
    CustodyInput, NodeStorageState, ReplayDetected, append_custody, initial_storage, update_node_storage,
)
from app.infra.repositories.rejections_repo import insert_rejection


class Cursor:
    def __init__(self, value=None):
        self.value = value

    async def fetchone(self):
        return self.value


class FakeConnection:
    def __init__(self, *, replay=False, head=None):
        self.calls = []
        self.replay = replay
        self.head = head

    async def execute(self, query, params=None):
        self.calls.append((query, params))
        if query.startswith("SELECT 1 FROM custody"):
            return Cursor((1,) if self.replay else None)
        if query.startswith("SELECT current_hash"):
            return Cursor((self.head,) if self.head else None)
        return Cursor()


def entry():
    return CustodyInput(
        batch_id=UUID("89b8a6a0-c8c0-417c-8814-db98eab7658c"), source_module="generator",
        key_fingerprint="1" * 64, created_at="2026-01-15T10:00:00Z", event_count=1,
        payload_hash="2" * 64, merkle_root="3" * 64, pow_nonce=12, pow_difficulty=6,
        storage={},
    )


class RepositoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_custody_genesis_and_transaction_lock_order(self):
        conn = FakeConnection()
        item = entry()
        link = await append_custody(conn, item)
        self.assertIn("pg_advisory_xact_lock", conn.calls[0][0])
        self.assertEqual(link.previous_hash, hklib.GENESIS_HASH)
        self.assertEqual(link.current_hash, hklib.custody_hash(
            link.previous_hash, str(item.batch_id), item.payload_hash, item.merkle_root,
            item.created_at, item.source_module, item.pow_nonce, item.pow_difficulty,
        ))
        self.assertTrue(conn.calls[-1][0].startswith("INSERT INTO custody"))
        self.assertEqual(conn.calls[-1][1][8], link.current_hash)

    async def test_existing_head_and_replay(self):
        conn = FakeConnection(head="a" * 64)
        self.assertEqual((await append_custody(conn, entry())).previous_hash, "a" * 64)
        replay = FakeConnection(replay=True)
        with self.assertRaises(ReplayDetected):
            await append_custody(replay, entry())
        self.assertFalse(any(query.startswith("INSERT") for query, _ in replay.calls))

    async def test_rejection_contains_only_pseudonym_and_safe_id(self):
        conn = FakeConnection()
        await insert_rejection(conn, batch_id="not-valid-sensitive-data", source_module="module-secret",
                               client_ip="198.51.100.1", cause="pow", http_code=429, hmac_key="test-key")
        params = conn.calls[0][1]
        self.assertIsNone(params[0])
        self.assertEqual(params[1], hklib.pseudonym("test-key", "module-secret|198.51.100.1", 16))
        self.assertEqual(params[2:], ("pow", 429))
        self.assertNotIn("198.51.100.1", str(params))

    async def test_rejection_invalid_cause_is_not_written(self):
        conn = FakeConnection()
        with self.assertRaises(ValueError):
            await insert_rejection(conn, batch_id=None, source_module=None, client_ip="127.0.0.1",
                                   cause="pow", http_code=422, hmac_key="test-key")
        self.assertEqual(conn.calls, [])

    async def test_initial_storage_and_isolated_node_update(self):
        item = entry()
        storage = initial_storage(item.batch_id, "a" * 64, "b" * 64)
        self.assertEqual(set(storage["nodes"]), {"n1", "n2", "n3"})
        self.assertTrue(all(node["status"] == "pending" for node in storage["nodes"].values()))

        class StorageConnection(FakeConnection):
            async def execute(self, query, params=None):
                self.calls.append((query, params))
                if query.startswith("SELECT storage"):
                    return Cursor((storage,))
                return Cursor()

        conn = StorageConnection()
        state = NodeStorageState("ok", "version-a", "version-b", "a" * 64, "2026-01-01T00:00:00Z")
        await update_node_storage(conn, item.batch_id, "n2", state)
        self.assertIn("FOR UPDATE", conn.calls[0][0])
        self.assertIn("jsonb_set", conn.calls[1][0])
        self.assertEqual(conn.calls[1][1][0], "n2")
        bad = NodeStorageState("ok", None, None, "b" * 64, "2026-01-01T00:00:00Z")
        with self.assertRaises(ValueError):
            await update_node_storage(conn, item.batch_id, "n2", bad)
