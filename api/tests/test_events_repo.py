"""Tests unitaires de l'insertion minimisée des événements."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.domain.merkle import MerkleBatch, build_merkle_batch
from app.infra.repositories.events_repo import insert_events
from tests.test_validation_structure import batch_fixture


class Cursor:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        pass

    def copy(self, sql):
        self.sql = sql
        self.rows = []
        return self

    async def write_row(self, row):
        self.rows.append(row)


class Connection:
    def __init__(self):
        self.value = Cursor()

    def cursor(self):
        return self.value


class EventRepositoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_rows_are_minimized_and_keep_original_leaf(self):
        batch = batch_fixture()
        event = batch["logs"][0]
        event["free_text"] = "password=raw-secret"
        event["action"] = "untrusted-free-text"
        event["source_node"] = "untrusted-node"
        merkle = build_merkle_batch(batch["logs"])
        conn = Connection()
        counts = await insert_events(conn, batch_id=UUID(batch["batch_id"]),
                                     received_at=datetime.now(timezone.utc), logs=batch["logs"],
                                     merkle=merkle, hmac_key="key")
        row = conn.value.rows[0]
        self.assertEqual(row[-2:], (0, merkle.leaves[0]))
        self.assertEqual(counts["password"], 1)
        for secret in (event["src_ip"], event["dst_ip"], event["subject_id"], event["actor"],
                       "raw-secret", "untrusted-free-text", "untrusted-node"):
            self.assertNotIn(secret, str(row))

    async def test_mismatched_leaves_fail_before_writing(self):
        batch = batch_fixture()
        conn = Connection()
        with self.assertRaises(ValueError):
            await insert_events(conn, batch_id=UUID(batch["batch_id"]), received_at=datetime.now(timezone.utc),
                                logs=batch["logs"], merkle=MerkleBatch((), "0" * 64), hmac_key="key")
        self.assertFalse(hasattr(conn.value, "rows"))
