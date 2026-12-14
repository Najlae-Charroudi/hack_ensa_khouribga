"""Orchestration simulée : ne remplace pas les tests transactionnels PostgreSQL."""

import json
import os
import sys
import unittest
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.domain.ingest_service import ingest_batch
from app.domain.pow_window import PowWindow
from app.domain.validation import ValidationResult
from app.infra.repositories.custody_repo import CustodyLink, ReplayDetected
from tests.test_validation_structure import batch_fixture


class Pool:
    def __init__(self):
        self.commits = 0
        self.rollbacks = 0

    @asynccontextmanager
    async def connection(self):
        yield self

    @asynccontextmanager
    async def transaction(self):
        try:
            yield
        except BaseException:
            self.rollbacks += 1
            raise
        else:
            self.commits += 1


class IngestServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.batch = batch_fixture()
        self.raw = json.dumps(self.batch).encode()
        self.pool = Pool()
        self.args = dict(received_at=datetime.now(timezone.utc), client_ip="198.51.100.1", pool=self.pool,
                         hmac_key="hmac", master_key="master", generator_fingerprint="f" * 64,
                         pow_window=PowWindow())

    async def test_valid_batch_commits_everything_before_pending(self):
        validated = ValidationResult(self.batch, None, None, 6)
        with (patch("app.domain.ingest_service.validate_before_replay", AsyncMock(return_value=validated)),
              patch("app.domain.ingest_service.ensure_subject_keys", AsyncMock(side_effect=lambda _conn, pseudos, **_kw: {p: os.urandom(32) for p in pseudos})),
              patch("app.domain.ingest_service.hklib.key_fingerprint", return_value="f" * 64),
              patch("app.domain.ingest_service.append_custody", AsyncMock(return_value=CustodyLink("0" * 64, "c" * 64))),
              patch("app.domain.ingest_service.set_initial_storage", AsyncMock()) as set_storage,
              patch("app.domain.ingest_service.insert_events", AsyncMock()) as insert_events,
              patch("app.domain.ingest_service.insert_staged_archive", AsyncMock()) as stage):
            result = await ingest_batch(self.raw, **self.args)
        self.assertEqual((result.status, result.http_code), ("pending", 202))
        self.assertEqual((self.pool.commits, self.pool.rollbacks), (1, 0))
        set_storage.assert_awaited_once()
        insert_events.assert_awaited_once()
        stage.assert_awaited_once()
        staged = stage.await_args.args[1]
        self.assertNotIn(self.batch["logs"][0]["src_ip"].encode(), staged.archive_bytes)

    async def test_replay_rolls_back_then_records_rejection(self):
        validated = ValidationResult(self.batch, None, None, 6)
        with (patch("app.domain.ingest_service.validate_before_replay", AsyncMock(return_value=validated)),
              patch("app.domain.ingest_service.ensure_subject_keys", AsyncMock(side_effect=lambda _conn, pseudos, **_kw: {p: os.urandom(32) for p in pseudos})),
              patch("app.domain.ingest_service.hklib.key_fingerprint", return_value="f" * 64),
              patch("app.domain.ingest_service.append_custody", AsyncMock(side_effect=ReplayDetected())),
              patch("app.domain.ingest_service.insert_rejection", AsyncMock()) as reject):
            result = await ingest_batch(self.raw, **self.args)
        self.assertEqual((result.cause, result.http_code), ("replay", 409))
        self.assertEqual((self.pool.commits, self.pool.rollbacks), (1, 1))
        reject.assert_awaited_once()

    async def test_validation_rejection_does_not_accept(self):
        rejected = ValidationResult(None, "pow", 429, 6)
        with (patch("app.domain.ingest_service.validate_before_replay", AsyncMock(return_value=rejected)),
              patch("app.domain.ingest_service.append_custody", AsyncMock()) as custody,
              patch("app.domain.ingest_service.insert_rejection", AsyncMock()) as reject):
            result = await ingest_batch(self.raw, **self.args)
        self.assertEqual((result.status, result.http_code), ("rejected", 429))
        custody.assert_not_awaited()
        reject.assert_awaited_once()

    async def test_staging_failure_rolls_back_and_never_returns_202(self):
        validated = ValidationResult(self.batch, None, None, 6)
        with (patch("app.domain.ingest_service.validate_before_replay", AsyncMock(return_value=validated)),
              patch("app.domain.ingest_service.ensure_subject_keys", AsyncMock(side_effect=lambda _conn, pseudos, **_kw: {p: os.urandom(32) for p in pseudos})),
              patch("app.domain.ingest_service.hklib.key_fingerprint", return_value="f" * 64),
              patch("app.domain.ingest_service.append_custody", AsyncMock(return_value=CustodyLink("0" * 64, "c" * 64))),
              patch("app.domain.ingest_service.set_initial_storage", AsyncMock()),
              patch("app.domain.ingest_service.insert_events", AsyncMock()),
              patch("app.domain.ingest_service.insert_staged_archive", AsyncMock(side_effect=RuntimeError("failure")))):
            with self.assertRaises(RuntimeError):
                await ingest_batch(self.raw, **self.args)
        self.assertEqual((self.pool.commits, self.pool.rollbacks), (0, 1))

    async def test_erased_subject_is_not_reactivated(self):
        validated = ValidationResult(self.batch, None, None, 6)
        with (patch("app.domain.ingest_service.validate_before_replay", AsyncMock(return_value=validated)),
              patch("app.domain.ingest_service.ensure_subject_keys", AsyncMock(side_effect=lambda _conn, pseudos, **_kw: {p: None for p in pseudos})),
              patch("app.domain.ingest_service.hklib.key_fingerprint", return_value="f" * 64),
              patch("app.domain.ingest_service.append_custody", AsyncMock(return_value=CustodyLink("0" * 64, "c" * 64))),
              patch("app.domain.ingest_service.set_initial_storage", AsyncMock()),
              patch("app.domain.ingest_service.insert_events", AsyncMock()),
              patch("app.domain.ingest_service.insert_staged_archive", AsyncMock()) as stage):
            result = await ingest_batch(self.raw, **self.args)
        self.assertEqual(result.http_code, 202)
        archived = stage.await_args.args[1].archive_bytes.decode()
        self.assertNotIn(self.batch["logs"][0]["subject_id"], archived)
