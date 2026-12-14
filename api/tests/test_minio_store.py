"""Tests de l'adaptateur avec clients simulés, sans garantie runtime MinIO."""

import hashlib
import sys
import unittest
from pathlib import Path

from minio.error import S3Error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.minio_store import (
    IntegrityMismatch, MinioStore, ObjectConflict, ObjectNotFound,
    put_object_idempotent, read_archived_event, read_manifest, read_object, restore_n1_from_n2, verify_object,
)
from app.domain.archive import build_manifest
from app.domain.merkle import build_merkle_batch
from tests.test_validation_structure import batch_fixture
from uuid import UUID
import json


class Response:
    def __init__(self, data, version):
        self.data, self.headers = data, {"x-amz-version-id": version}

    def read(self):
        return self.data

    def close(self):
        pass

    def release_conn(self):
        pass


class FakeMinio:
    def __init__(self):
        self.objects = {}
        self.puts = 0

    def get_object(self, bucket, key, version_id=None):
        versions = self.objects.get((bucket, key), [])
        index = int(version_id) - 1 if version_id else len(versions) - 1
        if index < 0 or index >= len(versions):
            raise S3Error("NoSuchKey", "missing", key, None, None, None)
        return Response(versions[index], str(index + 1))

    def put_object(self, bucket, key, stream, length, content_type):
        data = stream.read()
        assert len(data) == length
        versions = self.objects.setdefault((bucket, key), [])
        versions.append(data)
        self.puts += 1
        return type("Result", (), {"version_id": str(len(versions))})()


class MinioStoreTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.clients = {node: FakeMinio() for node in ("n1", "n2", "n3")}
        self.store = MinioStore(self.clients)
        self.data = b'{"encrypted":"payload"}'
        self.digest = hashlib.sha256(self.data).hexdigest()

    async def test_idempotence_and_conflict(self):
        result = await put_object_idempotent(self.store, "n2", "batch", self.data, expected_sha256=self.digest)
        self.assertFalse(result.already_present)
        self.assertEqual(result.version_id, "1")
        result = await put_object_idempotent(self.store, "n2", "batch", self.data, expected_sha256=self.digest)
        self.assertTrue(result.already_present)
        self.assertEqual(self.clients["n2"].puts, 1)
        other = b"different"
        with self.assertRaises(ObjectConflict):
            await put_object_idempotent(self.store, "n2", "batch", other,
                                        expected_sha256=hashlib.sha256(other).hexdigest())
        self.assertEqual(self.clients["n2"].puts, 1)

    async def test_restore_requires_verified_n2(self):
        await put_object_idempotent(self.store, "n2", "batch", self.data, expected_sha256=self.digest)
        with self.assertRaises(IntegrityMismatch):
            await restore_n1_from_n2(self.store, "batch", expected_sha256="0" * 64)
        self.assertEqual(self.clients["n1"].puts, 0)
        result = await restore_n1_from_n2(self.store, "batch", expected_sha256=self.digest)
        self.assertEqual(result.version_id, "1")
        self.assertTrue(await verify_object(self.store, "n1", "batch", expected_sha256=self.digest))
        self.assertFalse(await verify_object(self.store, "n1", "batch", expected_sha256="0" * 64))

    async def test_missing_and_bad_local_hash(self):
        with self.assertRaises(ObjectNotFound):
            await read_object(self.store, "n1", "missing")
        with self.assertRaises(IntegrityMismatch):
            await put_object_idempotent(self.store, "n1", "batch", self.data, expected_sha256="0" * 64)
        self.assertEqual(self.clients["n1"].puts, 0)

    async def test_verified_manifest_and_archive_event(self):
        batch = batch_fixture()
        merkle = build_merkle_batch(batch["logs"])
        manifest = build_manifest(batch_id=UUID(batch["batch_id"]), created_at=batch["created_at"],
                                  source_module=batch["source_module"], payload_hash="1" * 64,
                                  merkle=merkle, object_sha256="2" * 64,
                                  key_fingerprint="3" * 64, custody_hash="4" * 64)
        await put_object_idempotent(self.store, "n2", "manifest", manifest.data, expected_sha256=manifest.sha256)
        read = await read_manifest(self.store, node="n2", key="manifest", expected_sha256=manifest.sha256)
        self.assertEqual(read["merkle_root"], merkle.root)
        with self.assertRaises(IntegrityMismatch):
            await read_manifest(self.store, node="n2", key="manifest", expected_sha256="0" * 64)
        archive = json.dumps({"format_version": 1, "events": [{"log_id": "masked"}]}).encode()
        digest = hashlib.sha256(archive).hexdigest()
        await put_object_idempotent(self.store, "n2", "archive", archive, expected_sha256=digest)
        self.assertEqual(await read_archived_event(self.store, node="n2", key="archive",
                                                  expected_sha256=digest, leaf_index=0), {"log_id": "masked"})
        with self.assertRaises(ValueError):
            await read_archived_event(self.store, node="n2", key="archive", expected_sha256=digest, leaf_index=1)
