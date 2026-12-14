"""Tests de l'adaptateur avec clients simulés, sans garantie runtime MinIO."""

import hashlib
import sys
import unittest
from pathlib import Path

from minio.error import S3Error

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.minio_store import (
    IntegrityMismatch, MinioStore, ObjectConflict, ObjectNotFound,
    put_object_idempotent, read_object, restore_n1_from_n2, verify_object,
)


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
