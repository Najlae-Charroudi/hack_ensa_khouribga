"""Test MinIO optionnel sur deux serveurs de test jetables uniquement."""

import asyncio
import hashlib
import io
import os
import sys
import uuid
from pathlib import Path

import pytest
from minio import Minio
from minio.commonconfig import COMPLIANCE, ENABLED
from minio.error import S3Error
from minio.objectlockconfig import DAYS, ObjectLockConfig
from minio.versioningconfig import VersioningConfig

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.infra.minio_store import MinioStore, ObjectConflict, put_object_idempotent, read_object, restore_n1_from_n2


N1 = os.environ.get("HK_TEST_MINIO_N1")
N2 = os.environ.get("HK_TEST_MINIO_N2")
USER = os.environ.get("HK_TEST_MINIO_USER")
PASSWORD = os.environ.get("HK_TEST_MINIO_PASSWORD")
pytestmark = pytest.mark.skipif(not all((N1, N2, USER, PASSWORD)), reason="serveurs MinIO de test non configurés")


def test_minio_versioning_worm_and_restoration():
    asyncio.run(_run())


async def _run():
    n1 = Minio(N1, access_key=USER, secret_key=PASSWORD, secure=False)
    n2 = Minio(N2, access_key=USER, secret_key=PASSWORD, secure=False)
    # Ces buckets et leurs données restent sur des serveurs explicitement
    # jetables ; aucune suppression de données d'un serveur existant.
    bucket = "logs-" + uuid.uuid4().hex
    n1.make_bucket(bucket)
    n1.set_bucket_versioning(bucket, VersioningConfig(ENABLED))
    n2.make_bucket(bucket, object_lock=True)
    n2.set_object_lock_config(bucket, ObjectLockConfig(COMPLIANCE, 1, DAYS))
    store = MinioStore({"n1": n1, "n2": n2, "n3": n2}, bucket=bucket)
    data = b'{"test":"encrypted"}'
    digest = hashlib.sha256(data).hexdigest()
    first = await put_object_idempotent(store, "n2", "batches/test.json", data, expected_sha256=digest)
    second = await put_object_idempotent(store, "n2", "batches/test.json", data, expected_sha256=digest)
    assert first.version_id and second.already_present
    different = b"different"
    with pytest.raises(ObjectConflict):
        await put_object_idempotent(store, "n2", "batches/test.json", different,
                                    expected_sha256=hashlib.sha256(different).hexdigest())
    with pytest.raises(S3Error):
        n2.remove_object(bucket, "batches/test.json", version_id=first.version_id)
    n1.put_object(bucket, "batches/test.json", io.BytesIO(different), len(different))
    restored = await restore_n1_from_n2(store, "batches/test.json", expected_sha256=digest)
    assert restored.version_id
    assert (await read_object(store, "n1", "batches/test.json")).data == data
