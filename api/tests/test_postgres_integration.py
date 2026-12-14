"""Intégration PostgreSQL optionnelle ; HK_TEST_DB_DSN doit viser une base de test.

Chaque exécution crée un schéma isolé aléatoire. PostgreSQL standard ne teste
pas l'extension ni la rétention TimescaleDB. Ne jamais pointer sur la production.
"""

import asyncio
import base64
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from psycopg import AsyncConnection, sql
from psycopg_pool import AsyncConnectionPool
from starlette.requests import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import hklib
from app.domain.ingest_service import ingest_batch
from app.domain.pow_window import PowWindow
from tests.test_validation_structure import batch_fixture


DSN = os.environ.get("HK_TEST_DB_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="HK_TEST_DB_DSN absent : base de test non configurée")


def _signed_batch(now):
    batch = batch_fixture()
    batch["batch_id"] = str(uuid.uuid4())
    batch["created_at"] = now.isoformat()
    batch["logs"][0]["log_id"] = str(uuid.uuid4())
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    batch["public_key"] = base64.b64encode(public).decode()
    batch["payload_hash"] = hklib.payload_hash(batch["logs"])
    batch["signature"] = base64.b64encode(private.sign(hklib.canonical_json(batch["logs"]), ec.ECDSA(hashes.SHA256()))).decode()
    batch["pow_nonce"] = 0
    while not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], 6):
        batch["pow_nonce"] += 1
    return batch


def test_ingest_concurrent_replay_postgres():
    asyncio.run(_run_ingest_concurrent_replay())


async def _run_ingest_concurrent_replay():
    schema = "hk_test_" + uuid.uuid4().hex
    conn = await AsyncConnection.connect(DSN, autocommit=True)
    try:
        await conn.execute(sql.SQL("CREATE SCHEMA {} ").format(sql.Identifier(schema)))
        await conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        migrations = Path(__file__).resolve().parents[2] / "db" / "migrations"
        schema_sql = (migrations / "001_socle.sql").read_text(encoding="utf-8")
        # La vérification Timescale exige les images officielles ; ce test utilise
        # les mêmes tables et contraintes dans une base PostgreSQL standard.
        schema_sql = "\n".join(line for line in schema_sql.splitlines() if not line.startswith((
            "CREATE EXTENSION", "SELECT create_hypertable", "SELECT add_retention_policy",
        )))
        await conn.execute(schema_sql, prepare=False)
        await conn.execute((migrations / "002_archive_staging.sql").read_text(encoding="utf-8"), prepare=False)
        pool = AsyncConnectionPool(DSN, min_size=1, max_size=6, open=False,
                                   kwargs={"options": f"-csearch_path={schema}"})
        await pool.open(wait=True)
        try:
            now = datetime.now(timezone.utc)
            batch = _signed_batch(now)
            raw = json.dumps(batch).encode()
            window = PowWindow()
            async def send():
                return await ingest_batch(raw, received_at=now, client_ip="127.0.0.1", pool=pool,
                                          hmac_key="integration-hmac", master_key="integration-master",
                                          generator_fingerprint=hklib.key_fingerprint(batch["public_key"]), pow_window=window)
            results = await asyncio.gather(*(send() for _ in range(4)))
            assert sorted(r.http_code for r in results) == [202, 409, 409, 409]
            async with pool.connection() as check:
                row = await (await check.execute(
                    "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM custody), "
                    "(SELECT count(*) FROM archive_staging), (SELECT count(*) FROM rejections)"
                )).fetchone()
                assert row == (1, 1, 1, 3)
                staging = await (await check.execute("SELECT archive_bytes FROM archive_staging")).fetchone()
                archived = bytes(staging[0]).decode()
                for field in ("src_ip", "dst_ip", "subject_id", "actor", "free_text"):
                    assert batch["logs"][0][field] not in archived

            # Une erreur après les insertions custody/events doit tout annuler.
            failing = _signed_batch(now)
            with patch("app.domain.ingest_service.insert_staged_archive", AsyncMock(side_effect=RuntimeError("forced failure"))):
                with pytest.raises(RuntimeError):
                    await ingest_batch(json.dumps(failing).encode(), received_at=now, client_ip="127.0.0.1", pool=pool,
                                       hmac_key="integration-hmac", master_key="integration-master",
                                       generator_fingerprint=hklib.key_fingerprint(failing["public_key"]), pow_window=window)
            async with pool.connection() as check:
                row = await (await check.execute(
                    "SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM custody), "
                    "(SELECT count(*) FROM archive_staging)"
                )).fetchone()
                assert row == (1, 1, 1)

            # Des lots différents restent en chaîne linéaire sous concurrence.
            batches = [_signed_batch(now) for _ in range(4)]
            async def send_other(item):
                return await ingest_batch(json.dumps(item).encode(), received_at=now, client_ip="127.0.0.1", pool=pool,
                                          hmac_key="integration-hmac", master_key="integration-master",
                                          generator_fingerprint=hklib.key_fingerprint(item["public_key"]), pow_window=window)
            results = await asyncio.gather(*(send_other(item) for item in batches))
            assert all(result.http_code == 202 for result in results)
            async with pool.connection() as check:
                rows = await (await check.execute(
                    "SELECT batch_id, payload_hash, merkle_root, previous_hash, current_hash, "
                    "created_at, source_module, pow_nonce, pow_difficulty FROM custody ORDER BY seq"
                )).fetchall()
                assert len(rows) == 5
                previous = hklib.GENESIS_HASH
                for batch_id, payload, root, prev, current, created, source, nonce, difficulty in rows:
                    assert prev == previous
                    assert current == hklib.custody_hash(prev, str(batch_id), payload, root, created, source, nonce, difficulty)
                    previous = current

            # Exerce également la route FastAPI reliée à une vraie base.
            from app.main import app, ingest_batch as ingest_route
            api_batch = _signed_batch(datetime.now(timezone.utc))
            api_body = json.dumps(api_batch).encode()
            app.state.db = pool
            app.state.settings = SimpleNamespace(
                hmac_key="integration-hmac", master_key="integration-master",
                generator_key_fingerprint=hklib.key_fingerprint(api_batch["public_key"]),
            )
            app.state.pow_window = PowWindow()

            def make_request():
                async def receive():
                    return {"type": "http.request", "body": api_body, "more_body": False}
                return Request({"type": "http", "method": "POST", "path": "/ingest/batch", "headers": [],
                                "client": ("127.0.0.1", 1234), "app": app}, receive)

            response = await ingest_route(make_request())
            assert response.status_code == 202
            assert json.loads(response.body)["status"] == "pending"
            response = await ingest_route(make_request())
            assert response.status_code == 409

            # Optionnel : exercice réel du worker avec trois serveurs MinIO
            # jetables ; le test PostgreSQL seul reste utilisable séparément.
            hosts = [os.environ.get(f"HK_TEST_MINIO_{node}") for node in ("N1", "N2", "N3")]
            if all(hosts):
                from minio import Minio
                from minio.commonconfig import COMPLIANCE, ENABLED
                from minio.objectlockconfig import DAYS, ObjectLockConfig
                from minio.versioningconfig import VersioningConfig
                from app.infra.minio_store import MinioStore
                from app.workers import run_replication_once
                user, password = os.environ["HK_TEST_MINIO_USER"], os.environ["HK_TEST_MINIO_PASSWORD"]
                bucket = "logs-" + uuid.uuid4().hex
                clients = {node: Minio(host, access_key=user, secret_key=password, secure=False)
                           for node, host in zip(("n1", "n2", "n3"), hosts)}
                clients["n1"].make_bucket(bucket)
                clients["n1"].set_bucket_versioning(bucket, VersioningConfig(ENABLED))
                for node in ("n2", "n3"):
                    clients[node].make_bucket(bucket, object_lock=True)
                    clients[node].set_object_lock_config(bucket, ObjectLockConfig(COMPLIANCE, 1, DAYS))
                app.state.minio_store = MinioStore(clients, bucket=bucket)
                report = await run_replication_once(app, limit=20)
                assert report["replicated"] == 6, report
                assert report["failed"] == 0, report
                async with pool.connection() as check:
                    assert (await (await check.execute("SELECT count(*) FROM archive_staging")).fetchone())[0] == 0
                    storages = await (await check.execute("SELECT storage FROM custody")).fetchall()
                    for (storage,) in storages:
                        assert all(storage["nodes"][node]["status"] == "ok" for node in ("n1", "n2", "n3"))
                # Modifier la version courante N1, puis vérifier la détection
                # et la restauration depuis N2, pas depuis une ancienne version N1.
                import io
                from app.domain.integrity_service import verify_custody_rows
                from app.infra.minio_store import verify_object
                storage = storages[0][0]
                corrupt = b"corrupted archive"
                clients["n1"].put_object(bucket, storage["object_key"], io.BytesIO(corrupt), len(corrupt))
                async with pool.connection() as check:
                    async with check.transaction():
                        integrity = await verify_custody_rows(check, minio_store=app.state.minio_store, limit=100)
                assert integrity["corrupt"] == 1, integrity
                assert integrity["restored"] == 1, integrity
                assert await verify_object(app.state.minio_store, "n1", storage["object_key"],
                                           expected_sha256=storage["object_sha256"])
        finally:
            await pool.close()
    finally:
        # Le schéma aléatoire appartient exclusivement à ce test.
        await conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        await conn.close()
