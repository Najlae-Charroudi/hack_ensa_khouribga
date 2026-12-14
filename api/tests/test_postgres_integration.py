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


def _signed_batch(now, subject_id=None):
    batch = batch_fixture()
    batch["batch_id"] = str(uuid.uuid4())
    batch["created_at"] = now.isoformat()
    batch["logs"][0]["log_id"] = str(uuid.uuid4())
    if subject_id is not None:
        batch["logs"][0]["subject_id"] = subject_id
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
        await conn.execute(sql.SQL("SET search_path TO {}, public").format(sql.Identifier(schema)))
        migrations = Path(__file__).resolve().parents[2] / "db" / "migrations"
        schema_sql = (migrations / "001_socle.sql").read_text(encoding="utf-8")
        if os.environ.get("HK_TEST_TIMESCALE") != "1":
            # PostgreSQL standard utilise les mêmes tables et contraintes, sans
            # tester l'extension ni la politique de rétention Timescale.
            schema_sql = "\n".join(line for line in schema_sql.splitlines() if not line.startswith((
                "CREATE EXTENSION", "SELECT create_hypertable", "SELECT add_retention_policy",
            )))
        await conn.execute(schema_sql, prepare=False)
        await conn.execute((migrations / "002_archive_staging.sql").read_text(encoding="utf-8"), prepare=False)
        await conn.execute((migrations / "003_archive_event_index.sql").read_text(encoding="utf-8"), prepare=False)
        pool = AsyncConnectionPool(DSN, min_size=1, max_size=6, open=False,
                                   kwargs={"options": f"-csearch_path={schema},public"})
        await pool.open(wait=True)
        try:
            from app.infra.repositories.replication_lock import ReplicationLockLost, try_replication_lock
            lock_batch = uuid.uuid4()
            async with try_replication_lock(pool, lock_batch) as lease:
                assert lease
                async with lease.connection.transaction():
                    await lease.assert_held()
                async with try_replication_lock(pool, lock_batch) as competing:
                    assert competing is False
                # Force uniquement le déverrouillage du verrou créé pour ce test.
                async with lease.connection.transaction():
                    await lease.connection.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (lease.key,))
                    with pytest.raises(ReplicationLockLost):
                        await lease.assert_held()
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
                assert (await (await check.execute("SELECT count(*) FROM archive_event_index")).fetchone())[0] == 1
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
                # La recherche et les feuilles restent disponibles après la
                # disparition simulée des données hot, sans toucher à custody.
                from app.infra.repositories.forensics_repo import search_events, get_batch_leaves
                async with check.transaction():
                    await check.execute("DELETE FROM events WHERE batch_id = %s", (batch["batch_id"],))
                found, total = await search_events(check, q=batch["logs"][0]["log_id"], limit=10, offset=0)
                assert total == 1 and str(found[0]["batch_id"]) == batch["batch_id"]
                assert len(await get_batch_leaves(check, batch["batch_id"])) == 1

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
                from app.domain.storage_service import storage_status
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
                before = await storage_status(pool, clients, bucket=bucket)
                assert all(before["nodes"][node]["replication_lag_seconds"] >= 0 for node in ("n1", "n2", "n3"))
                report = await run_replication_once(app, limit=20)
                assert report["replicated"] == 6, report
                assert report["failed"] == 0, report
                async with pool.connection() as check:
                    assert (await (await check.execute("SELECT count(*) FROM archive_staging")).fetchone())[0] == 0
                    storages = await (await check.execute("SELECT storage FROM custody")).fetchall()
                    for (storage,) in storages:
                        assert all(storage["nodes"][node]["status"] == "ok" for node in ("n1", "n2", "n3"))
                after = await storage_status(pool, clients, bucket=bucket)
                for node in ("n1", "n2", "n3"):
                    assert after["nodes"][node]["healthy"] is True
                    assert after["nodes"][node]["object_count"] == 12
                    assert after["nodes"][node]["version_count"] == 12
                    assert after["nodes"][node]["replication_lag_seconds"] == 0
                assert after["nodes"]["n2"]["object_lock_mode"] == "COMPLIANCE"

                # Recherche après disparition hot, déchiffrement approuvé,
                # effacement transactionnel puis refus de déchiffrement.
                from app.domain.forensics_service import ForensicsError, search_forensics
                from app.domain.erasure_service import erase_subject
                from app.domain.privacy_crypto import pseudonymize_subject
                settings = SimpleNamespace(hmac_key="integration-hmac", master_key="integration-master",
                                           approval_a="approval-A", approval_b="approval-B", jury_token="jury-token")
                headers = {"X-HK-Role": "investigator", "X-HK-Case-ID": "case-private",
                           "X-HK-Reason": "Investigating a security incident with permission",
                           "X-HK-Approval-A": "approval-A", "X-HK-Approval-B": "approval-B"}
                async with pool.connection() as check:
                    async with check.transaction():
                        masked = await search_forensics(check, q=batch["logs"][0]["log_id"], headers=headers,
                                                        settings=settings, minio_store=app.state.minio_store)
                        assert masked["response"]["total"] == 1
                        assert masked["response"]["items"][0]["merkle_proof"]["valid"] is True
                        assert masked["audit"]["case_id"] != headers["X-HK-Case-ID"]
                        assert masked["audit"]["reason"] == "[REDACTED]"
                        by_batch = await search_forensics(check, q=batch["batch_id"], headers=headers,
                                                         settings=settings, minio_store=app.state.minio_store)
                        assert by_batch["response"]["total"] == 1
                        by_ip = await search_forensics(check, q=pseudonymize_subject(batch["logs"][0]["src_ip"], settings.hmac_key),
                                                      headers=headers, settings=settings, minio_store=app.state.minio_store)
                        assert by_ip["response"]["total"] >= 1
                        by_hash = await search_forensics(check, q=batch["payload_hash"], headers=headers,
                                                        settings=settings, minio_store=app.state.minio_store)
                        assert by_hash["response"]["total"] == 1
                        with pytest.raises(ForensicsError) as export_denied:
                            await search_forensics(check, q=batch["batch_id"], headers=headers, settings=settings,
                                                   page=11, page_size=100, minio_store=app.state.minio_store)
                        assert export_denied.value.status_code == 429
                        clear = await search_forensics(check, q=batch["logs"][0]["log_id"], headers=headers,
                                                       settings=settings, minio_store=app.state.minio_store, decrypt=True)
                        assert batch["logs"][0]["subject_id"] in clear["response"]["items"][0]["log"]["content"]
                        pseudo = pseudonymize_subject(batch["logs"][0]["subject_id"], settings.hmac_key)
                        erased = await erase_subject(check, subject_pseudo=pseudo,
                                                     headers={**headers, "Authorization": "Bearer jury-token"}, settings=settings)
                        assert erased["erased"] is True
                        with pytest.raises(ForensicsError):
                            await search_forensics(check, q=batch["logs"][0]["log_id"], headers=headers,
                                                   settings=settings, minio_store=app.state.minio_store, decrypt=True)

                # Simule un N2 injoignable (port fermé), puis son retour.
                # Les serveurs de test réels N1/N2/N3 restent isolés et jetables.
                from urllib3 import PoolManager, Timeout
                down_clients = dict(clients)
                down_clients["n2"] = Minio("127.0.0.1:1", access_key=user, secret_key=password, secure=False,
                                           http_client=PoolManager(timeout=Timeout(connect=0.2, read=0.2), retries=False))
                outage_batch = _signed_batch(datetime.now(timezone.utc))
                outage_result = await ingest_batch(
                    json.dumps(outage_batch).encode(), received_at=datetime.now(timezone.utc), client_ip="127.0.0.1",
                    pool=pool, hmac_key="integration-hmac", master_key="integration-master",
                    generator_fingerprint=hklib.key_fingerprint(outage_batch["public_key"]), pow_window=window,
                )
                assert outage_result.http_code == 202
                app.state.minio_store = MinioStore(down_clients, bucket=bucket)
                failed_report = await run_replication_once(app, limit=20)
                assert failed_report["failed"] == 1, failed_report
                async with pool.connection() as check:
                    outage_state = await (await check.execute("SELECT storage FROM custody WHERE batch_id = %s",
                                                              (outage_result.batch_id,))).fetchone()
                    assert outage_state[0]["nodes"]["n2"]["status"] == "failed"
                    assert outage_state[0]["nodes"]["n1"]["status"] == "ok"
                    assert (await (await check.execute("SELECT count(*) FROM archive_staging WHERE batch_id = %s",
                                                      (outage_result.batch_id,))).fetchone())[0] == 1
                app.state.minio_store = MinioStore(clients, bucket=bucket)
                recovery = await run_replication_once(app, limit=20)
                assert recovery["replicated"] == 1, recovery
                async with pool.connection() as check:
                    assert (await (await check.execute("SELECT count(*) FROM archive_staging WHERE batch_id = %s",
                                                      (outage_result.batch_id,))).fetchone())[0] == 0

                # Perte du backend portant le verrou après un PUT réussi :
                # aucune copie ne doit être déclarée ok et le staging survit.
                lock_loss_batch = _signed_batch(datetime.now(timezone.utc), subject_id="lock-loss-subject")
                lock_loss_result = await ingest_batch(
                    json.dumps(lock_loss_batch).encode(), received_at=datetime.now(timezone.utc), client_ip="127.0.0.1",
                    pool=pool, hmac_key=settings.hmac_key, master_key=settings.master_key,
                    generator_fingerprint=hklib.key_fingerprint(lock_loss_batch["public_key"]), pow_window=window,
                )
                good_store = MinioStore(clients, bucket=bucket)

                class DisconnectAfterPut:
                    def __init__(self):
                        self.triggered = False

                    async def put_object_idempotent(self, node, key, data, *, expected_sha256):
                        result = await good_store.put_object_idempotent(node, key, data, expected_sha256=expected_sha256)
                        if not self.triggered:
                            self.triggered = True
                            lock_key = f"hk-replication:{lock_loss_result.batch_id}"
                            async with pool.connection() as killer:
                                cur = await killer.execute(
                                    "SELECT pid FROM pg_locks WHERE locktype='advisory' AND granted AND objsubid=1 "
                                    "AND classid::bigint = ((hashtextextended(%s, 0) >> 32) & 4294967295) "
                                    "AND objid::bigint = (hashtextextended(%s, 0) & 4294967295)", (lock_key, lock_key),
                                )
                                owner = await cur.fetchone()
                                assert owner is not None
                                assert (await (await killer.execute("SELECT pg_terminate_backend(%s)", (owner[0],))).fetchone())[0]
                        return result

                app.state.minio_store = DisconnectAfterPut()
                interrupted = await run_replication_once(app, limit=20)
                assert interrupted["failed"] == 1, interrupted
                async with pool.connection() as check:
                    state = (await (await check.execute("SELECT storage FROM custody WHERE batch_id = %s",
                                                        (lock_loss_result.batch_id,))).fetchone())[0]
                    assert all(state["nodes"][node]["status"] != "ok" for node in ("n1", "n2", "n3"))
                    assert (await (await check.execute("SELECT count(*) FROM archive_staging WHERE batch_id = %s",
                                                      (lock_loss_result.batch_id,))).fetchone())[0] == 1
                app.state.minio_store = good_store
                assert (await run_replication_once(app, limit=20))["replicated"] == 1

                # Course réelle entre première ingestion et effacement d'un
                # sujet : dans les deux ordres, aucune clé active ne subsiste.
                race_batch = _signed_batch(datetime.now(timezone.utc), subject_id="race-subject")
                race_pseudo = pseudonymize_subject("race-subject", settings.hmac_key)

                async def race_ingest():
                    return await ingest_batch(
                        json.dumps(race_batch).encode(), received_at=datetime.now(timezone.utc), client_ip="127.0.0.1",
                        pool=pool, hmac_key=settings.hmac_key, master_key=settings.master_key,
                        generator_fingerprint=hklib.key_fingerprint(race_batch["public_key"]), pow_window=window,
                    )

                async def race_erase():
                    async with pool.connection() as check:
                        async with check.transaction():
                            return await erase_subject(check, subject_pseudo=race_pseudo,
                                                       headers={**headers, "Authorization": "Bearer jury-token"}, settings=settings)

                race_result, erase_result = await asyncio.gather(race_ingest(), race_erase())
                assert race_result.http_code == 202 and erase_result["erased"]
                async with pool.connection() as check:
                    key_state = await (await check.execute(
                        "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (race_pseudo,)
                    )).fetchone()
                    assert key_state[0] is None and key_state[1] is not None

                # Modifier la version courante N1, puis vérifier la détection
                # et la restauration depuis N2, pas depuis une ancienne version N1.
                import io
                from app.domain.integrity_service import verify_custody_rows
                from app.infra.minio_store import verify_object
                storage = storages[0][0]
                corrupt = b"corrupted archive"
                clients["n1"].put_object(bucket, storage["object_key"], io.BytesIO(corrupt), len(corrupt))
                bad_manifest = b'{"object_sha256":"attacker-controlled"}'
                clients["n1"].put_object(bucket, storage["manifest_key"], io.BytesIO(bad_manifest), len(bad_manifest))
                async with pool.connection() as check:
                    async with check.transaction():
                        integrity = await verify_custody_rows(check, minio_store=app.state.minio_store, limit=100)
                assert integrity["corrupt"] == 1, integrity
                assert integrity["restored"] == 1, integrity
                assert len(integrity["incidents"]) == 2, integrity
                assert await verify_object(app.state.minio_store, "n1", storage["object_key"],
                                           expected_sha256=storage["object_sha256"])
                assert await verify_object(app.state.minio_store, "n1", storage["manifest_key"],
                                           expected_sha256=storage["manifest_sha256"])

                if os.environ.get("HK_TEST_HTTP") == "1":
                    await _exercise_http(pool, schema, bucket, hosts, user, password)
        finally:
            await pool.close()
    finally:
        # Le schéma aléatoire appartient exclusivement à ce test.
        await conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        await conn.close()


async def _exercise_http(pool, schema, bucket, hosts, user, password):
    """Serveur HTTP local réel, avec les mêmes composants PostgreSQL/MinIO."""
    import socket
    import urllib.error
    import urllib.parse
    import urllib.request
    import uvicorn
    from unittest.mock import patch
    from app import main

    batch = _signed_batch(datetime.now(timezone.utc), subject_id="http-integration-subject")
    settings = SimpleNamespace(
        db_dsn=f"{DSN} options=-csearch_path={schema},public", minio_user=user, minio_password=password,
        hmac_key="integration-hmac", master_key="integration-master", jury_token="jury-token",
        approval_a="approval-A", approval_b="approval-B", integrity_interval_s=10,
        generator_key_fingerprint=hklib.key_fingerprint(batch["public_key"]),
    )
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    config = uvicorn.Config(main.app, log_config=None, access_log=False, lifespan="on")
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None

    def request(path, *, payload=None, headers=None):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=payload,
                                     headers=headers or {}, method="POST" if payload is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    with (patch.object(main, "Settings", return_value=settings),
          patch.object(main, "MINIO_HOSTS", dict(zip(("n1", "n2", "n3"), hosts))),
          patch.object(main, "BUCKET", bucket)):
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            for _ in range(100):
                if server.started:
                    break
                if task.done():
                    await task
                await asyncio.sleep(0.05)
            assert server.started
            status, health = await asyncio.to_thread(request, "/health")
            assert status == 200 and health["status"] == "healthy"
            status, accepted = await asyncio.to_thread(request, "/ingest/batch",
                                                       payload=json.dumps(batch).encode(),
                                                       headers={"Content-Type": "application/json"})
            assert status == 202 and accepted["status"] == "pending"
            # Le réveil du worker doit prendre en charge le staging sans action
            # manuelle ; ce délai ne constitue pas une preuve de SLA sous charge.
            for _ in range(100):
                async with pool.connection() as check:
                    count = (await (await check.execute("SELECT count(*) FROM archive_staging WHERE batch_id = %s",
                                                        (batch["batch_id"],))).fetchone())[0]
                if count == 0:
                    break
                await asyncio.sleep(0.1)
            assert count == 0
            status, storage = await asyncio.to_thread(request, "/storage/status")
            assert status == 200 and all(storage["nodes"][node]["healthy"] for node in ("n1", "n2", "n3"))
            investigator = {"X-HK-Role": "investigator", "X-HK-Case-ID": "case-http",
                            "X-HK-Reason": "Investigation of an authorized test incident"}
            query = urllib.parse.urlencode({"q": batch["logs"][0]["log_id"]})
            status, proof = await asyncio.to_thread(request, f"/forensics/search?{query}", headers=investigator)
            assert status == 200 and proof["merkle_proof"]["valid"] is True
            erase_headers = {"Authorization": "Bearer jury-token", "X-HK-Approval-A": "approval-A",
                             "X-HK-Approval-B": "approval-B"}
            status, erased = await asyncio.to_thread(request, "/privacy/erase/http-integration-subject",
                                                     payload=b"", headers=erase_headers)
            assert status == 200 and erased["erased"] is True
            assert "http-integration-subject" not in json.dumps(erased)
        finally:
            server.should_exit = True
            await task
            sock.close()
