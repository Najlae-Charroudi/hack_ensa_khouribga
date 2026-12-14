from __future__ import annotations

import asyncio
import inspect
import time
from datetime import datetime, timezone
from typing import Any

from app.domain.integrity_service import verify_custody_rows


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _call_store(store: Any, fn_name: str, /, *args, **kwargs):
    fn = getattr(store, fn_name, None)
    if fn is None:
        raise AttributeError(fn_name)
    # Ne pas intercepter TypeError d'une opération déjà démarrée : un retry
    # pourrait répéter une écriture WORM dont le résultat est incertain.
    if inspect.ismethod(fn):
        return await _maybe_await(fn(*args, **kwargs))
    return await _maybe_await(fn(store, *args, **kwargs))


def _result_version_id(result: Any) -> str | None:
    if result is None:
        return None
    if isinstance(result, dict):
        v = result.get("version_id")
        return str(v) if v is not None else None
    v = getattr(result, "version_id", None)
    return str(v) if v is not None else None


async def _load_custody_storage(conn, batch_id: Any) -> dict[str, Any] | None:
    async with conn.cursor() as cur:
        await cur.execute("SELECT storage FROM custody WHERE batch_id = %s", (batch_id,))
        row = await cur.fetchone()
    if not row or not isinstance(row[0], dict):
        return None
    return row[0]


async def run_replication_once(app: Any, *, limit: int = 20) -> dict[str, Any]:
    """Replicate staged archive+manifest to N1/N2/N3 using Dev A primitives.

    Never deletes staging until all 3 nodes are confirmed ok in custody.storage.
    Uses custody_repo.update_node_storage (Dev A real contract).
    """
    pool = getattr(app.state, "db", None)
    store = getattr(app.state, "minio_store", None)
    if pool is None or store is None:
        return {"status": "blocked", "reason": "missing_pool_or_minio_store", "examined": 0, "replicated": 0, "pending": 0, "failed": 0}

    try:
        from app.infra.repositories import staging_repo  # type: ignore
        from app.infra.repositories.replication_lock import try_replication_lock  # type: ignore
        from app.infra.repositories.custody_repo import NodeStorageState, update_node_storage  # type: ignore
    except Exception:
        return {"status": "blocked", "reason": "dev_a_replication_primitives_missing", "examined": 0, "replicated": 0, "pending": 0, "failed": 0}

    examined = replicated = pending = failed = 0
    async with pool.connection() as conn:
        batch_ids = await staging_repo.list_staged_batch_ids(conn, limit=limit)

    for batch_id in batch_ids:
        examined += 1
        try:
            async with try_replication_lock(pool, batch_id) as acquired:
                if not acquired:
                    pending += 1
                    continue

                async with pool.connection() as conn:
                    staged = await staging_repo.get_staged_archive(conn, batch_id)
                    storage = await _load_custody_storage(conn, batch_id)
                if staged is None or not isinstance(storage, dict):
                    pending += 1
                    continue

                object_key = storage.get("object_key")
                manifest_key = storage.get("manifest_key")
                object_sha = storage.get("object_sha256")
                manifest_sha = storage.get("manifest_sha256")
                if (not isinstance(object_key, str) or not isinstance(manifest_key, str)
                        or object_sha != staged.archive_sha256 or manifest_sha != staged.manifest_sha256):
                    failed += 1
                    continue
                nodes = storage.get("nodes") if isinstance(storage.get("nodes"), dict) else {}

                all_ok = True
                deferred = False
                for node in ("n1", "n2", "n3"):
                    node_state = nodes.get(node) if isinstance(nodes, dict) else None
                    node_state = node_state if isinstance(node_state, dict) else {}
                    # Skip nodes already fully ok
                    if node_state.get("status") == "ok":
                        continue
                    health = getattr(app.state, "storage_health", {})
                    if health.get(node) is False:
                        # Nœud encore en panne : ne pas bloquer N1/N3 ni
                        # marteler des tentatives d'écriture vouées à échouer.
                        all_ok = False
                        deferred = True
                        continue
                    try:
                        async with acquired.connection.transaction():
                            await acquired.assert_held()
                        arch_res = await _call_store(store, "put_object_idempotent", node, object_key, staged.archive_bytes, expected_sha256=object_sha)
                        metrics = getattr(app.state, "metrics", None)
                        if metrics is not None and not getattr(arch_res, "already_present", False):
                            metrics.replication_writes.labels(node=node, result="ok").inc()
                        man_res = await _call_store(store, "put_object_idempotent", node, manifest_key, staged.manifest_bytes, expected_sha256=manifest_sha)
                        if metrics is not None and not getattr(man_res, "already_present", False):
                            metrics.replication_writes.labels(node=node, result="ok").inc()
                        state = NodeStorageState(
                            status="ok",
                            version_id=_result_version_id(arch_res),
                            manifest_version_id=_result_version_id(man_res),
                            sha256=object_sha,
                            synced_at=_utc_now_iso(),
                        )
                        async with acquired.connection.transaction():
                            await acquired.assert_held()
                            await update_node_storage(acquired.connection, batch_id, node, state)
                    except Exception:
                        all_ok = False
                        metrics = getattr(app.state, "metrics", None)
                        if metrics is not None:
                            metrics.replication_writes.labels(node=node, result="failed").inc()
                        try:
                            failed_state = NodeStorageState(
                                status="failed",
                                version_id=node_state.get("version_id"),
                                manifest_version_id=node_state.get("manifest_version_id"),
                                sha256=object_sha,
                                synced_at=node_state.get("synced_at"),
                            )
                            async with acquired.connection.transaction():
                                await acquired.assert_held()
                                await update_node_storage(acquired.connection, batch_id, node, failed_state)
                        except Exception:
                            pass

                # Delete staging only when custody confirms 3 nodes ok (repo checks under lock/tx).
                async with acquired.connection.transaction():
                    await acquired.assert_held()
                    deleted = await staging_repo.delete_staging_if_replicated(acquired.connection, batch_id)
                if deleted:
                    replicated += 1
                elif deferred:
                    pending += 1
                elif all_ok:
                    # all puts succeeded but delete condition not observed; treat as pending
                    pending += 1
                else:
                    failed += 1
        except Exception:
            failed += 1

    return {"status": "ok", "examined": examined, "replicated": replicated, "pending": pending, "failed": failed}


async def integrity_worker(app: Any, *, interval_seconds: int = 10) -> None:
    """Periodic integrity verification worker."""
    while True:
        try:
            started = time.perf_counter()
            minio_store = getattr(app.state, "minio_store", None)
            pool = app.state.db
            async with pool.connection() as conn:
                async with conn.transaction():
                    report = await verify_custody_rows(conn, minio_store=minio_store, limit=100)
            metrics = getattr(app.state, "metrics", None)
            if metrics is not None and report.get("status") in ("ok", "degraded"):
                metrics.integrity_verification_seconds.observe(time.perf_counter() - started)
                if report["status"] == "ok":
                    metrics.integrity_last_verification.set(time.time())
                metrics.integrity_objects_verified.inc(report.get("checked", 0))
                for incident in report.get("incidents", []):
                    metrics.integrity_incidents.inc()
                    metrics.audit_entries.labels(action="integrity_incident", result="detected").inc()
                    if incident.get("status") == "restored":
                        metrics.restorations.labels(source="n2", target="n1").inc()
                        metrics.audit_entries.labels(action="integrity_restore", result="success").inc()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(interval_seconds)


async def replication_worker(app: Any, *, interval_seconds: int = 1) -> None:
    """Réveille immédiatement après ingestion, avec retry périodique durable."""
    wakeup = getattr(app.state, "replication_wakeup", None)
    while True:
        report: dict[str, Any] = {}
        try:
            if wakeup is not None:
                wakeup.clear()
            report = await run_replication_once(app, limit=20)
            # Ne pas plafonner artificiellement un backlog sain à 20 lots/s.
            # En cas d'échec, conserver une pause pour éviter une boucle active.
            if (report.get("examined", 0) >= 20 and report.get("failed", 0) == 0
                    and report.get("pending", 0) == 0 and report.get("replicated", 0) > 0):
                continue
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        # Un arriéré en attente (nœud momentanément indisponible) est réessayé
        # rapidement pour respecter le rattrapage après retour du nœud.
        delay = 1 if (report.get("pending") or report.get("failed")) else interval_seconds
        if wakeup is None:
            await asyncio.sleep(delay)
        else:
            try:
                await asyncio.wait_for(wakeup.wait(), timeout=delay)
            except asyncio.TimeoutError:
                pass


def start_workers(app: Any) -> list[asyncio.Task]:
    settings = getattr(app.state, "settings", None)
    interval = getattr(settings, "integrity_interval_s", 10)
    app.state.replication_wakeup = asyncio.Event()
    tasks = [
        asyncio.create_task(integrity_worker(app, interval_seconds=interval), name="hk-integrity-worker"),
        asyncio.create_task(replication_worker(app, interval_seconds=interval), name="hk-replication-worker"),
    ]
    app.state.worker_tasks = tasks
    return tasks


async def stop_workers(app: Any) -> None:
    tasks = getattr(app.state, "worker_tasks", [])
    for t in tasks:
        t.cancel()
    for t in tasks:
        try:
            await t
        except asyncio.CancelledError:
            pass
