from __future__ import annotations

import asyncio
from typing import Any

from app.domain.integrity_service import verify_custody_rows


async def _maybe_await(value: Any) -> Any:
    if asyncio.iscoroutine(value):
        return await value
    return value


async def _call_store(store: Any, fn_name: str, /, *args, **kwargs):
    fn = getattr(store, fn_name, None)
    if fn is None:
        raise AttributeError(fn_name)
    try:
        # method style
        return await _maybe_await(fn(*args, **kwargs))
    except TypeError:
        # function style: fn(store, ...)
        return await _maybe_await(fn(store, *args, **kwargs))


async def run_replication_once(app: Any, *, limit: int = 20) -> dict[str, Any]:
    """Best-effort replication of staged archives/manifests.

    Reuses Dev A primitives when present (staging_repo, replication_lock, minio_store).
    If required interfaces are missing, returns a structured blocked/no-op report.
    Never deletes staging unless archive+manifest are confirmed OK on N1/N2/N3.
    """
    pool = getattr(app.state, "db", None)
    store = getattr(app.state, "minio_store", None)
    if pool is None or store is None:
        return {"status": "blocked", "reason": "missing_pool_or_minio_store", "examined": 0, "replicated": 0, "pending": 0, "failed": 0}

    try:
        from app.infra.repositories import staging_repo  # type: ignore
        from app.infra.repositories.replication_lock import try_replication_lock  # type: ignore
    except Exception:
        return {"status": "blocked", "reason": "dev_a_replication_primitives_missing", "examined": 0, "replicated": 0, "pending": 0, "failed": 0}

    # custody.storage updater is a shared contract; do not invent it.
    try:
        from app.infra.repositories import custody_repo as _custody_repo  # type: ignore
    except Exception:
        _custody_repo = None
    if _custody_repo is None or not hasattr(_custody_repo, "update_replication_status"):
        return {"status": "blocked", "reason": "custody_storage_update_contract_missing", "examined": 0, "replicated": 0, "pending": 0, "failed": 0}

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
                if staged is None:
                    continue
                # Copy archive + manifest to all nodes idempotently.
                all_ok = True
                for node in ("n1", "n2", "n3"):
                    for kind, key, data, digest in (
                        ("archive", f"archives/{batch_id}.json", staged.archive_bytes, staged.archive_sha256),
                        ("manifest", f"manifests/{batch_id}.json", staged.manifest_bytes, staged.manifest_sha256),
                    ):
                        try:
                            await _call_store(store, "put_object_idempotent", node, key, data, expected_sha256=digest)
                        except Exception:
                            all_ok = False
                if not all_ok:
                    failed += 1
                    continue
                # Only delete staging when custody/storage confirms all nodes ok.
                async with pool.connection() as conn:
                    async with conn.transaction():
                        # update_replication_status signature is contract-dependent; call defensively by name.
                        await _custody_repo.update_replication_status(conn, batch_id=batch_id, nodes=("n1", "n2", "n3"), status="ok")
                        deleted = await staging_repo.delete_staging_if_replicated(conn, batch_id)
                if deleted:
                    replicated += 1
                else:
                    pending += 1
        except Exception:
            failed += 1
    return {"status": "ok", "examined": examined, "replicated": replicated, "pending": pending, "failed": failed}


async def integrity_worker(app: Any, *, interval_seconds: int = 10) -> None:
    """Periodic integrity verification worker.

    Depends on Dev A minio_store in app.state.minio_store (not created here).
    Uses app.state.db pool from KIT main lifespan.
    """
    while True:
        try:
            minio_store = getattr(app.state, "minio_store", None)
            pool = app.state.db
            async with pool.connection() as conn:
                async with conn.transaction():
                    await verify_custody_rows(conn, minio_store=minio_store, limit=100)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Never crash process; metrics/logging wiring is shared (main.py) concern.
            pass
        await asyncio.sleep(interval_seconds)


async def replication_worker(app: Any, *, interval_seconds: int = 10) -> None:
    """Resync staged objects to N1/N2/N3 when Dev A interfaces are available."""
    while True:
        try:
            await run_replication_once(app, limit=20)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(interval_seconds)


def start_workers(app: Any) -> list[asyncio.Task]:
    settings = getattr(app.state, "settings", None)
    interval = getattr(settings, "integrity_interval_s", 10)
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
