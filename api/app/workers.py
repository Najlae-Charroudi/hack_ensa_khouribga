from __future__ import annotations

import asyncio
from typing import Any

from app.domain.integrity_service import verify_custody_rows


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
    """Resync N2/N3 pending objects.

    BLOCKED BY DEV A: requires validated custody.storage contract and a Dev A
    minio_store interface (read/put/verify/resync). No interface is invented here.
    """
    while True:
        try:
            # Intentionally no-op until Dev A provides a validated resync interface.
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass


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
