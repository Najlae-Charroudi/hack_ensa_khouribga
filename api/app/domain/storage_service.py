"""État réel des buckets et de la réplication, sans fuite de secrets."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any


NODES = ("n1", "n2", "n3")


def _read_bucket(client: Any, bucket: str, node: str) -> dict[str, Any]:
    """Liste les versions et tailles réelles ; exécuté hors de la boucle asyncio."""
    if not client.bucket_exists(bucket):
        raise ValueError("bucket unavailable")
    count = versions = size = 0
    for obj in client.list_objects(bucket, recursive=True, include_version=True):
        versions += 1
        if getattr(obj, "is_latest", False) and not getattr(obj, "is_delete_marker", False):
            count += 1
            size += obj.size or 0
    mode = None
    if node in ("n2", "n3"):
        config = client.get_object_lock_config(bucket)
        if config.mode == "COMPLIANCE":
            mode = "COMPLIANCE"
    return {"healthy": True, "object_count": count, "version_count": versions, "size_bytes": size,
            "object_lock_mode": mode, "retention_until": None, "measurement_available": True}


async def replication_stats(pool: Any) -> dict[str, dict[str, Any]]:
    """Retard et pending calculés depuis custody, et non depuis la mémoire."""
    result = {}
    async with pool.connection(timeout=2) as conn:
        for node in NODES:
            cur = await conn.execute(
                "SELECT count(*) FILTER (WHERE storage #>> ARRAY['nodes', %s, 'status'] IS DISTINCT FROM 'ok'), "
                "GREATEST(COALESCE(EXTRACT(EPOCH FROM (now() - min(received_at) FILTER "
                "(WHERE storage #>> ARRAY['nodes', %s, 'status'] IS DISTINCT FROM 'ok'))), 0), 0), "
                "max(storage #>> ARRAY['nodes', %s, 'synced_at']) FROM custody", (node, node, node),
            )
            pending, lag, last_sync = await cur.fetchone()
            result[node] = {"pending": int(pending), "lag": float(lag), "last_sync_at": last_sync}
    return result


async def storage_status(pool: Any, clients: dict[str, Any], *, bucket: str = "logs") -> dict[str, Any]:
    """Retourne les données contractuelles ; l'échec DB n'est jamais masqué."""
    replication = await replication_stats(pool)

    async def node_status(node: str) -> tuple[str, dict[str, Any]]:
        try:
            info = await asyncio.wait_for(asyncio.to_thread(_read_bucket, clients[node], bucket, node), timeout=3)
        except Exception:
            # Les champs obligatoires numériques ne permettent pas de représenter
            # une valeur inconnue ; le drapeau explicite empêche une fausse lecture.
            info = {"healthy": False, "object_count": 0, "version_count": 0, "size_bytes": 0,
                    "object_lock_mode": None, "retention_until": None, "measurement_available": False}
        info["replication_lag_seconds"] = replication[node]["lag"]
        info["last_sync_at"] = replication[node]["last_sync_at"]
        return node, info

    nodes = dict(await asyncio.gather(*(node_status(node) for node in NODES)))
    return {"timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "nodes": nodes}
