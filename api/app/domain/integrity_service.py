from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Any

from app.domain.integrity_logic import decide_integrity, sha256_hex_bytes
from app.infra.repositories import audit_repo, integrity_repo


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_storage(storage: Any) -> dict[str, Any] | None:
    if not isinstance(storage, dict):
        return None
    # Dev A real schema: format_version/object_key/manifest_key/object_sha256/manifest_sha256/nodes
    if "object_key" in storage and "manifest_key" in storage and isinstance(storage.get("nodes"), dict):
        return storage
    # Legacy/dev-b flat or nested forms
    return storage


def _node_objects_from_dev_a(storage: dict[str, Any], node: str) -> list[dict[str, Any]]:
    nodes = storage.get("nodes")
    if not isinstance(nodes, dict):
        return []
    node_state = nodes.get(node)
    if not isinstance(node_state, dict):
        return []
    object_key = storage.get("object_key")
    manifest_key = storage.get("manifest_key")
    object_sha = storage.get("object_sha256")
    manifest_sha = storage.get("manifest_sha256")
    out: list[dict[str, Any]] = []
    if isinstance(object_key, str) and isinstance(object_sha, str):
        out.append({
            "kind": "archive",
            "key": object_key,
            "sha256": object_sha.lower(),
            "version_id": node_state.get("version_id"),
            "node_status": node_state.get("status"),
        })
    if isinstance(manifest_key, str) and isinstance(manifest_sha, str):
        out.append({
            "kind": "manifest",
            "key": manifest_key,
            "sha256": manifest_sha.lower(),
            "version_id": node_state.get("manifest_version_id"),
            "node_status": node_state.get("status"),
        })
    return out


def _node_objects_legacy(storage: dict[str, Any], node: str) -> list[dict[str, Any]]:
    node_info = storage.get(node)
    nodes = storage.get("nodes")
    if node_info is None and isinstance(nodes, dict):
        node_info = nodes.get(node)
    if not isinstance(node_info, dict):
        return []
    objects: list[dict[str, Any]] = []
    for name in ("archive", "manifest"):
        obj = node_info.get(name)
        if isinstance(obj, dict) and obj.get("key") and obj.get("sha256"):
            objects.append({
                "kind": name,
                "key": str(obj["key"]),
                "sha256": str(obj["sha256"]).lower(),
                "version_id": obj.get("version_id"),
                "node_status": node_info.get("status"),
            })
    if objects:
        return objects
    if node_info.get("key") and node_info.get("sha256"):
        return [{
            "kind": "object",
            "key": str(node_info["key"]),
            "sha256": str(node_info["sha256"]).lower(),
            "version_id": node_info.get("version_id"),
            "node_status": node_info.get("status"),
        }]
    return []


def _node_objects(storage: dict[str, Any] | None, node: str) -> list[dict[str, Any]]:
    storage = _normalize_storage(storage)
    if not isinstance(storage, dict):
        return []
    objs = _node_objects_from_dev_a(storage, node)
    if objs:
        return objs
    return _node_objects_legacy(storage, node)


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _read_object_bytes(minio_store: Any, node: str, key: str, *, version_id: str | None) -> bytes:
    read = getattr(minio_store, "read_object", None)
    if read is None:
        raise AttributeError("minio_store.read_object missing")
    try:
        params = list(inspect.signature(read).parameters.keys())
    except Exception:
        params = []
    if params and params[0] in {"self", "node"}:
        obj = await _maybe_await(read(node, key, version_id=version_id))
    else:
        obj = await _maybe_await(read(minio_store, node, key, version_id=version_id))
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    data = getattr(obj, "data", None)
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError("unsupported read_object return type")


async def _restore_from_n2(minio_store: Any, key: str, *, expected_sha256: str) -> Any:
    restore = getattr(minio_store, "restore_n1_from_n2", None)
    if restore is None:
        return None
    try:
        params = list(inspect.signature(restore).parameters.keys())
    except Exception:
        params = []
    kwargs = {"expected_sha256": expected_sha256}
    if params and params[0] in {"self", "key", "n2_key"}:
        return await _maybe_await(restore(key, **kwargs))
    return await _maybe_await(restore(minio_store, key, **kwargs))


def _result_version_id(result: Any) -> str | None:
    if result is None:
        return None
    if isinstance(result, dict):
        v = result.get("version_id")
        return str(v) if v is not None else None
    v = getattr(result, "version_id", None)
    return str(v) if v is not None else None


async def _update_node_state(conn, *, batch_id: str, node: str, status: str, archive_sha256: str | None, version_id: str | None, manifest_version_id: str | None, existing: dict[str, Any] | None) -> bool:
    """Update custody.storage node state using Dev A repo when available.

    Returns True if updated. No-op/False when contract unavailable.
    """
    if not batch_id or not archive_sha256:
        return False
    try:
        from app.infra.repositories.custody_repo import NodeStorageState, update_node_storage  # type: ignore
    except Exception:
        return False
    try:
        state = NodeStorageState(
            status=status,
            version_id=version_id if version_id is not None else (existing or {}).get("version_id"),
            manifest_version_id=manifest_version_id if manifest_version_id is not None else (existing or {}).get("manifest_version_id"),
            sha256=archive_sha256,
            synced_at=_utc_now_iso() if status == "ok" else (existing or {}).get("synced_at"),
        )
        await update_node_storage(conn, batch_id, node, state)
        return True
    except Exception:
        return False


async def verify_custody_rows(
    conn,
    *,
    minio_store: Any = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Verify N1 custody objects against expected hashes (Dev A schema aware)."""
    rows = await integrity_repo.fetch_custody_for_integrity(conn, limit=limit)
    if minio_store is None or not hasattr(minio_store, "read_object"):
        return {
            "status": "blocked",
            "reason": "minio_store_dependency_missing",
            "checked": 0,
            "corrupt": 0,
            "restored": 0,
            "incidents": [],
        }

    checked = corrupt = restored = problems = 0
    incidents: list[dict[str, Any]] = []
    for row in rows:
        storage = row.get("storage") if isinstance(row.get("storage"), dict) else {}
        objects = _node_objects(storage, "n1")
        if not objects:
            problems += 1
            continue

        row_corrupt = False
        row_restore_failed = False
        row_verified = 0
        row_io_errors = 0
        restored_versions: dict[str, str | None] = {"archive": None, "manifest": None}
        existing_node = ((storage.get("nodes") or {}) if isinstance(storage.get("nodes"), dict) else {}).get("n1")
        existing_node = existing_node if isinstance(existing_node, dict) else None

        for obj in objects:
            key = obj["key"]
            expected = obj["sha256"]
            # Vérifier la version courante N1 : une ancienne version saine ne
            # doit pas masquer une corruption de la version visible actuelle.
            version_id = None
            kind = obj.get("kind", "object")
            try:
                data = await _read_object_bytes(minio_store, "n1", key, version_id=version_id)
            except Exception:
                row_io_errors += 1
                continue
            found = sha256_hex_bytes(data)
            checked += 1
            row_verified += 1
            if decide_integrity(expected_sha256=expected, found_sha256=found).status == "valid":
                if kind in restored_versions and version_id is not None:
                    restored_versions[kind] = str(version_id)
                continue

            row_corrupt = True
            incident = await integrity_repo.create_integrity_incident(
                conn,
                batch_id=str(row["batch_id"]) if row.get("batch_id") else None,
                node="n1",
                object_key=key,
                expected_sha256=expected,
                found_sha256=found,
            )
            await audit_repo.append_audit_event(
                conn,
                action="integrity_incident",
                result="detected",
                role="system",
                case_id=None,
                reason="integrity hash mismatch detected on n1",
                details={"batch_id": str(row.get("batch_id")), "node": "n1", "incident_id": incident["id"], "object_kind": kind},
            )

            restored_ok = False
            restore_result = None
            try:
                restore_result = await _restore_from_n2(minio_store, key, expected_sha256=expected)
                restored_ok = restore_result is not None
            except Exception:
                restored_ok = False

            if restored_ok:
                if kind in restored_versions:
                    restored_versions[kind] = _result_version_id(restore_result)
                await integrity_repo.resolve_integrity_incident(conn, incident_id=incident["id"], status="restored")
                await audit_repo.append_audit_event(
                    conn,
                    action="integrity_restore",
                    result="success",
                    role="system",
                    case_id=None,
                    reason="restored n1 object from n2",
                    details={"batch_id": str(row.get("batch_id")), "incident_id": incident["id"], "source": "n2", "target": "n1", "object_kind": kind},
                )
                incidents.append({"incident_id": incident["id"], "status": "restored", "object_kind": kind})
            else:
                row_restore_failed = True
                incidents.append({"incident_id": incident["id"], "status": "open", "object_kind": kind})

        archive_sha = storage.get("object_sha256") if isinstance(storage.get("object_sha256"), str) else None
        batch_id = str(row["batch_id"]) if row.get("batch_id") else ""
        if row_corrupt:
            corrupt += 1
            if not row_restore_failed and row_io_errors == 0 and row_verified == len(objects):
                restored += 1
                await conn.execute("UPDATE custody SET integrity_status='restored', last_verified_at=now() WHERE seq=%s", (row["seq"],))
                await _update_node_state(conn, batch_id=batch_id, node="n1", status="ok", archive_sha256=archive_sha, version_id=restored_versions["archive"], manifest_version_id=restored_versions["manifest"], existing=existing_node)
            else:
                problems += 1
                await conn.execute("UPDATE custody SET integrity_status='corrupt', last_verified_at=now() WHERE seq=%s", (row["seq"],))
                await _update_node_state(conn, batch_id=batch_id, node="n1", status="failed", archive_sha256=archive_sha, version_id=restored_versions["archive"], manifest_version_id=restored_versions["manifest"], existing=existing_node)
        elif row_verified == len(objects) and row_io_errors == 0:
            await conn.execute("UPDATE custody SET integrity_status='valid', last_verified_at=now() WHERE seq=%s", (row["seq"],))
            # keep versions if known
            for obj in objects:
                if obj.get("kind") in restored_versions and obj.get("version_id") is not None:
                    restored_versions[obj["kind"]] = str(obj["version_id"])
            await _update_node_state(conn, batch_id=batch_id, node="n1", status="ok", archive_sha256=archive_sha, version_id=restored_versions["archive"], manifest_version_id=restored_versions["manifest"], existing=existing_node)
        # partial I/O: do not overwrite status
        if row_io_errors:
            problems += 1

    return {"status": "degraded" if problems else "ok", "checked": checked, "corrupt": corrupt,
            "restored": restored, "incomplete": problems, "incidents": incidents}
