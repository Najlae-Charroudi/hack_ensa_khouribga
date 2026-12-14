from __future__ import annotations

import inspect
from typing import Any

from app.domain.integrity_logic import decide_integrity, sha256_hex_bytes
from app.infra.repositories import audit_repo, integrity_repo


def _node_objects(storage: dict[str, Any] | None, node: str) -> list[dict[str, Any]]:
    """Normalize custody.storage into a list of verifiable objects.

    Supports Dev B provisional shape: {n1:{key,version_id,sha256,status}}
    and Dev A/contract-style shape: {nodes:{n1:{archive:{...}, manifest:{...}, status}}}
    or {n1:{archive:{...}, manifest:{...}}}. Unknown shapes are ignored defensively.
    """
    if not isinstance(storage, dict):
        return []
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


async def _read_object_bytes(minio_store: Any, node: str, key: str, *, version_id: str | None) -> bytes:
    """Support Dev A function-style module/wrapper and legacy object-method style."""
    read = getattr(minio_store, "read_object", None)
    if read is None:
        raise AttributeError("minio_store.read_object missing")
    try:
        params = list(inspect.signature(read).parameters.keys())
    except Exception:
        params = []
    # Bound/instance method style: read_object(node,key,version_id=...)
    if params and params[0] in {"self", "node"}:
        out = read(node, key, version_id=version_id)
    else:
        # function/wrapper style: read_object(store,node,key,version_id=...)
        out = read(minio_store, node, key, version_id=version_id)
    obj = await out if inspect.isawaitable(out) else out
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    data = getattr(obj, "data", None)
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError("unsupported read_object return type")


async def _restore_from_n2(minio_store: Any, key: str, *, expected_sha256: str, version_id: str | None) -> bool:
    restore = getattr(minio_store, "restore_n1_from_n2", None)
    if restore is None:
        return False
    try:
        params = list(inspect.signature(restore).parameters.keys())
    except Exception:
        params = []
    kwargs = {"expected_sha256": expected_sha256}
    if "version_id" in params:
        kwargs["version_id"] = version_id
    if params and params[0] in {"self", "key", "n2_key"}:
        out = restore(key, **kwargs)
    else:
        out = restore(minio_store, key, **kwargs)
    res = await out if inspect.isawaitable(out) else out
    if isinstance(res, bool):
        return res
    return res is not None


async def verify_custody_rows(
    conn,
    *,
    minio_store: Any = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Verify N1 custody objects against expected hashes.

    Real MinIO I/O depends on a Dev A-provided minio_store (module or adapter).
    If unavailable, returns structured 'blocked' (no fake verification).
    """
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

    checked = 0
    corrupt = 0
    restored = 0
    incidents: list[dict[str, Any]] = []
    for row in rows:
        storage = row.get("storage") if isinstance(row.get("storage"), dict) else {}
        objects = _node_objects(storage, "n1")
        if not objects:
            continue

        row_corrupt = False
        row_restore_failed = False
        row_verified = 0
        row_io_errors = 0
        for obj in objects:
            key = obj["key"]
            expected = obj["sha256"]
            version_id = obj.get("version_id")
            try:
                data = await _read_object_bytes(minio_store, "n1", key, version_id=version_id)
            except Exception:
                # I/O failure is not proof of corruption.
                row_io_errors += 1
                continue
            found = sha256_hex_bytes(data)
            checked += 1
            row_verified += 1
            decision = decide_integrity(expected_sha256=expected, found_sha256=found)
            if decision.status == "valid":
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
                details={"batch_id": str(row.get("batch_id")), "node": "n1", "incident_id": incident["id"], "object_kind": obj["kind"]},
            )

            restored_ok = False
            n2_objects = _node_objects(storage, "n2")
            n2_match = next((x for x in n2_objects if x["kind"] == obj["kind"] and x["sha256"].lower() == expected), None)
            n2_key = n2_match["key"] if n2_match else key
            n2_version = n2_match.get("version_id") if n2_match else version_id
            try:
                restored_ok = await _restore_from_n2(minio_store, n2_key, expected_sha256=expected, version_id=n2_version)
            except Exception:
                restored_ok = False

            if restored_ok:
                await integrity_repo.resolve_integrity_incident(conn, incident_id=incident["id"], status="restored")
                await audit_repo.append_audit_event(
                    conn,
                    action="integrity_restore",
                    result="success",
                    role="system",
                    case_id=None,
                    reason="restored n1 object from n2",
                    details={"batch_id": str(row.get("batch_id")), "incident_id": incident["id"], "source": "n2", "target": "n1", "object_kind": obj["kind"]},
                )
                incidents.append({"incident_id": incident["id"], "status": "restored", "object_kind": obj["kind"]})
            else:
                row_restore_failed = True
                incidents.append({"incident_id": incident["id"], "status": "open", "object_kind": obj["kind"]})

        if row_corrupt:
            corrupt += 1
            if not row_restore_failed:
                restored += 1
                await conn.execute(
                    "UPDATE custody SET integrity_status='restored', last_verified_at=now() WHERE seq=%s",
                    (row["seq"],),
                )
            else:
                await conn.execute(
                    "UPDATE custody SET integrity_status='corrupt', last_verified_at=now() WHERE seq=%s",
                    (row["seq"],),
                )
        elif row_verified == len(objects) and row_io_errors == 0:
            await conn.execute(
                "UPDATE custody SET integrity_status='valid', last_verified_at=now() WHERE seq=%s",
                (row["seq"],),
            )
        # else: partial/IO-only verification -> do not overwrite status with "valid"

    return {"status": "ok", "checked": checked, "corrupt": corrupt, "restored": restored, "incidents": incidents}
