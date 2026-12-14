from __future__ import annotations

from typing import Any

from app.domain.integrity_logic import decide_integrity, sha256_hex_bytes
from app.infra.repositories import audit_repo, integrity_repo


def _node_object_info(storage: dict[str, Any] | None, node: str) -> dict[str, Any] | None:
    if not isinstance(storage, dict):
        return None
    # Expected shape proposed in V2: {n1:{key,version_id,sha256,status,...}}.
    # This is a Dev A-owned contract; we only read defensively.
    info = storage.get(node)
    return info if isinstance(info, dict) else None


async def verify_custody_rows(
    conn,
    *,
    minio_store: Any = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Verify N1 objects against custody.storage metadata.

    Real MinIO I/O depends on a Dev A-provided minio_store. If unavailable or if
    required interface methods are missing, returns structured 'blocked' (no fake
    verification, no invented interface calls).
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
        n1 = _node_object_info(storage, "n1")
        if not n1 or not n1.get("key") or not n1.get("sha256"):
            # Cannot verify without Dev A-provided metadata; skip safely.
            continue
        key = str(n1["key"])
        expected = str(n1["sha256"]).lower()
        version_id = n1.get("version_id")
        try:
            data = await minio_store.read_object("n1", key, version_id=version_id)
        except Exception:
            # I/O failure is not proof of corruption; skip this row.
            continue
        found = sha256_hex_bytes(data)
        checked += 1
        decision = decide_integrity(expected_sha256=expected, found_sha256=found)
        if decision.status == "valid":
            await conn.execute(
                "UPDATE custody SET integrity_status='valid', last_verified_at=now() WHERE seq=%s",
                (row["seq"],),
            )
            continue

        corrupt += 1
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
            details={"batch_id": str(row.get("batch_id")), "node": "n1", "incident_id": incident["id"]},
        )

        restored_ok = False
        n2 = _node_object_info(storage, "n2")
        if n2 and n2.get("key") and hasattr(minio_store, "restore_n1_from_n2"):
            try:
                restored_ok = bool(await minio_store.restore_n1_from_n2(str(n2["key"]), expected, version_id=n2.get("version_id")))
            except Exception:
                restored_ok = False

        if restored_ok:
            await integrity_repo.resolve_integrity_incident(conn, incident_id=incident["id"], status="restored")
            await conn.execute(
                "UPDATE custody SET integrity_status='restored', last_verified_at=now() WHERE seq=%s",
                (row["seq"],),
            )
            await audit_repo.append_audit_event(
                conn,
                action="integrity_restore",
                result="success",
                role="system",
                case_id=None,
                reason="restored n1 object from n2",
                details={"batch_id": str(row.get("batch_id")), "incident_id": incident["id"], "source": "n2", "target": "n1"},
            )
            restored += 1
            incidents.append({"incident_id": incident["id"], "status": "restored"})
        else:
            await conn.execute(
                "UPDATE custody SET integrity_status='corrupt', last_verified_at=now() WHERE seq=%s",
                (row["seq"],),
            )
            incidents.append({"incident_id": incident["id"], "status": "open"})

    return {"status": "ok", "checked": checked, "corrupt": corrupt, "restored": restored, "incidents": incidents}
