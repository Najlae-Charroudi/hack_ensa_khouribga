from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from app.domain.audit_chain import build_audit_payload, compute_audit_hash


AUDIT_CHAIN_LOCK_KEY = "hk_audit_chain"


def _iso_utc(value: datetime | None) -> str:
    dt = value or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


async def append_audit_event(
    conn,
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
    at: datetime | None = None,
) -> dict[str, Any]:
    """Append an audit_log row atomically.

    Uses pg_advisory_xact_lock(hashtext('hk_audit_chain')) as decided in V2 to
    serialize writers even when the table is empty (SELECT ... FOR UPDATE alone is
    insufficient for the first row). Hash computation + INSERT happen in the same
    DB transaction owned by caller.
    """
    payload = build_audit_payload(
        action=action,
        result=result,
        role=role,
        case_id=case_id,
        reason=reason,
        details=details,
        at=at,
    )
    # Serialize chain writers (works on empty table).
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (AUDIT_CHAIN_LOCK_KEY,))

    async with conn.cursor() as cur:
        await cur.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        row = await cur.fetchone()
        previous_hash = row[0] if row else "0" * 64
        current_hash = compute_audit_hash(previous_hash, payload)

        await cur.execute(
            """
            INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
            RETURNING seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash
            """,
            (
                payload["at"],
                payload["action"],
                payload["role"],
                payload["case_id"],
                payload["reason"],
                payload["result"],
                # psycopg accepts dict adapters; keep canonical payload details
                __import__("json").dumps(payload["details"]),
                previous_hash,
                current_hash,
            ),
        )
        inserted = await cur.fetchone()

    cols = ["seq", "at", "action", "role", "case_id", "reason", "result", "details", "previous_hash", "current_hash"]
    return dict(zip(cols, inserted))


async def list_audit_entries(
    conn,
    *,
    limit: int = 100,
    offset: int = 0,
    action: str | None = None,
    result: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    where = []
    params: list[Any] = []
    if action:
        where.append("action = %s")
        params.append(action)
    if result:
        where.append("result = %s")
        params.append(result)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""

    async with conn.cursor() as cur:
        await cur.execute(f"SELECT COUNT(*) FROM audit_log {where_sql}", tuple(params))
        total = int((await cur.fetchone())[0])
        await cur.execute(
            f"""
            SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash
            FROM audit_log
            {where_sql}
            ORDER BY seq DESC
            LIMIT %s OFFSET %s
            """,
            tuple(params + [limit, offset]),
        )
        rows = await cur.fetchall()
    cols = ["seq", "at", "action", "role", "case_id", "reason", "result", "details", "previous_hash", "current_hash"]
    return [dict(zip(cols, r)) for r in rows], total
