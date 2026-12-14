from __future__ import annotations

from typing import Any
from uuid import UUID
import re


def _parse_query(q: str) -> dict[str, str]:
    """Minimal safe query parser.

    Supported forms:
    - UUID => log_id
    - key=value pairs separated by ';' or whitespace, keys limited to allowlist
    This is deliberately narrow (no raw SQL from user).
    """
    q = (q or "").strip()
    if not q:
        return {}
    # direct UUID
    try:
        UUID(q)
        return {"log_id": q}
    except Exception:
        pass
    allowed = {"log_id", "action", "event_type", "subject_pseudo", "src_ip_pseudo", "dst_ip_pseudo", "batch_id"}
    out: dict[str, str] = {}
    parts = [p for p in q.replace(";", " ").split() if p]
    for part in parts:
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k in allowed and v:
            out[k] = v
    return out


async def search_events(conn, *, q: str, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    where = []
    params: list[Any] = []
    value = (q or "").strip()
    if not value:
        return [], 0
    try:
        identifier = str(UUID(value))
    except ValueError:
        identifier = None
    if identifier is not None:
        where.append("(log_id = %s OR batch_id = %s)")
        params.extend((identifier, identifier))
    elif re.fullmatch(r"[0-9a-f]{16}", value):
        where.append("(src_ip_pseudo = %s OR dst_ip_pseudo = %s)")
        params.extend((value, value))
    elif re.fullmatch(r"[0-9a-f]{64}", value):
        where.append("(leaf_hash = %s OR batch_id IN (SELECT batch_id FROM custody "
                     "WHERE payload_hash = %s OR merkle_root = %s OR current_hash = %s))")
        params.extend((value, value, value, value))
    else:
        filters = _parse_query(value)
        if not filters:
            return [], 0
        for k, v in filters.items():
            where.append(f"{k} = %s")
            params.append(v)
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    async with conn.cursor() as cur:
        await cur.execute(f"SELECT COUNT(*) FROM archive_event_index {where_sql}", tuple(params))
        total = int((await cur.fetchone())[0])
        await cur.execute(
            f"""
            SELECT log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, dst_ip_pseudo,
                   subject_pseudo, actor_pseudo, action, status, event_type, content_masked, leaf_index, leaf_hash
            FROM archive_event_index
            {where_sql}
            ORDER BY received_at DESC, log_id ASC
            LIMIT %s OFFSET %s
            """,
            tuple(params + [limit, offset]),
        )
        rows = await cur.fetchall()
    cols = [
        "log_id", "batch_id", "event_ts", "source_type", "source_node", "src_ip_pseudo", "dst_ip_pseudo",
        "subject_pseudo", "actor_pseudo", "action", "status", "event_type", "content_masked", "leaf_index", "leaf_hash",
    ]
    return [dict(zip(cols, r)) for r in rows], total


async def get_custody(conn, batch_id: str) -> dict[str, Any] | None:
    async with conn.cursor() as cur:
        await cur.execute(
            """
            SELECT seq, batch_id, source_module, created_at, received_at, event_count, payload_hash,
                   merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, pow_difficulty,
                   storage, integrity_status
            FROM custody WHERE batch_id = %s
            """,
            (batch_id,),
        )
        row = await cur.fetchone()
    if not row:
        return None
    cols = [
        "seq", "batch_id", "source_module", "created_at", "received_at", "event_count", "payload_hash",
        "merkle_root", "previous_hash", "current_hash", "signature_valid", "pow_nonce", "pow_difficulty",
        "storage", "integrity_status",
    ]
    return dict(zip(cols, row))


async def get_batch_leaves(conn, batch_id: str) -> list[str]:
    async with conn.cursor() as cur:
        await cur.execute(
            "SELECT leaf_hash FROM archive_event_index WHERE batch_id = %s ORDER BY leaf_index ASC",
            (batch_id,),
        )
        rows = await cur.fetchall()
    return [r[0] for r in rows]

async def list_custody_chain(conn) -> list[dict[str, Any]]:
    async with conn.cursor() as cur:
        await cur.execute(
            """
            SELECT seq, batch_id, payload_hash, merkle_root, previous_hash, current_hash,
                   created_at, source_module, pow_nonce, pow_difficulty
            FROM custody
            ORDER BY seq ASC
            """
        )
        rows = await cur.fetchall()
    cols = ["seq", "batch_id", "payload_hash", "merkle_root", "previous_hash", "current_hash", "created_at", "source_module", "pow_nonce", "pow_difficulty"]
    return [dict(zip(cols, r)) for r in rows]
