from __future__ import annotations

from typing import Any


async def create_integrity_incident(
    conn,
    *,
    batch_id: str | None,
    node: str,
    object_key: str,
    expected_sha256: str | None,
    found_sha256: str | None,
) -> dict[str, Any]:
    """Insert incident matching KIT 001_socle.sql schema (no extra columns)."""
    async with conn.cursor() as cur:
        await cur.execute(
            """
            INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256, status)
            VALUES (%s, %s, %s, %s, %s, 'open')
            RETURNING id, detected_at, batch_id, node, object_key, expected_sha256, found_sha256, status, resolved_at
            """,
            (batch_id, node, object_key, expected_sha256, found_sha256),
        )
        row = await cur.fetchone()
    cols = ["id", "detected_at", "batch_id", "node", "object_key", "expected_sha256", "found_sha256", "status", "resolved_at"]
    return dict(zip(cols, row))


async def resolve_integrity_incident(conn, *, incident_id: int, status: str = "restored") -> None:
    async with conn.cursor() as cur:
        await cur.execute(
            "UPDATE integrity_incidents SET status=%s, resolved_at=now() WHERE id=%s",
            (status, incident_id),
        )


async def list_integrity_incidents(conn, *, limit: int = 100, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    async with conn.cursor() as cur:
        await cur.execute("SELECT COUNT(*) FROM integrity_incidents")
        total = int((await cur.fetchone())[0])
        await cur.execute(
            """
            SELECT id, detected_at, batch_id, node, object_key, expected_sha256, found_sha256, status, resolved_at
            FROM integrity_incidents
            ORDER BY id DESC
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        )
        rows = await cur.fetchall()
    cols = ["id", "detected_at", "batch_id", "node", "object_key", "expected_sha256", "found_sha256", "status", "resolved_at"]
    return [dict(zip(cols, r)) for r in rows], total


async def fetch_custody_for_integrity(conn, *, limit: int = 100) -> list[dict[str, Any]]:
    """Fetch custody rows needed by integrity checks.

    Le lot le plus récent est toujours vérifié à chaque passage (détection
    rapide d'une corruption juste après ingestion) ; le reste tourne par
    ancienneté de dernière vérification.
    """
    async with conn.cursor() as cur:
        await cur.execute(
            """
            SELECT * FROM (
                (SELECT seq, batch_id, source_module, payload_hash, merkle_root, previous_hash, current_hash,
                        created_at, received_at, signature_valid, storage, integrity_status, last_verified_at
                 FROM custody ORDER BY seq DESC LIMIT 1)
                UNION ALL
                (SELECT seq, batch_id, source_module, payload_hash, merkle_root, previous_hash, current_hash,
                        created_at, received_at, signature_valid, storage, integrity_status, last_verified_at
                 FROM custody WHERE seq <> (SELECT max(seq) FROM custody)
                 ORDER BY last_verified_at NULLS FIRST, seq ASC LIMIT %s)
            ) AS rotation
            """,
            (limit,),
        )
        rows = await cur.fetchall()
    cols = [
        "seq", "batch_id", "source_module", "payload_hash", "merkle_root", "previous_hash", "current_hash",
        "created_at", "received_at", "signature_valid", "storage", "integrity_status", "last_verified_at",
    ]
    return [dict(zip(cols, r)) for r in rows]
