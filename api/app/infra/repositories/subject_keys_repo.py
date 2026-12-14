from __future__ import annotations

from typing import Any


async def get_subject_status(conn, subject_pseudo: str) -> dict[str, Any] | None:
    async with conn.cursor() as cur:
        await cur.execute(
            """
            SELECT subject_pseudo, (wrapped_key IS NOT NULL) AS has_key, created_at, destroyed_at
            FROM subject_keys
            WHERE subject_pseudo = %s
            """,
            (subject_pseudo,),
        )
        row = await cur.fetchone()
    if not row:
        return None
    cols = ["subject_pseudo", "has_key", "created_at", "destroyed_at"]
    return dict(zip(cols, row))


async def erase_subject_key(conn, subject_pseudo: str) -> dict[str, Any]:
    """Crypto-erasure: destroy wrapped key material, keep row/timestamps.

    Idempotent: if already erased, keeps destroyed_at and returns current state.
    Does not touch WORM objects/custody/merkle (V2).
    """
    async with conn.cursor() as cur:
        await cur.execute(
            """
            INSERT INTO subject_keys (subject_pseudo, wrapped_key, created_at, destroyed_at)
            VALUES (%s, NULL, now(), now())
            ON CONFLICT (subject_pseudo) DO UPDATE
            SET wrapped_key = NULL,
                destroyed_at = COALESCE(subject_keys.destroyed_at, now())
            RETURNING subject_pseudo, (wrapped_key IS NOT NULL) AS has_key, created_at, destroyed_at
            """,
            (subject_pseudo,),
        )
        row = await cur.fetchone()
    cols = ["subject_pseudo", "has_key", "created_at", "destroyed_at"]
    return dict(zip(cols, row))
