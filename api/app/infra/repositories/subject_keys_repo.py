from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


class SubjectKeyErased(Exception):
    """La clé sujet a été effacée ou n'existe pas."""


@dataclass(frozen=True)
class SubjectKeyStatus:
    subject_pseudo: str
    has_key: bool
    created_at: Any = None
    destroyed_at: Any = None


def _crypto():
    # Dev A component (PR #3). Imported lazily so Dev B modules remain importable.
    from app.domain.privacy_crypto import unwrap_subject_key, wrap_subject_key  # type: ignore

    return wrap_subject_key, unwrap_subject_key


async def lock_subject(conn: Any, subject_pseudo: str) -> None:
    """Sérialise les opérations sur un même sujet dans la transaction appelante."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym must not be empty")
    # xact-scoped advisory lock (released at commit/rollback) to avoid session lock leaks.
    await conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"hk-subject:{subject_pseudo}",),
    )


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


async def ensure_subject_key(conn: Any, subject_pseudo: str, *, master_key: str) -> tuple[bytes, bool]:
    """Retourne la clé brute active ; crée une clé uniquement pour un nouveau sujet.

    Prend le même verrou sujet que l'effacement (transaction appelante).
    Ne réactive jamais une clé effacée.
    """
    if not subject_pseudo:
        raise ValueError("subject pseudonym must not be empty")
    await lock_subject(conn, subject_pseudo)
    async with conn.cursor() as cur:
        await cur.execute(
            "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
            (subject_pseudo,),
        )
        row = await cur.fetchone()
        if row is not None:
            wrapped_key, destroyed_at = row[0], row[1]
            if wrapped_key is None or destroyed_at is not None:
                raise SubjectKeyErased()
            _, unwrap_subject_key = _crypto()
            return unwrap_subject_key(bytes(wrapped_key), master_key=master_key, subject_pseudo=subject_pseudo), False

        wrap_subject_key, _ = _crypto()
        subject_key = os.urandom(32)
        wrapped = wrap_subject_key(subject_key, master_key=master_key, subject_pseudo=subject_pseudo)
        await cur.execute(
            "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s)",
            (subject_pseudo, wrapped),
        )
    return subject_key, True


async def read_subject_key(conn: Any, subject_pseudo: str, *, master_key: str) -> bytes:
    """Lit une clé existante active sans jamais la recréer."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym must not be empty")
    await lock_subject(conn, subject_pseudo)
    async with conn.cursor() as cur:
        await cur.execute(
            "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
            (subject_pseudo,),
        )
        row = await cur.fetchone()
    if row is None:
        raise SubjectKeyErased()
    wrapped_key, destroyed_at = row[0], row[1]
    if wrapped_key is None or destroyed_at is not None:
        raise SubjectKeyErased()
    _, unwrap_subject_key = _crypto()
    return unwrap_subject_key(bytes(wrapped_key), master_key=master_key, subject_pseudo=subject_pseudo)


async def erase_subject_key(conn, subject_pseudo: str) -> dict[str, Any]:
    """Crypto-erasure: destroy wrapped key material, keep row/timestamps.

    Idempotent: if already erased, keeps destroyed_at and returns current state.
    Uses the same subject transaction lock as ensure/read to prevent reactivation races.
    Does not touch WORM objects/custody/merkle (V2).
    """
    if not subject_pseudo:
        raise ValueError("subject pseudonym must not be empty")
    await lock_subject(conn, subject_pseudo)
    async with conn.cursor() as cur:
        await cur.execute(
            "SELECT subject_pseudo, wrapped_key, created_at, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
            (subject_pseudo,),
        )
        existing = await cur.fetchone()
        if existing is None:
            await cur.execute(
                """
                INSERT INTO subject_keys (subject_pseudo, wrapped_key, created_at, destroyed_at)
                VALUES (%s, NULL, now(), now())
                RETURNING subject_pseudo, (wrapped_key IS NOT NULL) AS has_key, created_at, destroyed_at
                """,
                (subject_pseudo,),
            )
            row = await cur.fetchone()
        else:
            await cur.execute(
                """
                UPDATE subject_keys
                SET wrapped_key = NULL,
                    destroyed_at = COALESCE(destroyed_at, now())
                WHERE subject_pseudo = %s
                RETURNING subject_pseudo, (wrapped_key IS NOT NULL) AS has_key, created_at, destroyed_at
                """,
                (subject_pseudo,),
            )
            row = await cur.fetchone()
    cols = ["subject_pseudo", "has_key", "created_at", "destroyed_at"]
    return dict(zip(cols, row))
