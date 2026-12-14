"""Subject key storage (Dev B superset, aligned with Dev A interfaces).

Keeps Dev A lock/ensure/read contract and adds Dev B status/erase helpers.
No key reactivation after erasure. Caller owns transactions.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


class SubjectKeyErased(Exception):
    """La clé sujet a été effacée ou n'existe pas / ne peut pas être réactivée."""


@dataclass(frozen=True)
class SubjectKeyStatus:
    subject_pseudo: str
    has_key: bool
    created_at: Any = None
    destroyed_at: Any = None


def _crypto():
    # Dev A component. Lazy import keeps this module importable when Dev A crypto
    # module is not present in isolated Dev B test runs.
    from app.domain.privacy_crypto import unwrap_subject_key, wrap_subject_key  # type: ignore

    return wrap_subject_key, unwrap_subject_key


async def lock_subject(conn: Any, subject_pseudo: str) -> None:
    """Sérialise les opérations sur un même sujet dans la transaction appelante."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
    await conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"hk-subject:{subject_pseudo}",),
    )


async def ensure_subject_keys(conn: Any, subject_pseudos: list[str], *, master_key: str) -> dict[str, bytes | None]:
    """Obtient les clés d'un lot en peu d'allers-retours PostgreSQL.

    Les verrous sont acquis par ordre de pseudonyme, identiques à ceux de
    l'effacement. None signifie clé effacée : l'appelant ne doit jamais la
    recréer. Tout se déroule dans la transaction appelante, sans commit.
    """
    if any(not isinstance(pseudo, str) or not pseudo for pseudo in subject_pseudos):
        raise ValueError("invalid subject pseudonym")
    pseudos = sorted(set(subject_pseudos))
    if not pseudos:
        return {}
    await conn.execute(
        "WITH ordered AS MATERIALIZED (SELECT unnest(%s::text[]) AS pseudo ORDER BY pseudo) "
        "SELECT pg_advisory_xact_lock(hashtextextended('hk-subject:' || pseudo, 0)) FROM ordered",
        (pseudos,),
    )
    cursor = await conn.execute(
        "SELECT subject_pseudo, wrapped_key, destroyed_at FROM subject_keys "
        "WHERE subject_pseudo = ANY(%s::text[]) ORDER BY subject_pseudo FOR UPDATE", (pseudos,),
    )
    rows = await cursor.fetchall()
    existing = {row[0]: row for row in rows}
    wrap_subject_key, unwrap_subject_key = _crypto()
    keys: dict[str, bytes | None] = {}
    missing_pseudos: list[str] = []
    missing_wrapped: list[bytes] = []
    for pseudo in pseudos:
        row = existing.get(pseudo)
        if row is None:
            key = os.urandom(32)
            keys[pseudo] = key
            missing_pseudos.append(pseudo)
            missing_wrapped.append(wrap_subject_key(key, master_key=master_key, subject_pseudo=pseudo))
        elif row[1] is None or row[2] is not None:
            keys[pseudo] = None
        else:
            keys[pseudo] = unwrap_subject_key(bytes(row[1]), master_key=master_key, subject_pseudo=pseudo)
    if missing_pseudos:
        await conn.execute(
            "INSERT INTO subject_keys (subject_pseudo, wrapped_key) "
            "SELECT * FROM unnest(%s::text[], %s::bytea[])", (missing_pseudos, missing_wrapped),
        )
    return keys


async def get_subject_status(conn, subject_pseudo: str) -> dict[str, Any] | None:
    """Dev B helper: read status without exposing wrapped key."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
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
    """Obtient ou crée la clé active sous verrou ; ne réactive jamais une clé effacée."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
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
    """Lit la clé active sous le même verrou ; ne recrée jamais."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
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

    Idempotent. Uses same subject xact lock as ensure/read to prevent races.
    Does not touch WORM objects/custody/merkle (V2).
    """
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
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
