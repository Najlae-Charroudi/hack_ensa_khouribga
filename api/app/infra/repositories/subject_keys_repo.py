"""Clés sujet protégées, sans commit autonome ni cache de clés."""

from __future__ import annotations

import os
from typing import Any

from app.domain.privacy_crypto import unwrap_subject_key, wrap_subject_key


class SubjectKeyErased(Exception):
    """Une clé détruite ne peut pas être réactivée."""


async def lock_subject(conn: Any, subject_pseudo: str) -> None:
    """Verrou transactionnel à partager avec le service d'effacement."""
    if not subject_pseudo:
        raise ValueError("subject pseudonym required")
    await conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"hk-subject:{subject_pseudo}",),
    )


async def ensure_subject_key(conn: Any, subject_pseudo: str, *, master_key: str) -> tuple[bytes, bool]:
    """Obtient ou crée la clé active sous verrou ; ne réactive jamais une clé effacée.

    L'appelant gère la transaction. Dev B doit acquérir le même verrou avant
    effacement, sinon l'exclusion mutuelle ne peut pas être garantie.
    """
    await lock_subject(conn, subject_pseudo)
    cursor = await conn.execute(
        "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
        (subject_pseudo,),
    )
    row = await cursor.fetchone()
    if row is not None:
        if row[0] is None or row[1] is not None:
            raise SubjectKeyErased()
        return unwrap_subject_key(bytes(row[0]), master_key=master_key, subject_pseudo=subject_pseudo), False
    key = os.urandom(32)
    wrapped = wrap_subject_key(key, master_key=master_key, subject_pseudo=subject_pseudo)
    await conn.execute(
        "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s)",
        (subject_pseudo, wrapped),
    )
    return key, True


async def read_subject_key(conn: Any, subject_pseudo: str, *, master_key: str) -> bytes:
    """Lit sous le même verrou ; autorisation et audit sont à la charge de Dev B."""
    await lock_subject(conn, subject_pseudo)
    cursor = await conn.execute(
        "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s FOR UPDATE",
        (subject_pseudo,),
    )
    row = await cursor.fetchone()
    if row is None or row[0] is None or row[1] is not None:
        raise SubjectKeyErased()
    return unwrap_subject_key(bytes(row[0]), master_key=master_key, subject_pseudo=subject_pseudo)
