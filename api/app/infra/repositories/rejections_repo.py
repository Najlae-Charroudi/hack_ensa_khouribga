"""Enregistrement minimal des refus, sans contenu du lot."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from app import hklib


_CAUSE_CODES = {
    "structure": 422, "pow": 429, "hash": 422, "key": 403,
    "signature": 403, "clock": 422, "replay": 409,
}


async def insert_rejection(
    conn: Any,
    *,
    batch_id: str | None,
    source_module: str | None,
    client_ip: str,
    cause: str,
    http_code: int,
    hmac_key: str,
) -> None:
    """Insère un refus dans la transaction de l'appelant, sans commit.

    Les valeurs non fiables ne sont jamais consignées en clair, sauf un UUID
    de lot valide. Le module source manquant est représenté par une chaîne vide.
    """
    if _CAUSE_CODES.get(cause) != http_code:
        raise ValueError("invalid rejection cause or HTTP code")
    if not hmac_key:
        raise ValueError("HMAC key must not be empty")
    safe_batch_id = None
    if isinstance(batch_id, str):
        try:
            safe_batch_id = str(UUID(batch_id))
        except ValueError:
            pass
    sender = hklib.pseudonym(hmac_key, f"{source_module or ''}|{client_ip}", 16)
    await conn.execute(
        "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
        (safe_batch_id, sender, cause, http_code),
    )
