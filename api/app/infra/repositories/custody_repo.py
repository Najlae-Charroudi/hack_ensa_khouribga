"""Ajout sérialisé d'un maillon custody dans la transaction appelante."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from app import hklib


class ReplayDetected(Exception):
    """Un batch_id est déjà présent dans la chaîne de garde."""


@dataclass(frozen=True)
class CustodyInput:
    batch_id: UUID
    source_module: str
    key_fingerprint: str
    created_at: str
    event_count: int
    payload_hash: str
    merkle_root: str
    pow_nonce: int
    pow_difficulty: int
    storage: dict[str, Any]


@dataclass(frozen=True)
class CustodyLink:
    previous_hash: str
    current_hash: str


async def append_custody(conn: Any, entry: CustodyInput) -> CustodyLink:
    """Vérifie le rejeu puis insère un maillon, sous verrou transactionnel.

    L'appelant ouvre la transaction et insère events et staging dans cette
    même transaction avant son commit. Aucun accès MinIO n'est réalisé ici.
    Le verrou est conservé jusqu'à la fin de la transaction appelante.
    """
    await conn.execute("SELECT pg_advisory_xact_lock(hashtext('hk_custody_chain'))")
    cursor = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (entry.batch_id,))
    if await cursor.fetchone() is not None:
        raise ReplayDetected()
    cursor = await conn.execute("SELECT current_hash FROM custody ORDER BY seq DESC LIMIT 1")
    head = await cursor.fetchone()
    previous = head[0] if head else hklib.GENESIS_HASH
    current = hklib.custody_hash(
        previous, str(entry.batch_id), entry.payload_hash, entry.merkle_root,
        entry.created_at, entry.source_module, entry.pow_nonce, entry.pow_difficulty,
    )
    storage_json = json.dumps(entry.storage, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    await conn.execute(
        "INSERT INTO custody (batch_id, source_module, key_fingerprint, created_at, event_count, "
        "payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, "
        "pow_difficulty, storage) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
        (entry.batch_id, entry.source_module, entry.key_fingerprint, entry.created_at, entry.event_count,
         entry.payload_hash, entry.merkle_root, previous, current, True, entry.pow_nonce,
         entry.pow_difficulty, storage_json),
    )
    return CustodyLink(previous_hash=previous, current_hash=current)
