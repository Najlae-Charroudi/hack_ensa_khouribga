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


@dataclass(frozen=True)
class NodeStorageState:
    status: str
    version_id: str | None
    manifest_version_id: str | None
    sha256: str
    synced_at: str | None


class CustodyNotFound(Exception):
    """Le lot recherché n'existe pas dans custody."""


def initial_storage(batch_id: UUID, object_sha256: str, manifest_sha256: str) -> dict[str, Any]:
    """Construit les métadonnées v1 avec les trois nœuds en attente."""
    import re
    if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value, re.ASCII)
               for value in (object_sha256, manifest_sha256)):
        raise ValueError("invalid object hash")
    key = f"batches/{batch_id}"
    return {
        "format_version": 1,
        "object_key": f"{key}.json",
        "manifest_key": f"{key}.manifest.json",
        "object_sha256": object_sha256,
        "manifest_sha256": manifest_sha256,
        "nodes": {
            node: {"status": "pending", "version_id": None, "manifest_version_id": None,
                   "sha256": object_sha256, "synced_at": None}
            for node in ("n1", "n2", "n3")
        },
    }


async def set_initial_storage(conn: Any, batch_id: UUID, storage: dict[str, Any]) -> None:
    """Initialise une custody fraîche dans la même transaction que son insertion."""
    encoded = json.dumps(storage, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    cursor = await conn.execute(
        "UPDATE custody SET storage = %s::jsonb WHERE batch_id = %s AND storage = '{}'::jsonb RETURNING batch_id",
        (encoded, batch_id),
    )
    if await cursor.fetchone() is None:
        raise CustodyNotFound("custody missing or storage already initialized")


async def update_node_storage(conn: Any, batch_id: UUID, node: str, state: NodeStorageState) -> None:
    """Met à jour un nœud sous verrou de ligne, sans toucher les autres."""
    from dataclasses import asdict
    if node not in ("n1", "n2", "n3") or state.status not in ("pending", "failed", "ok"):
        raise ValueError("invalid node state")
    cursor = await conn.execute("SELECT storage FROM custody WHERE batch_id = %s FOR UPDATE", (batch_id,))
    row = await cursor.fetchone()
    if row is None:
        raise CustodyNotFound("custody missing")
    storage = row[0]
    if (not isinstance(storage, dict) or storage.get("format_version") != 1
            or not isinstance(storage.get("nodes"), dict) or node not in storage["nodes"]
            or state.sha256 != storage.get("object_sha256")):
        raise ValueError("invalid storage metadata")
    if state.status == "ok" and not state.synced_at:
        raise ValueError("verified state requires sync timestamp")
    encoded = json.dumps(asdict(state), separators=(",", ":"), allow_nan=False)
    await conn.execute(
        "UPDATE custody SET storage = jsonb_set(storage, ARRAY['nodes', %s], %s::jsonb, false) WHERE batch_id = %s",
        (node, encoded, batch_id),
    )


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
