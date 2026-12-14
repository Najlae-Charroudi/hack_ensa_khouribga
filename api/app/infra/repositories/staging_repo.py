"""Reprise durable des octets exacts ; transactions contrôlées par l'appelant."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID


_SHA256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class StagingIntegrityError(ValueError):
    """Octets absents, mal formés ou différents de leur empreinte annoncée."""


@dataclass(frozen=True)
class StagedArchive:
    batch_id: UUID
    archive_bytes: bytes = field(repr=False)
    archive_sha256: str
    manifest_bytes: bytes = field(repr=False)
    manifest_sha256: str
    created_at: datetime | None = None


def _verify(data: bytes, expected: str) -> bool:
    return (isinstance(data, bytes) and isinstance(expected, str)
            and _SHA256.fullmatch(expected) is not None
            and hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected))


async def insert_staged_archive(conn: Any, staged: StagedArchive) -> None:
    """Insère après vérification des deux hashes ; ne commit jamais."""
    if not _verify(staged.archive_bytes, staged.archive_sha256) or not _verify(staged.manifest_bytes, staged.manifest_sha256):
        raise StagingIntegrityError("staged content hash mismatch")
    await conn.execute(
        "INSERT INTO archive_staging (batch_id, archive_bytes, archive_sha256, manifest_bytes, manifest_sha256) "
        "VALUES (%s, %s, %s, %s, %s)",
        (staged.batch_id, staged.archive_bytes, staged.archive_sha256, staged.manifest_bytes, staged.manifest_sha256),
    )


async def get_staged_archive(conn: Any, batch_id: UUID) -> StagedArchive | None:
    """Relit et vérifie les deux objets ; None uniquement si la ligne manque."""
    cursor = await conn.execute(
        "SELECT batch_id, archive_bytes, archive_sha256, manifest_bytes, manifest_sha256, created_at "
        "FROM archive_staging WHERE batch_id = %s", (batch_id,),
    )
    row = await cursor.fetchone()
    if row is None:
        return None
    staged = StagedArchive(row[0], bytes(row[1]), row[2], bytes(row[3]), row[4], row[5])
    if not _verify(staged.archive_bytes, staged.archive_sha256) or not _verify(staged.manifest_bytes, staged.manifest_sha256):
        raise StagingIntegrityError("staged content hash mismatch")
    return staged


async def list_staged_batch_ids(conn: Any, *, limit: int) -> list[UUID]:
    """Priorise N1/N3 non répliqués ; sélection sans claim."""
    if type(limit) is not int or limit < 1:
        raise ValueError("limit must be a positive integer")
    cursor = await conn.execute(
        "SELECT s.batch_id FROM archive_staging AS s JOIN custody AS c ON c.batch_id = s.batch_id "
        "ORDER BY CASE WHEN c.storage #>> '{nodes,n1,status}' IS DISTINCT FROM 'ok' "
        "OR c.storage #>> '{nodes,n3,status}' IS DISTINCT FROM 'ok' THEN 0 ELSE 1 END, "
        "s.created_at, s.batch_id LIMIT %s", (limit,),
    )
    return [row[0] for row in await cursor.fetchall()]


async def delete_staging_if_replicated(conn: Any, batch_id: UUID) -> bool:
    """Supprime si les trois nœuds sont ok, après verrouillage de custody.

    L'appelant doit aussi détenir le verrou de réplication par lot ; il gère la
    transaction et son commit. Les états ok doivent être mis à jour seulement
    après vérification des deux objets sur le nœud.
    """
    cursor = await conn.execute("SELECT storage FROM custody WHERE batch_id = %s FOR UPDATE", (batch_id,))
    row = await cursor.fetchone()
    if row is None or not isinstance(row[0], dict):
        return False
    nodes = row[0].get("nodes")
    if not isinstance(nodes, dict) or any(
        not isinstance(nodes.get(node), dict) or nodes[node].get("status") != "ok"
        for node in ("n1", "n2", "n3")
    ):
        return False
    cursor = await conn.execute("DELETE FROM archive_staging WHERE batch_id = %s RETURNING batch_id", (batch_id,))
    return await cursor.fetchone() is not None
