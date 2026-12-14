"""Orchestration transactionnelle de l'ingestion, sans écriture MinIO.

La route peut retourner pending après commit, mais la réplication doit encore
être connectée et les politiques de métadonnées validées avant une livraison.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

from app import hklib
from app.domain.archive import build_archive, build_manifest
from app.domain.merkle import build_merkle_batch
from app.domain.pow_window import PowWindow
from app.domain.privacy_crypto import sanitize_event
from app.domain.validation import validate_before_replay
from app.infra.repositories.custody_repo import (
    CustodyInput, ReplayDetected, append_custody, initial_storage, set_initial_storage,
)
from app.infra.repositories.events_repo import insert_events
from app.infra.repositories.rejections_repo import insert_rejection
from app.infra.repositories.staging_repo import StagedArchive, insert_staged_archive
from app.infra.repositories.subject_keys_repo import ensure_subject_keys


@dataclass(frozen=True)
class IngestResult:
    status: str
    batch_id: UUID | None
    cause: str | None
    http_code: int
    required_difficulty: int | None
    redactions: dict[str, int] = field(default_factory=dict)


def _rejection_context(raw_body: bytes) -> tuple[str | None, str | None]:
    """Extrait seulement les valeurs utiles au refus, jamais leur contenu libre."""
    try:
        batch = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, None
    if not isinstance(batch, dict):
        return None, None
    identifier, source = batch.get("batch_id"), batch.get("source_module")
    return (identifier if isinstance(identifier, str) else None,
            source if isinstance(source, str) and len(source) <= 64 else None)


async def _record_rejection(
    pool: Any, *, raw_body: bytes, client_ip: str, hmac_key: str, cause: str, http_code: int,
) -> None:
    batch_id, source_module = _rejection_context(raw_body)
    async with pool.connection() as conn:
        async with conn.transaction():
            await insert_rejection(conn, batch_id=batch_id, source_module=source_module,
                                   client_ip=client_ip, cause=cause, http_code=http_code, hmac_key=hmac_key)


async def ingest_batch(
    raw_body: bytes, *, received_at: datetime, client_ip: str, pool: Any,
    hmac_key: str, master_key: str, generator_fingerprint: str, pow_window: PowWindow,
) -> IngestResult:
    """Valide les contrôles 1–6, puis accepte DB+staging ou rejette le rejeu.

    Le résultat 202 pending signifie uniquement que la transaction est commitée,
    pas que les objets sont présents sur MinIO. La réplication nécessite le
    worker partagé et les essais de bout en bout décrits dans le contrat.
    """
    checked = await validate_before_replay(
        raw_body, received_at=received_at, generator_fingerprint=generator_fingerprint, pow_window=pow_window,
    )
    if checked.cause is not None:
        assert checked.http_code is not None
        await _record_rejection(pool, raw_body=raw_body, client_ip=client_ip, hmac_key=hmac_key,
                                cause=checked.cause, http_code=checked.http_code)
        return IngestResult("rejected", None, checked.cause, checked.http_code, checked.required_difficulty)

    batch = checked.batch
    assert batch is not None
    batch_id = UUID(batch["batch_id"])
    logs = batch["logs"]
    merkle = build_merkle_batch(logs)
    # Nettoyage et pseudonymisation une seule fois par événement, réutilisés
    # par l'archive et l'index (auparavant recalculés deux fois).
    sanitized_events = [sanitize_event(event, hmac_key) for event in logs]
    try:
        async with pool.connection() as conn:
            async with conn.transaction():
                # Ordre stable pour éviter les inversions lors de lots multi-sujets.
                pseudos = sorted({cleaned["subject_pseudo"] for cleaned, _ in sanitized_events})
                persisted_keys = await ensure_subject_keys(conn, pseudos, master_key=master_key)
                # Une clé effacée n'est jamais recréée : les nouvelles données
                # du sujet sont chiffrées par une clé jetable non persistée.
                keys = {pseudo: key if key is not None else os.urandom(32)
                        for pseudo, key in persisted_keys.items()}
                archive, redactions = build_archive(
                    batch_id=batch_id, created_at=batch["created_at"], source_module=batch["source_module"],
                    logs=logs, hmac_key=hmac_key, subject_keys=keys,
                    sanitized_events=sanitized_events,
                )
                fingerprint = hklib.key_fingerprint(batch["public_key"])
                # La difficulté de l'enveloppe est celle du vecteur custody ;
                # la difficulté serveur réellement exigée reste dans checked.
                link = await append_custody(conn, CustodyInput(
                    batch_id=batch_id, source_module=batch["source_module"], key_fingerprint=fingerprint,
                    created_at=batch["created_at"], event_count=len(logs), payload_hash=batch["payload_hash"],
                    merkle_root=merkle.root, pow_nonce=batch["pow_nonce"], pow_difficulty=batch["pow_difficulty"],
                    storage={},
                ))
                manifest = build_manifest(
                    batch_id=batch_id, created_at=batch["created_at"], source_module=batch["source_module"],
                    payload_hash=batch["payload_hash"], merkle=merkle, object_sha256=archive.sha256,
                    key_fingerprint=fingerprint, custody_hash=link.current_hash,
                )
                await set_initial_storage(conn, batch_id, initial_storage(batch_id, archive.sha256, manifest.sha256))
                await insert_events(conn, batch_id=batch_id, received_at=received_at, logs=logs,
                                    merkle=merkle, hmac_key=hmac_key,
                                    sanitized_events=sanitized_events)
                await insert_staged_archive(conn, StagedArchive(
                    batch_id, archive.data, archive.sha256, manifest.data, manifest.sha256,
                ))
    except ReplayDetected:
        # La transaction d'acceptation a été annulée avant la preuve de rejet.
        await _record_rejection(pool, raw_body=raw_body, client_ip=client_ip, hmac_key=hmac_key,
                                cause="replay", http_code=409)
        return IngestResult("rejected", batch_id, "replay", 409, checked.required_difficulty)
    return IngestResult("pending", batch_id, None, 202, checked.required_difficulty, redactions)
