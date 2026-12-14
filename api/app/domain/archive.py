"""Sérialisation des archives et manifestes sans accès réseau ni base."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from app import hklib
from app.domain.merkle import MerkleBatch
from app.domain.privacy_crypto import encrypt_sensitive_fields, sanitize_event
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class SerializedObject:
    data: bytes = field(repr=False)
    sha256: str


def _serialize(value: dict[str, Any]) -> SerializedObject:
    data = hklib.canonical_json(value)
    return SerializedObject(data=data, sha256=hashlib.sha256(data).hexdigest())


def build_archive(
    *, batch_id: UUID, created_at: str, source_module: str, logs: list[dict[str, Any]],
    hmac_key: str, subject_keys: dict[str, bytes],
    sanitized_events: list[tuple[dict[str, Any], dict[str, int]]] | None = None,
) -> tuple[SerializedObject, dict[str, int]]:
    """Construit une archive v1 chiffrée ; subject_keys indexé par pseudonyme.

    Les textes non structurés d'événement sont remplacés intégralement, même
    s'ils ne correspondent à aucune règle de détection de secrets connue.
    source_module et created_at sont des métadonnées d'enveloppe imposées par
    le sujet ; leur politique de contenu doit encore être contrôlée au niveau
    ingestion. Les compteurs de masquage ne doivent être publiés qu'après commit.
    """
    if not 1 <= len(logs) <= 500:
        raise ValueError("expected between 1 and 500 events")
    totals = {kind: 0 for kind in ("token", "password", "cookie", "key")}
    archived = []
    ciphers: dict[str, Any] = {}
    if sanitized_events is None:
        sanitized_events = [sanitize_event(event, hmac_key) for event in logs]
    if len(sanitized_events) != len(logs):
        raise ValueError("events and sanitized events must match")
    for event, (sanitized, counts) in zip(logs, sanitized_events):
        for kind, count in counts.items():
            totals[kind] += count
        pseudo = sanitized["subject_pseudo"]
        key = subject_keys[pseudo]
        fields = {name: event[name] for name in ("src_ip", "dst_ip", "subject_id", "actor")}
        cipher = ciphers.get(pseudo)
        if cipher is None:
            cipher = AESGCM(key)
            ciphers[pseudo] = cipher
        sensitive = encrypt_sensitive_fields(fields, subject_key=key, batch_id=batch_id,
                                             log_id=UUID(event["log_id"]), subject_pseudo=pseudo, cipher=cipher)
        archived.append({
            "log_id": sanitized["log_id"], "timestamp": sanitized["timestamp"],
            "source_type": sanitized["source_type"], "source_node": "[REDACTED]",
            "action": "[REDACTED]", "status": sanitized["status"], "event_type": sanitized["event_type"],
            "content_masked": sanitized["content_masked"],
            "src_ip_pseudo": sanitized["src_ip_pseudo"], "dst_ip_pseudo": sanitized["dst_ip_pseudo"],
            "subject_pseudo": pseudo, "actor_pseudo": sanitized["actor_pseudo"], "sensitive": sensitive,
        })
    return _serialize({"format_version": 1, "batch_id": str(batch_id), "created_at": created_at,
                       "source_module": source_module, "events": archived}), totals


def build_manifest(
    *, batch_id: UUID, created_at: str, source_module: str, payload_hash: str,
    merkle: MerkleBatch, object_sha256: str, key_fingerprint: str, custody_hash: str,
) -> SerializedObject:
    """Construit le manifeste v1 à partir de feuilles calculées sur le lot reçu."""
    if not merkle.leaves or hklib.merkle_root([bytes.fromhex(item) for item in merkle.leaves]) != merkle.root:
        raise ValueError("invalid Merkle batch")
    return _serialize({
        "format_version": 1, "batch_id": str(batch_id), "created_at": created_at,
        "source_module": source_module, "payload_hash": payload_hash, "merkle_root": merkle.root,
        "leaves": list(merkle.leaves), "object_sha256": object_sha256,
        "event_count": len(merkle.leaves), "key_fingerprint": key_fingerprint, "custody_hash": custody_hash,
    })
