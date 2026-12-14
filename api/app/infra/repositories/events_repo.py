"""Écriture des événements minimisés dans la transaction d'ingestion."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from app.domain.merkle import MerkleBatch
from app.domain.privacy_crypto import sanitize_event


async def insert_events(
    conn: Any, *, batch_id: UUID, received_at: datetime, logs: list[dict[str, Any]],
    merkle: MerkleBatch, hmac_key: str,
    sanitized_events: list[tuple[dict[str, Any], dict[str, int]]] | None = None,
) -> dict[str, int]:
    """Insère les événements nettoyés sans commit ; retourne les redactions.

    Les feuilles concernent les événements reçus, mais seules leurs empreintes
    sont persistées. Les textes libres et champs techniques non fiables ne
    sont pas enregistrés en clair dans l'index.
    """
    if len(logs) != len(merkle.leaves) or not logs:
        raise ValueError("events and Merkle leaves must match")
    totals = {kind: 0 for kind in ("token", "password", "cookie", "key")}
    rows = []
    if sanitized_events is None:
        sanitized_events = [sanitize_event(event, hmac_key) for event in logs]
    if len(sanitized_events) != len(logs):
        raise ValueError("events and sanitized events must match")
    for index, (cleaned, counts) in enumerate(sanitized_events):
        for kind, count in counts.items():
            totals[kind] += count
        rows.append((received_at, cleaned["log_id"], batch_id, cleaned["timestamp"],
                     cleaned["source_type"], None, cleaned["src_ip_pseudo"], cleaned["dst_ip_pseudo"],
                     cleaned["subject_pseudo"], cleaned["actor_pseudo"], None, cleaned["status"],
                     cleaned["event_type"], cleaned["content_masked"], index, merkle.leaves[index]))
    async with conn.cursor() as cursor:
        columns = (
            " (received_at, log_id, batch_id, event_ts, source_type, source_node, "
            "src_ip_pseudo, dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, event_type, "
            "content_masked, leaf_index, leaf_hash) FROM STDIN"
        )
        # COPY regroupe les écritures tout en restant dans la transaction de
        # custody et staging ; une erreur annule les deux tables.
        for table in ("events", "archive_event_index"):
            async with cursor.copy("COPY " + table + columns) as copy:
                for row in rows:
                    await copy.write_row(row)
    return totals
