"""Validation structurelle des contrats publics d'ingestion.

Les contrôles PoW, hash, signature, fraîcheur et rejeu sont distincts : ce
module ne doit jamais accepter un lot ni écrire de données à lui seul.
"""

from __future__ import annotations

import json
import hmac
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app import hklib
from app.domain.pow_window import PowWindow


_BATCH_FIELDS = frozenset({
    "batch_id", "created_at", "source_module", "public_key", "payload_hash",
    "signature", "pow_challenge", "pow_nonce", "pow_difficulty", "logs",
})
_EVENT_FIELDS = frozenset({
    "log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip",
    "subject_id", "actor", "action", "status", "free_text", "event_type",
})
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z", re.ASCII)
_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_DATE_TIME = re.compile(
    r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})\Z",
    re.ASCII,
)


class InvalidStructure(ValueError):
    """La requête ne respecte pas le contrat public ; message non sensible."""


def _object(value: Any, fields: frozenset[str]) -> bool:
    return isinstance(value, dict) and value.keys() == fields


def _string(value: Any, minimum: int, maximum: int) -> bool:
    return isinstance(value, str) and minimum <= len(value) <= maximum


def _uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value.lower()
    except ValueError:
        return False


def _datetime(value: Any) -> bool:
    if not isinstance(value, str) or not _DATE_TIME.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.replace("t", "T").replace("z", "+00:00").replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _event(event: Any) -> bool:
    return (
        _object(event, _EVENT_FIELDS)
        and _uuid(event["log_id"])
        and _datetime(event["timestamp"])
        and event["source_type"] in ("http", "ssh", "db")
        and _string(event["source_node"], 1, 64)
        and _string(event["src_ip"], 2, 45)
        and _string(event["dst_ip"], 2, 45)
        and _string(event["subject_id"], 1, 128)
        and _string(event["actor"], 1, 128)
        and _string(event["action"], 1, 512)
        and type(event["status"]) is int and 0 <= event["status"] <= 599
        and _string(event["free_text"], 0, 4096)
        and event["event_type"] in ("normal", "ddos", "brute_force", "sqli", "secret_leak")
    )


def validate_structure(raw_body: bytes) -> dict[str, Any]:
    """Retourne le JSON original si conforme, sinon lève InvalidStructure.

    Aucun contenu du lot n'est inclus dans l'exception. La date de création est
    seulement vérifiée syntaxiquement ici ; sa fraîcheur est un contrôle séparé.
    """
    def reject_constant(_value: str) -> None:
        raise ValueError("invalid JSON constant")

    try:
        batch = json.loads(raw_body.decode("utf-8"), parse_constant=reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise InvalidStructure("invalid batch structure") from None

    if not _object(batch, _BATCH_FIELDS):
        raise InvalidStructure("invalid batch structure")
    logs = batch["logs"]
    valid = (
        _uuid(batch["batch_id"])
        and _datetime(batch["created_at"])
        and _string(batch["source_module"], 1, 64)
        and _string(batch["public_key"], 80, 1024)
        and _BASE64.fullmatch(batch["public_key"]) is not None
        and isinstance(batch["payload_hash"], str)
        and _HASH.fullmatch(batch["payload_hash"]) is not None
        and _string(batch["signature"], 80, 256)
        and _BASE64.fullmatch(batch["signature"]) is not None
        and _string(batch["pow_challenge"], 8, 128)
        and type(batch["pow_nonce"]) is int and batch["pow_nonce"] >= 0
        and type(batch["pow_difficulty"]) is int and batch["pow_difficulty"] in (6, 8)
        and isinstance(logs, list) and 1 <= len(logs) <= 500
        and all(_event(event) for event in logs)
    )
    if not valid:
        raise InvalidStructure("invalid batch structure")
    return batch


@dataclass(frozen=True)
class ValidationResult:
    """Résultat des six premiers contrôles ; le rejeu reste transactionnel."""

    batch: dict[str, Any] | None
    cause: str | None
    http_code: int | None
    required_difficulty: int | None


async def validate_before_replay(
    raw_body: bytes,
    *,
    received_at: datetime,
    generator_fingerprint: str,
    pow_window: PowWindow,
) -> ValidationResult:
    """Exécute les contrôles 1 à 6 ; ne réalise aucune persistance.

    Le contrôle 7 doit être réalisé avec le verrou custody et l'insertion dans
    la même transaction. Un résultat réussi ici n'est pas une acceptation.
    """
    if received_at.tzinfo is None or received_at.utcoffset() is None:
        raise ValueError("received_at must be timezone-aware")
    try:
        batch = validate_structure(raw_body)
    except InvalidStructure:
        return ValidationResult(None, "structure", 422, None)

    window = await pow_window.record(len(batch["logs"]))
    difficulty = window.difficulty

    def reject(cause: str, code: int) -> ValidationResult:
        return ValidationResult(None, cause, code, difficulty)

    if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"], batch["pow_nonce"], difficulty):
        return reject("pow", 429)
    try:
        canonical_logs = hklib.canonical_json(batch["logs"])
        actual_hash = hklib.sha256_hex(canonical_logs)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        return reject("hash", 422)
    if not hmac.compare_digest(actual_hash, batch["payload_hash"]):
        return reject("hash", 422)
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except (ValueError, TypeError):
        return reject("key", 403)
    if not hmac.compare_digest(fingerprint, generator_fingerprint.lower()):
        return reject("key", 403)
    try:
        key = hklib.load_public_key(batch["public_key"])
        signature_valid = hklib.verify_signature_bytes(key, canonical_logs, batch["signature"])
    except (ValueError, TypeError, UnicodeError):
        signature_valid = False
    if not signature_valid:
        return reject("signature", 403)
    created_at = datetime.fromisoformat(
        batch["created_at"].replace("t", "T").replace("z", "+00:00").replace("Z", "+00:00")
    )
    if abs((received_at.astimezone(timezone.utc) - created_at).total_seconds()) >= 120:
        return reject("clock", 422)
    return ValidationResult(batch, None, None, difficulty)
