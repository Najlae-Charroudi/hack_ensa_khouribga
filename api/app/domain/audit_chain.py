from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from app import hklib


FORBIDDEN_DETAIL_KEYS = {
    "subject_id",
    "src_ip",
    "dst_ip",
    "actor",
    "free_text",
    "payload",
    "logs",
    "token",
    "authorization",
    "approval_a",
    "approval_b",
    "hk_master_key",
    "hk_hmac_key",
}


@dataclass(frozen=True)
class AuditPayload:
    at: str
    action: str
    role: str | None
    case_id: str | None
    reason: str | None
    result: str
    details: dict[str, Any]


def _iso_utc(value: datetime | None) -> str:
    dt = value or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _assert_no_forbidden_keys(details: Mapping[str, Any]) -> None:
    lowered = {str(k).lower() for k in details.keys()}
    forbidden = lowered & FORBIDDEN_DETAIL_KEYS
    if forbidden:
        raise ValueError(f"forbidden audit detail keys: {sorted(forbidden)}")


def normalize_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    value = dict(details or {})
    _assert_no_forbidden_keys(value)
    # Ensure JSON-serializable/canonicalizable by round-tripping through hklib canonicalization.
    hklib.canonical_json(value)
    return value


def build_audit_payload(
    *,
    action: str,
    result: str,
    role: str | None = None,
    case_id: str | None = None,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
    at: datetime | None = None,
) -> dict[str, Any]:
    if not action or not action.strip():
        raise ValueError("action is required")
    if not result or not result.strip():
        raise ValueError("result is required")
    payload = {
        "at": _iso_utc(at),
        "action": action.strip(),
        "role": role.strip() if isinstance(role, str) and role.strip() else None,
        "case_id": case_id.strip() if isinstance(case_id, str) and case_id.strip() else None,
        "reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
        "result": result.strip(),
        "details": normalize_details(details),
    }
    return payload


def canonical_audit_content(payload: Mapping[str, Any]) -> bytes:
    # V2 decision: hash = SHA256(previous_hash + contenu_canonique_ligne).
    # We use canonical JSON bytes as contenu_canonique_ligne.
    required = {"at", "action", "role", "case_id", "reason", "result", "details"}
    missing = required - set(payload.keys())
    if missing:
        raise ValueError(f"missing audit payload fields: {sorted(missing)}")
    details = payload.get("details")
    if not isinstance(details, Mapping):
        raise ValueError("details must be an object")
    normalize_details(details)
    return hklib.canonical_json(dict(payload))


def compute_audit_hash(previous_hash: str, payload: Mapping[str, Any]) -> str:
    if not isinstance(previous_hash, str) or len(previous_hash) != 64:
        raise ValueError("previous_hash must be 64-char hex string")
    prev = previous_hash.lower()
    try:
        bytes.fromhex(prev)
    except ValueError as exc:
        raise ValueError("previous_hash must be hex") from exc
    content = canonical_audit_content(payload)
    return hklib.sha256_hex(prev.encode("utf-8") + content)


def verify_audit_chain(entries: list[Mapping[str, Any]]) -> bool:
    previous = hklib.GENESIS_HASH
    for entry in entries:
        payload = entry.get("payload")
        current = entry.get("current_hash")
        prev = entry.get("previous_hash")
        if not isinstance(payload, Mapping) or not isinstance(current, str) or not isinstance(prev, str):
            return False
        if prev.lower() != previous:
            return False
        expected = compute_audit_hash(previous, payload)
        if current.lower() != expected:
            return False
        previous = expected
    return True
