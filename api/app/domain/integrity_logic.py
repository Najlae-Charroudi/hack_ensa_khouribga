from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from app import hklib


@dataclass(frozen=True)
class IntegrityDecision:
    status: str  # valid | corrupt
    action: str  # none | restore_from_n2 | quarantine
    expected_sha256: str
    found_sha256: str


def sha256_hex_bytes(data: bytes) -> str:
    return hklib.sha256_hex(data)


def decide_integrity(*, expected_sha256: str, found_sha256: str) -> IntegrityDecision:
    expected = expected_sha256.lower()
    found = found_sha256.lower()
    if expected == found:
        return IntegrityDecision("valid", "none", expected, found)
    return IntegrityDecision("corrupt", "restore_from_n2", expected, found)


def verify_custody_chain(rows: Sequence[Mapping[str, Any]]) -> bool:
    """Pure verification of custody hash chain using hklib.custody_hash.

    Expects rows ordered by seq asc. Each row must contain fields used by hklib.custody_hash
    and current_hash/previous_hash.
    """
    previous = hklib.GENESIS_HASH
    for row in rows:
        prev = str(row.get("previous_hash", "")).lower()
        current = str(row.get("current_hash", "")).lower()
        if prev != previous:
            return False
        try:
            expected = hklib.custody_hash(
                previous_hash=prev,
                batch_id=str(row["batch_id"]),
                payload_hash=str(row["payload_hash"]),
                merkle_root=str(row["merkle_root"]),
                created_at=str(row["created_at"]),
                source_module=str(row["source_module"]),
                pow_nonce=int(row["pow_nonce"]),
                pow_difficulty=int(row["pow_difficulty"]),
            )
        except Exception:
            return False
        if current != expected.lower():
            return False
        previous = current
    return True
