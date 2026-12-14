from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


FORENSIC_DENIAL_REASONS = {"role", "case", "reason", "approval", "export"}


@dataclass(frozen=True)
class AuthzDecision:
    ok: bool
    http_status: int = 200
    reason: str | None = None
    detail: str = "ok"

    @property
    def denial_reason(self) -> str | None:
        return self.reason if self.reason in FORENSIC_DENIAL_REASONS else None


def _get(headers: Mapping[str, str], name: str) -> str | None:
    # FastAPI/Starlette headers are case-insensitive; tests may pass plain dicts.
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _present(value: str | None) -> bool:
    return value is not None and value.strip() != ""


def validate_bearer(headers: Mapping[str, str], expected_token: str) -> AuthzDecision:
    if not expected_token:
        return AuthzDecision(False, 503, detail="server token not configured")
    auth = _get(headers, "Authorization")
    if not _present(auth) or not auth.startswith("Bearer "):
        return AuthzDecision(False, 401, detail="missing bearer token")
    token = auth.removeprefix("Bearer ").strip()
    if token != expected_token:
        return AuthzDecision(False, 403, detail="invalid bearer token")
    return AuthzDecision(True)


def validate_forensics_headers(headers: Mapping[str, str]) -> AuthzDecision:
    role = _get(headers, "X-HK-Role")
    case_id = _get(headers, "X-HK-Case-ID")
    reason = _get(headers, "X-HK-Reason")

    if role != "investigator":
        return AuthzDecision(False, 403, "role", "investigator role required")
    if not _present(case_id):
        return AuthzDecision(False, 403, "case", "case id required")
    if not _present(reason):
        return AuthzDecision(False, 403, "reason", "reason required")
    reason_len = len(reason.strip())
    if reason_len < 20 or reason_len > 300:
        return AuthzDecision(False, 403, "reason", "reason length must be 20..300")
    return AuthzDecision(True)


def validate_approvals(headers: Mapping[str, str], expected_a: str, expected_b: str) -> AuthzDecision:
    if not expected_a or not expected_b:
        return AuthzDecision(False, 503, "approval", "server approvals not configured")
    approval_a = _get(headers, "X-HK-Approval-A")
    approval_b = _get(headers, "X-HK-Approval-B")
    if not _present(approval_a) or not _present(approval_b):
        return AuthzDecision(False, 403, "approval", "two approvals required")
    if approval_a != expected_a or approval_b != expected_b:
        return AuthzDecision(False, 403, "approval", "invalid approvals")
    return AuthzDecision(True)


def validate_export_limit(
    *,
    limit: int,
    offset: int = 0,
    max_limit: int = 100,
    max_total_window: int | None = None,
) -> AuthzDecision:
    if offset < 0:
        return AuthzDecision(False, 403, "export", "offset must be >= 0")
    if limit < 1 or limit > max_limit:
        return AuthzDecision(False, 429, "export", f"limit must be between 1 and {max_limit}")
    if max_total_window is not None and (offset + limit) > max_total_window:
        return AuthzDecision(False, 429, "export", "export window exceeded")
    return AuthzDecision(True)
