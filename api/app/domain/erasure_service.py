from __future__ import annotations

from typing import Any, Mapping

from app.domain.authz import validate_approvals, validate_bearer
from app.infra.repositories import audit_repo, subject_keys_repo


class ErasureError(Exception):
    def __init__(self, status_code: int, detail: str, *, audit_reason: str | None = None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.audit_reason = audit_reason


async def erase_subject(
    conn,
    *,
    subject_pseudo: str,
    headers: Mapping[str, str],
    settings: Any,
    reason: str | None = None,
) -> dict[str, Any]:
    """Orchestrate crypto-erasure with auth + audit.

    Notes:
    - Caller owns DB transaction. Repo append is atomic under tx lock.
    - We only destroy wrapped_key (V2). No MinIO/custody/merkle mutation.
    - Policy for re-ingestion of erased subjects remains a joint decision (documented).
    """
    bearer = validate_bearer(headers, getattr(settings, "jury_token", ""))
    if not bearer.ok:
        # Do not append audit here: caller may rollback the transaction when raising HTTP 401/403.
        # Route layer must audit denials in a separate committed transaction.
        raise ErasureError(bearer.http_status, bearer.detail, audit_reason="auth")

    approvals = validate_approvals(headers, getattr(settings, "approval_a", ""), getattr(settings, "approval_b", ""))
    if not approvals.ok:
        # Do not append audit here: caller may rollback the transaction when raising HTTP 403.
        raise ErasureError(approvals.http_status, approvals.detail, audit_reason="approval")

    before = await subject_keys_repo.get_subject_status(conn, subject_pseudo)
    state = await subject_keys_repo.erase_subject_key(conn, subject_pseudo)
    already = bool(before and before.get("destroyed_at") is not None and not before.get("has_key"))
    audit_result = "success" if not already else "already_erased"
    audit_row = await audit_repo.append_audit_event(
        conn,
        action="erase",
        result=audit_result,
        role="jury",
        case_id=None,
        reason=reason,
        details={"subject_pseudo": subject_pseudo, "idempotent": already},
    )

    return {
        "subject_pseudo": state["subject_pseudo"],
        "erased": True,
        "destroyed_at": state["destroyed_at"].isoformat().replace("+00:00", "Z") if hasattr(state["destroyed_at"], "isoformat") else str(state["destroyed_at"]),
        "proof_ref": f"audit:{audit_row['seq']}",
        "result": audit_result,
    }


async def get_subject_status(conn, subject_pseudo: str) -> dict[str, Any]:
    state = await subject_keys_repo.get_subject_status(conn, subject_pseudo)
    if not state:
        # No row means no known key material; report as unknown/active-not-registered.
        return {"subject_pseudo": subject_pseudo, "status": "unknown", "destroyed_at": None}
    status = "erased" if state.get("destroyed_at") is not None and not state.get("has_key") else "active"
    destroyed_at = state.get("destroyed_at")
    if hasattr(destroyed_at, "isoformat"):
        destroyed_at = destroyed_at.isoformat().replace("+00:00", "Z")
    return {"subject_pseudo": subject_pseudo, "status": status, "destroyed_at": destroyed_at}
