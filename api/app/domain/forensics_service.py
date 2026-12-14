from __future__ import annotations

from typing import Any, Mapping

from app import hklib
from app.domain.authz import validate_approvals, validate_export_limit, validate_forensics_headers
from app.domain.forensic_proof import build_forensic_proof
from app.domain.integrity_logic import verify_custody_chain as hklib_verify_custody_chain
from app.infra.repositories import forensics_repo


class ForensicsError(Exception):
    def __init__(self, status_code: int, detail: str, *, reason: str | None = None, audit: dict[str, Any] | None = None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.reason = reason
        self.audit = audit or {}


def _safe_details(*, endpoint: str, http_status: int, query: str, result_count: int | None = None, mode: str = "masked") -> dict[str, Any]:
    # Never include raw PII/IP/subject; keep minimal metadata only.
    d: dict[str, Any] = {"endpoint": endpoint, "http_status": http_status, "mode": mode}
    if result_count is not None:
        d["result_count"] = result_count
    d["query_len"] = len(query or "")
    d["query_sha256_16"] = hklib.sha256_hex((query or "").encode("utf-8"))[:16]
    return d


def _storage_nodes_from_custody(storage: Any) -> list[str]:
    if not isinstance(storage, dict):
        return []
    nodes = []
    for node in ("n1", "n2", "n3"):
        info = storage.get(node)
        if isinstance(info, dict) and info.get("status") == "ok":
            nodes.append(node)
    if not nodes:
        for node in ("n1", "n2", "n3"):
            if node in storage:
                nodes.append(node)
    return nodes


def _merkle_siblings_for_leaf(leaves_hex: list[str], leaf_index: int) -> list[dict[str, str]]:
    if leaf_index < 0 or leaf_index >= len(leaves_hex):
        raise ValueError("leaf_index out of range")
    leaves = [bytes.fromhex(h) for h in leaves_hex]
    return hklib.merkle_proof(leaves, leaf_index)


async def search_forensics(
    conn,
    *,
    q: str,
    headers: Mapping[str, str],
    settings: Any,
    page: int = 1,
    page_size: int = 20,
    decrypt: bool = False,
    decrypt_fn=None,  # Dev A dependency (optional): async callable(event_row, custody_row)->str
) -> dict[str, Any]:
    """Paginated forensic search (Decision B).

    Returns {"response": ..., "audit": ...}. Raises ForensicsError with .audit.
    No audit writes here: route writes audits in separate committed transactions so
    denials are not lost when HTTP errors cause rollback.
    """
    fh = validate_forensics_headers(headers)
    role = case_id = reason = None
    for k, v in headers.items():
        lk = k.lower()
        if lk == "x-hk-role":
            role = v
        elif lk == "x-hk-case-id":
            case_id = v
        elif lk == "x-hk-reason":
            reason = v

    def deny(status: int, detail: str, deny_reason: str | None, mode: str = "masked"):
        return ForensicsError(
            status,
            detail,
            reason=deny_reason,
            audit={
                "action": "forensic_denied",
                "result": "denied",
                "role": role,
                "case_id": case_id,
                "reason": reason,
                "details": _safe_details(endpoint="/forensics/search", http_status=status, query=q, mode=mode) | {"cause": deny_reason},
            },
        )

    if not fh.ok:
        raise deny(fh.http_status, fh.detail, fh.reason, mode="masked")

    approvals = validate_approvals(headers, getattr(settings, "approval_a", ""), getattr(settings, "approval_b", ""))
    wants_decrypt = bool(decrypt)
    if wants_decrypt and not approvals.ok:
        raise deny(approvals.http_status, approvals.detail, approvals.reason, mode="decrypt")

    if page < 1:
        raise deny(400, "page must be >= 1", "export", mode="masked")
    lim = validate_export_limit(limit=page_size, offset=(page - 1) * page_size, max_limit=100)
    if not lim.ok:
        raise deny(lim.http_status, lim.detail, lim.reason, mode="masked")

    offset = (page - 1) * page_size
    rows, total = await forensics_repo.search_events(conn, q=q, limit=page_size, offset=offset)

    chain_rows = await forensics_repo.list_custody_chain(conn)
    chain_valid = hklib_verify_custody_chain(chain_rows)

    items: list[dict[str, Any]] = []
    for event in rows:
        custody = await forensics_repo.get_custody(conn, str(event["batch_id"]))
        if not custody:
            continue
        leaves = await forensics_repo.get_batch_leaves(conn, str(event["batch_id"]))
        leaf_index = int(event["leaf_index"])
        siblings = _merkle_siblings_for_leaf(leaves, leaf_index)
        root = str(custody["merkle_root"]).lower()
        leaf_hash = str(event["leaf_hash"]).lower()
        proof_valid = hklib.verify_merkle_proof(leaf_hash, siblings, root)

        content = event.get("content_masked") or ""
        if wants_decrypt:
            if decrypt_fn is None:
                raise deny(501, "decryption dependency not available", "approval", mode="decrypt")
            content = await decrypt_fn(event, custody)

        storage_nodes = _storage_nodes_from_custody(custody.get("storage"))
        item = build_forensic_proof(
            query=q,
            log_id=str(event["log_id"]),
            content=content,
            leaf_hash=leaf_hash,
            siblings=siblings,
            root=root,
            valid=proof_valid,
            batch_id=str(custody["batch_id"]),
            source_module=str(custody["source_module"]),
            received_at=custody["received_at"].isoformat().replace("+00:00", "Z") if hasattr(custody["received_at"], "isoformat") else str(custody["received_at"]),
            storage_nodes=storage_nodes or ["n1"],
            chain_valid=chain_valid,
            signature_valid=bool(custody.get("signature_valid")),
            integrity_status=str(custody.get("integrity_status") or "pending"),
        )
        items.append(item)

    response = {"items": items, "page": page, "page_size": page_size, "total": total}
    audit = {
        "action": "forensic_search",
        "result": "success",
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "details": _safe_details(endpoint="/forensics/search", http_status=200, query=q, result_count=len(items), mode=("decrypted" if wants_decrypt else "masked")),
    }
    return {"response": response, "audit": audit}
