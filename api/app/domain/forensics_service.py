from __future__ import annotations

import inspect
import json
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
    d: dict[str, Any] = {"endpoint": endpoint, "http_status": http_status, "mode": mode}
    if result_count is not None:
        d["result_count"] = result_count
    d["query_len"] = len(query or "")
    d["query_sha256_16"] = hklib.sha256_hex((query or "").encode("utf-8"))[:16]
    return d


def _normalize_storage(storage: Any) -> dict[str, Any]:
    return storage if isinstance(storage, dict) else {}


def _storage_nodes_from_custody(storage: Any) -> list[str]:
    storage = _normalize_storage(storage)
    nodes_info = storage.get("nodes") if isinstance(storage.get("nodes"), dict) else storage
    out: list[str] = []
    for node in ("n1", "n2", "n3"):
        info = nodes_info.get(node) if isinstance(nodes_info, dict) else None
        if isinstance(info, dict) and info.get("status") == "ok":
            out.append(node)
    if not out:
        for node in ("n1", "n2", "n3"):
            if isinstance(nodes_info, dict) and node in nodes_info:
                out.append(node)
    return out


def _archive_location(storage: Any) -> tuple[str | None, str | None, str | None]:
    """Return (node, object_key, object_sha256) for Dev A schema or legacy shapes."""
    storage = _normalize_storage(storage)
    # Dev A real schema
    object_key = storage.get("object_key")
    object_sha = storage.get("object_sha256")
    if isinstance(object_key, str) and isinstance(object_sha, str):
        nodes = storage.get("nodes") if isinstance(storage.get("nodes"), dict) else {}
        for node in ("n1", "n2", "n3"):
            st = nodes.get(node)
            if isinstance(st, dict) and st.get("status") == "ok":
                return node, object_key, object_sha
        for node in ("n1", "n2", "n3"):
            if node in nodes:
                return node, object_key, object_sha
        return "n1", object_key, object_sha

    # legacy shapes
    nodes_info = storage.get("nodes") if isinstance(storage.get("nodes"), dict) else storage
    for node in ("n1", "n2", "n3"):
        info = nodes_info.get(node) if isinstance(nodes_info, dict) else None
        if isinstance(info, dict):
            archive = info.get("archive") if isinstance(info.get("archive"), dict) else info
            key = archive.get("key")
            sha = archive.get("sha256")
            if isinstance(key, str) and isinstance(sha, str):
                return node, key, sha
    return None, None, None


def _merkle_siblings_for_leaf(leaves_hex: list[str], leaf_index: int) -> list[dict[str, str]]:
    if leaf_index < 0 or leaf_index >= len(leaves_hex):
        raise ValueError("leaf_index out of range")
    leaves = [bytes.fromhex(h) for h in leaves_hex]
    return hklib.merkle_proof(leaves, leaf_index)


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


async def _read_store_bytes(minio_store: Any, node: str, key: str, *, version_id: str | None = None) -> bytes:
    read = getattr(minio_store, "read_object", None)
    if read is None:
        raise AttributeError("minio_store.read_object missing")
    try:
        params = list(inspect.signature(read).parameters.keys())
    except Exception:
        params = []
    if params and params[0] in {"self", "node"}:
        out = read(node, key, version_id=version_id)
    else:
        out = read(minio_store, node, key, version_id=version_id)
    obj = await _maybe_await(out)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj)
    data = getattr(obj, "data", None)
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError("unsupported read_object return type")


async def _default_decrypt_content(*, event: dict[str, Any], custody: dict[str, Any], settings: Any, minio_store: Any, conn: Any) -> str:
    """Controlled decrypt: returns only 4 sensitive fields when dependencies exist.

    Never returns irreversibly redacted free-text/action/source_node.
    """
    if minio_store is None:
        raise ForensicsError(501, "decryption dependency not available", reason="approval")
    storage = custody.get("storage") if isinstance(custody, dict) else None
    if not isinstance(storage, dict):
        raise ForensicsError(501, "decryption dependency not available", reason="approval")

    node, object_key, object_sha = _archive_location(storage)
    if not node or not object_key or not object_sha:
        raise ForensicsError(501, "decryption dependency not available", reason="approval")

    master_key = getattr(settings, "master_key", None) or getattr(settings, "hk_master_key", None)
    if not master_key:
        raise ForensicsError(501, "decryption dependency not available", reason="approval")

    try:
        from app.domain.privacy_crypto import decrypt_sensitive_fields  # type: ignore
        from app.infra.repositories.subject_keys_repo import read_subject_key
    except Exception as e:
        raise ForensicsError(501, "decryption dependency not available", reason="approval") from e

    # Prefer Dev A read_archived_event when available.
    archived = None
    try:
        from app.infra.minio_store import read_archived_event as _read_archived_event  # type: ignore
        archived = await _read_archived_event(minio_store, node=node, key=object_key, expected_sha256=object_sha, leaf_index=int(event["leaf_index"]))
    except ImportError:
        archived = None
    except ForensicsError:
        raise
    except Exception:
        archived = None

    if archived is None:
        # Fallback: read and parse archive bytes (hash-checked by read path when possible)
        archive_bytes = await _read_store_bytes(minio_store, node, object_key)
        # If Dev A verify_object exists, don't trust blindly when hash mismatched.
        try:
            from app.infra.minio_store import verify_object as _verify_object  # type: ignore
            ok = await _verify_object(minio_store, node, object_key, expected_sha256=object_sha)
            if not ok:
                raise ForensicsError(409, "archive integrity mismatch", reason="approval")
        except ForensicsError:
            raise
        except Exception:
            pass
        try:
            archive = json.loads(archive_bytes.decode("utf-8"))
        except Exception as e:
            raise ForensicsError(500, "archive format invalid", reason="approval") from e
        events = archive.get("events") if isinstance(archive, dict) else None
        if not isinstance(events, list):
            raise ForensicsError(500, "archive format invalid", reason="approval")
        target = str(event.get("log_id"))
        for item in events:
            if isinstance(item, dict) and str(item.get("log_id")) == target:
                archived = item
                break
    if not isinstance(archived, dict):
        raise ForensicsError(404, "event not found in archive", reason="approval")

    sensitive = archived.get("sensitive")
    subject_pseudo = str(archived.get("subject_pseudo") or event.get("subject_pseudo") or "")
    if not isinstance(sensitive, dict) or not subject_pseudo:
        raise ForensicsError(501, "decryption dependency not available", reason="approval")

    try:
        subject_key = await read_subject_key(conn, subject_pseudo, master_key=master_key)
    except Exception as e:
        raise ForensicsError(403, "decryption not permitted or data unavailable", reason="approval") from e

    try:
        fields = decrypt_sensitive_fields(
            sensitive,
            subject_key=subject_key,
            batch_id=event["batch_id"],
            log_id=event["log_id"],
            subject_pseudo=subject_pseudo,
        )
    except Exception as e:
        raise ForensicsError(403, "decryption not permitted or data unavailable", reason="approval") from e

    return json.dumps(fields, ensure_ascii=False, sort_keys=True)


async def search_forensics(
    conn,
    *,
    q: str,
    headers: Mapping[str, str],
    settings: Any,
    page: int = 1,
    page_size: int = 20,
    decrypt: bool = False,
    decrypt_fn=None,
    minio_store: Any = None,
) -> dict[str, Any]:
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
            if decrypt_fn is not None:
                try:
                    params = list(inspect.signature(decrypt_fn).parameters.keys())
                except Exception:
                    params = []
                if len(params) <= 2:
                    content = await _maybe_await(decrypt_fn(event, custody))
                else:
                    content = await _maybe_await(decrypt_fn(event=event, custody=custody, settings=settings, minio_store=minio_store, conn=conn))
            else:
                content = await _default_decrypt_content(event=event, custody=custody, settings=settings, minio_store=minio_store, conn=conn)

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
