from __future__ import annotations

from typing import Any, Mapping, Sequence


ALLOWED_NODE = {"n1", "n2", "n3"}
ALLOWED_INTEGRITY_STATUS = {"pending", "valid", "corrupt", "restored", "failed", "erased"}


def _is_hex64(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value.lower())


def build_forensic_proof(
    *,
    query: str,
    log_id: str,
    content: str,
    leaf_hash: str,
    siblings: Sequence[Mapping[str, Any]],
    root: str,
    valid: bool,
    batch_id: str,
    source_module: str,
    received_at: str,
    storage_nodes: Sequence[str],
    chain_valid: bool,
    signature_valid: bool,
    integrity_status: str,
) -> dict[str, Any]:
    """Assemble a forensic proof object matching KIT/contracts/forensic-proof.schema.json.

    This is a pure assembler/validator; callers provide verified inputs.
    """
    if not isinstance(query, str) or not query:
        raise ValueError("query is required")
    if not isinstance(log_id, str) or not log_id:
        raise ValueError("log_id is required")
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    if not _is_hex64(leaf_hash):
        raise ValueError("leaf_hash must be 64-char hex")
    if not _is_hex64(root):
        raise ValueError("root must be 64-char hex")
    if not isinstance(valid, bool):
        raise ValueError("valid must be bool")

    norm_siblings = []
    for s in siblings:
        pos = s.get("position")
        h = s.get("hash")
        if pos not in {"left", "right"}:
            raise ValueError("sibling.position must be left|right")
        if not _is_hex64(str(h)):
            raise ValueError("sibling.hash must be 64-char hex")
        norm_siblings.append({"position": pos, "hash": str(h).lower()})

    nodes = list(storage_nodes)
    if not nodes or any(n not in ALLOWED_NODE for n in nodes):
        raise ValueError("storage_nodes must be non-empty subset of n1/n2/n3")
    # schema requires uniqueItems
    if len(set(nodes)) != len(nodes):
        raise ValueError("storage_nodes must be unique")

    if not isinstance(batch_id, str) or not batch_id:
        raise ValueError("batch_id is required")
    if not isinstance(source_module, str) or not source_module:
        raise ValueError("source_module is required")
    if not isinstance(received_at, str) or not received_at:
        raise ValueError("received_at is required")
    if not isinstance(chain_valid, bool) or not isinstance(signature_valid, bool):
        raise ValueError("chain_valid/signature_valid must be bool")
    if integrity_status not in ALLOWED_INTEGRITY_STATUS:
        raise ValueError("invalid integrity_status")

    return {
        "query": query,
        "log": {"log_id": log_id, "content": content},
        "merkle_proof": {
            "leaf_hash": leaf_hash.lower(),
            "siblings": norm_siblings,
            "root": root.lower(),
            "valid": valid,
        },
        "custody": {
            "batch_id": batch_id,
            "source_module": source_module,
            "received_at": received_at,
            "storage_nodes": nodes,
            "chain_valid": chain_valid,
            "signature_valid": signature_valid,
            "integrity_status": integrity_status,
        },
    }
