"""La métrique d'audit doit provenir d'un vrai recalcul."""

from datetime import datetime, timezone

from app.domain.audit_chain import build_audit_payload, compute_audit_hash
from app.main import _verify_audit_rows


def test_recomputed_audit_chain_detects_tampering():
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    payload = build_audit_payload(at=at, action="erase", result="success", details={})
    genesis = "0" * 64
    digest = compute_audit_hash(genesis, payload)
    row = (at, "erase", None, None, None, "success", {}, genesis, digest)
    assert _verify_audit_rows([row]) is True
    corrupted = (at, "erase", None, None, None, "failed", {}, genesis, digest)
    assert _verify_audit_rows([corrupted]) is False
