from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.domain.privacy_crypto import pseudonymize_subject
from app.domain.erasure_service import ErasureError, erase_subject, get_subject_status
from app.infra.repositories import audit_repo

router = APIRouter()


@router.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    pool = request.app.state.db
    settings = request.app.state.settings
    if not settings.hmac_key:
        raise HTTPException(status_code=503, detail="privacy unavailable")
    subject_pseudo = pseudonymize_subject(subject_id, settings.hmac_key)
    try:
        async with pool.connection() as conn:
            async with conn.transaction():
                result = await erase_subject(conn, subject_pseudo=subject_pseudo, headers=request.headers, settings=settings)
        metrics = getattr(request.app.state, "metrics", None)
        if metrics is not None:
            metrics.privacy_erasure.labels(result="success").inc()
            metrics.audit_entries.labels(action="erase", result=result["result"]).inc()
        return result
    except ErasureError as e:
        # Audit denial in a separate committed transaction (the failed tx is rolled back).
        try:
            async with pool.connection() as conn:
                async with conn.transaction():
                    await audit_repo.append_audit_event(
                        conn,
                        action="erase",
                        result="denied",
                        role="jury",
                        case_id=None,
                        reason=None,
                        details={"subject_pseudo": subject_pseudo, "http_status": e.status_code, "cause": e.audit_reason or "auth"},
                    )
        except Exception:
            raise HTTPException(status_code=503, detail="audit unavailable") from None
        metrics = getattr(request.app.state, "metrics", None)
        if metrics is not None:
            metrics.privacy_erasure.labels(result="failed").inc()
            metrics.audit_entries.labels(action="erase", result="denied").inc()
        raise HTTPException(status_code=e.status_code, detail=e.detail)


@router.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    pool = request.app.state.db
    if not request.app.state.settings.hmac_key:
        raise HTTPException(status_code=503, detail="privacy unavailable")
    subject_pseudo = pseudonymize_subject(subject_id, request.app.state.settings.hmac_key)
    async with pool.connection() as conn:
        return await get_subject_status(conn, subject_pseudo)
