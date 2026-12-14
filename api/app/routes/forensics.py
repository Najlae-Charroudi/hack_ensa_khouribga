from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from app.domain.forensics_service import ForensicsError, search_forensics
from app.infra.repositories import audit_repo

router = APIRouter()


@router.get("/forensics/search")
async def forensics_search(
    request: Request,
    q: str = Query(""),
    page: int = Query(1, ge=1),
    page_size: int = Query(1),
    decrypt: bool = Query(False),
):
    pool = request.app.state.db
    settings = request.app.state.settings
    decrypt_fn = getattr(request.app.state, "forensics_decrypt_fn", None)  # Dev A may inject
    minio_store = getattr(request.app.state, "minio_store", None)
    try:
        async with pool.connection() as conn:
            result = await search_forensics(
                conn,
                q=q,
                headers=request.headers,
                settings=settings,
                page=page,
                # La réponse publique est une preuve unique. Une taille
                # invalide reste transmise au service pour un refus audité.
                page_size=1 if 1 <= page_size <= 100 else page_size,
                decrypt=decrypt,
                decrypt_fn=decrypt_fn,
                minio_store=minio_store,
            )
        # audit success in separate committed tx
        async with pool.connection() as conn:
            async with conn.transaction():
                await audit_repo.append_audit_event(conn, **result["audit"])
        metrics = getattr(request.app.state, "metrics", None)
        if metrics is not None:
            metrics.forensic_access.labels(result="allowed").inc()
            metrics.audit_entries.labels(action=result["audit"]["action"], result=result["audit"]["result"]).inc()
        # Le contrat officiel décrit une preuve unique à la racine. La
        # pagination entre services reste disponible, mais l'API ne renvoie
        # pas l'enveloppe interne comme si elle respectait ce schéma.
        items = result["response"]["items"]
        if not items:
            raise HTTPException(status_code=404, detail="no matching event")
        return items[0]
    except ForensicsError as e:
        # audit denial in separate committed tx (never inside rolled-back read tx)
        audit = e.audit or {"action": "forensic_denied", "result": "denied", "role": None,
                            "case_id": None, "reason": None,
                            "details": {"endpoint": "/forensics/search", "http_status": e.status_code}}
        try:
            async with pool.connection() as conn:
                async with conn.transaction():
                    await audit_repo.append_audit_event(conn, **audit)
        except Exception:
            # Ne pas prétendre qu'un refus a été audité lorsque la base échoue.
            raise HTTPException(status_code=503, detail="audit unavailable") from None
        metrics = getattr(request.app.state, "metrics", None)
        if metrics is not None:
            metrics.forensic_access.labels(result="denied").inc()
            metrics.audit_entries.labels(action=audit["action"], result=audit["result"]).inc()
            if e.reason in ("role", "case", "reason", "approval", "export"):
                metrics.forensic_denials.labels(reason=e.reason).inc()
        raise HTTPException(status_code=e.status_code, detail=e.detail)
