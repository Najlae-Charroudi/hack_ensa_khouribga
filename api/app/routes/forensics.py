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
    page_size: int = Query(20, ge=1, le=100),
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
                page_size=page_size,
                decrypt=decrypt,
                decrypt_fn=decrypt_fn,
                minio_store=minio_store,
            )
        # audit success in separate committed tx
        async with pool.connection() as conn:
            async with conn.transaction():
                await audit_repo.append_audit_event(conn, **result["audit"])
        return result["response"]
    except ForensicsError as e:
        # audit denial in separate committed tx (never inside rolled-back read tx)
        if e.audit:
            try:
                async with pool.connection() as conn:
                    async with conn.transaction():
                        await audit_repo.append_audit_event(conn, **e.audit)
            except Exception:
                pass
        raise HTTPException(status_code=e.status_code, detail=e.detail)
