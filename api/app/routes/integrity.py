from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.domain.authz import validate_bearer
from app.domain.integrity_service import verify_custody_rows
from app.infra.repositories import integrity_repo

router = APIRouter()


def _require_jury_bearer(request: Request) -> None:
    settings = request.app.state.settings
    decision = validate_bearer(request.headers, getattr(settings, "jury_token", ""))
    if not decision.ok:
        raise HTTPException(status_code=decision.http_status, detail=decision.detail)


@router.get("/integrity/status")
async def integrity_status(request: Request):
    pool = request.app.state.db
    async with pool.connection() as conn:
        items, total = await integrity_repo.list_integrity_incidents(conn, limit=100, offset=0)
        # also expose lightweight counts
        async with conn.cursor() as cur:
            await cur.execute("SELECT integrity_status, COUNT(*) FROM custody GROUP BY integrity_status")
            counts_rows = await cur.fetchall()
    counts = {r[0]: int(r[1]) for r in counts_rows}
    for item in items:
        for k in ("detected_at", "resolved_at"):
            v = item.get(k)
            if hasattr(v, "isoformat"):
                item[k] = v.isoformat().replace("+00:00", "Z")
    return {"status_counts": counts, "incidents": items, "total": total}


@router.post("/integrity/verify")
async def integrity_verify(request: Request):
    _require_jury_bearer(request)
    pool = request.app.state.db
    minio_store = getattr(request.app.state, "minio_store", None)  # Dev A dependency
    async with pool.connection() as conn:
        async with conn.transaction():
            result = await verify_custody_rows(conn, minio_store=minio_store, limit=100)
    if result.get("status") == "blocked":
        # explicit blocked state, no fake verification
        raise HTTPException(status_code=503, detail=result)
    return result
