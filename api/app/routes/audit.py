from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.infra.repositories import audit_repo

router = APIRouter()


def _require_investigator(request: Request) -> None:
    if request.headers.get("X-HK-Role") != "investigator":
        # Denial audit is best-effort in route caller context would require DB; kept minimal here.
        raise HTTPException(status_code=403, detail="investigator role required")


@router.get("/audit/access")
async def audit_access(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    action: str | None = Query(None),
    result: str | None = Query(None),
):
    _require_investigator(request)
    pool = request.app.state.db
    offset = (page - 1) * page_size
    async with pool.connection() as conn:
        items, total = await audit_repo.list_audit_entries(conn, limit=page_size, offset=offset, action=action, result=result)
    # normalize datetime/json for JSON response
    for item in items:
        at = item.get("at")
        if hasattr(at, "isoformat"):
            item["at"] = at.isoformat().replace("+00:00", "Z")
    return {"items": items, "page": page, "page_size": page_size, "total": total}
