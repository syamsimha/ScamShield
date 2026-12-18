"""Authenticated scan-history endpoints backed by Supabase PostgreSQL."""

from typing import Optional

from fastapi import APIRouter, Depends, Request

from app.core.dependencies import require_permission_or_demo, resolve_storage_owner_id
from app.core.errors import ResourceNotFoundException
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import Permission
from app.schemas.history import HistoryDetailResponse, HistoryQueryParams, HistoryResponse
from app.db.repository import ScanRepository

router = APIRouter(prefix="/history", tags=["Scan History"])


@router.get("", response_model=HistoryResponse)
async def get_history(
    request: Request,
    query: HistoryQueryParams = Depends(),
    principal: Optional[AuthenticatedPrincipal] = Depends(require_permission_or_demo(Permission.HISTORY_READ_OWN)),
) -> HistoryResponse:
    database = getattr(request.app.state, "database", None)
    if database is None:
        return HistoryResponse(total_count=0, limit=query.limit, offset=query.offset, items=[])
    owner_user_id = resolve_storage_owner_id(principal)
    return await ScanRepository(database).list_history(owner_user_id, query)


@router.get("/{scan_id}", response_model=HistoryDetailResponse)
async def get_scan_detail(
    scan_id: str,
    request: Request,
    principal: Optional[AuthenticatedPrincipal] = Depends(require_permission_or_demo(Permission.HISTORY_READ_OWN)),
) -> HistoryDetailResponse:
    database = getattr(request.app.state, "database", None)
    if database is None:
        return HistoryDetailResponse(scan=None, findings=[], providers=[], risk=None)
    owner_user_id = resolve_storage_owner_id(principal)
    detail = await ScanRepository(database).get_scan_detail(owner_user_id, scan_id)
    if detail is None:
        raise ResourceNotFoundException("Scan record was not found.")
    return detail
