"""Authenticated database-backed scan telemetry endpoint."""

from typing import Optional

from fastapi import APIRouter, Depends, Request

from app.core.dependencies import require_permission_or_demo, resolve_storage_owner_id
from app.db.repository import ScanRepository
from app.schemas.analytics import AnalyticsOverviewResponse
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import Permission

router = APIRouter(prefix="/analytics", tags=["Analytics"])


@router.get("/overview", response_model=AnalyticsOverviewResponse)
async def get_analytics_overview(
    request: Request,
    principal: Optional[AuthenticatedPrincipal] = Depends(require_permission_or_demo(Permission.ANALYTICS_READ_OWN)),
) -> AnalyticsOverviewResponse:
    database = getattr(request.app.state, "database", None)
    if database is None:
        return AnalyticsOverviewResponse(total_scans=0)
    owner_user_id = resolve_storage_owner_id(principal)
    return await ScanRepository(database).get_analytics(owner_user_id)
