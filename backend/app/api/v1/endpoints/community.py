"""R3 Community Scam Reporting, Hourly Trending Feed & 5-Question Awareness Quiz Endpoints."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.core.audit import record_security_audit
from app.core.dependencies import (
    Permission,
    require_permission_or_demo,
    resolve_storage_owner_id,
)
from app.core.scan_rate_limit import require_scan_rate_limit
from app.db.repository import ScanRepository
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.community import (
    QuizSessionResponse,
    QuizSubmissionRequest,
    QuizSubmissionResponse,
    ReportsOverviewResponse,
    ScamReportCreateRequest,
    ScamReportItem,
    TrendingFeedResponse,
)
from app.schemas.enums import AuditEventType
from app.services.community_service import CommunityService

router = APIRouter(prefix="/community", tags=["Community & Awareness"])


def _get_community_service(request: Request) -> CommunityService:
    svc = getattr(request.app.state, "community_service", None)
    if isinstance(svc, CommunityService):
        return svc
    settings = getattr(request.app.state, "settings", None)
    svc = CommunityService(settings=settings)
    request.app.state.community_service = svc
    return svc


def _get_repository(request: Request) -> Optional[ScanRepository]:
    database = getattr(request.app.state, "database", None)
    if database is not None and hasattr(database, "pool"):
        return ScanRepository(database)
    return None


@router.get("/reports", response_model=ReportsOverviewResponse)
async def list_community_reports(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_permission_or_demo(Permission.HISTORY_READ_OWN)
    ),
) -> ReportsOverviewResponse:
    """Return grouped user scam report clusters alongside recent sanitized submissions."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    return await svc.get_reports_overview(repository=repo, limit=limit)


@router.post("/reports", response_model=ScamReportItem, status_code=status.HTTP_201_CREATED)
async def submit_community_report(
    payload: ScamReportCreateRequest,
    request: Request,
    principal: Optional[AuthenticatedPrincipal] = Depends(
        require_permission_or_demo(Permission.SCAN_EXECUTE)
    ),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> ScamReportItem:
    """Submit a suspicious URL or message report, sanitize PII, and group into clusters."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    owner_user_id = resolve_storage_owner_id(principal)
    item = await svc.submit_report(payload, owner_user_id=owner_user_id, repository=repo)

    ip = request.client.host if request.client else None
    details = {
        "report_id": item.id,
        "target_type": item.target_type,
        "category": item.category,
        "group_key": item.group_key,
        "source": item.source,
    }
    record_security_audit(
        event_type=AuditEventType.REPORT_SUBMITTED,
        action="scam_report_submitted",
        actor_user_id=principal.user_id if principal else owner_user_id,
        actor_role=principal.role if principal else None,
        details=details,
        ip_address=ip,
    )
    if repo is not None and repo.pool is not None:
        try:
            await repo.record_rbac_audit_event(
                owner_user_id=principal.user_id if principal else owner_user_id,
                actor_role=principal.role.value if principal else "GUEST",
                event_type=AuditEventType.REPORT_SUBMITTED.value,
                action="scam_report_submitted",
                details=details,
                ip_address=ip,
            )
        except Exception:
            pass
    return item


@router.get("/trending", response_model=TrendingFeedResponse)
async def get_trending_scams_feed(
    request: Request,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_permission_or_demo(Permission.HISTORY_READ_OWN)
    ),
) -> TrendingFeedResponse:
    """Return hourly refreshed trending scams feed."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    intel = getattr(request.app.state, "threat_intel", None)
    feed_store = getattr(intel, "feed_store", None)
    return await svc.get_trending_feed(repository=repo, feed_store=feed_store)


@router.post("/trending/refresh", response_model=TrendingFeedResponse)
async def refresh_trending_scams_feed(
    request: Request,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_permission_or_demo(Permission.SCAN_EXECUTE)
    ),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> TrendingFeedResponse:
    """Explicitly trigger an immediate aggregation pass for the hourly trending scams feed."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    intel = getattr(request.app.state, "threat_intel", None)
    feed_store = getattr(intel, "feed_store", None)
    return await svc.refresh_trending_feed(repository=repo, feed_store=feed_store)


@router.get("/quiz", response_model=QuizSessionResponse)
async def get_awareness_quiz(request: Request) -> QuizSessionResponse:
    """Generate a 5-question cybersecurity & scam awareness quiz without revealing answers."""
    svc = _get_community_service(request)
    return svc.create_quiz_session()


@router.post("/quiz/submit", response_model=QuizSubmissionResponse)
async def submit_awareness_quiz(
    payload: QuizSubmissionRequest,
    request: Request,
) -> QuizSubmissionResponse:
    """Grade a 5-question awareness quiz submission and return score + explanations."""
    svc = _get_community_service(request)
    try:
        return svc.grade_quiz(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None
