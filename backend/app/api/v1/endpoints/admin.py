"""R4 Administrator Audit Log & Protected Report Moderation Endpoints."""

from typing import Optional
from fastapi import APIRouter, Depends, Query, Request, status

from app.core.audit import get_recent_audit_events, record_security_audit, scrub_sensitive_details
from app.core.config import Settings, get_settings
from app.core.dependencies import require_admin, require_super_admin
from app.core.errors import ResourceNotFoundException
from app.core.scan_rate_limit import require_scan_rate_limit
from app.db.repository import ScanRepository
from app.schemas.auth import (
    AdminCreateUserRequest,
    AdminUpdateUserRoleRequest,
    AdminUpdateUserStatusRequest,
    AdminUserRecord,
    AdminUsersListResponse,
    AuthenticatedPrincipal,
)
from app.schemas.community import (
    AdminReportRecord,
    AdminReportsResponse,
    AuditLogEntry,
    AuditLogsResponse,
    ReportModerationRequest,
)
from app.schemas.enums import AuditEventType
from app.services.admin_user_service import AdminUserService
from app.services.community_service import CommunityService

router = APIRouter(prefix="/admin", tags=["Admin & Audit Controls"])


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


def _get_admin_user_service(request: Request, settings: Settings) -> AdminUserService:
    svc = getattr(request.app.state, "admin_user_service", None)
    if isinstance(svc, AdminUserService):
        return svc
    svc = AdminUserService(settings=settings)
    request.app.state.admin_user_service = svc
    return svc


@router.get("/users", response_model=AdminUsersListResponse)
async def list_admin_users(
    request: Request,
    search: Optional[str] = Query(default=None, max_length=120),
    role: Optional[str] = Query(default=None),
    account_status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: AuthenticatedPrincipal = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminUsersListResponse:
    """List user accounts with search and role/status filtering (ADMIN / SUPER_ADMIN only)."""
    svc = _get_admin_user_service(request, settings)
    repo = _get_repository(request)
    return await svc.list_users(
        repository=repo,
        search=search,
        role_filter=role,
        status_filter=account_status,
        limit=limit,
        offset=offset,
    )


@router.post("/users", response_model=AdminUserRecord, status_code=status.HTTP_201_CREATED)
async def create_admin_user(
    payload: AdminCreateUserRequest,
    request: Request,
    admin: AuthenticatedPrincipal = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminUserRecord:
    """Create a USER (ADMIN/SUPER_ADMIN) or ADMIN (SUPER_ADMIN only) via Supabase Auth Admin API."""
    svc = _get_admin_user_service(request, settings)
    repo = _get_repository(request)
    ip = request.client.host if request.client else None
    return await svc.create_user(
        actor=admin,
        payload=payload,
        repository=repo,
        ip_address=ip,
    )


@router.patch("/users/{user_id}/status", response_model=AdminUserRecord)
async def update_admin_user_status(
    user_id: str,
    payload: AdminUpdateUserStatusRequest,
    request: Request,
    admin: AuthenticatedPrincipal = Depends(require_admin),
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminUserRecord:
    """Activate or suspend a user account (protects SUPER_ADMIN & last active owner)."""
    svc = _get_admin_user_service(request, settings)
    repo = _get_repository(request)
    ip = request.client.host if request.client else None
    return await svc.update_user_status(
        actor=admin,
        target_user_id=user_id,
        new_status=payload.account_status,
        repository=repo,
        ip_address=ip,
    )


@router.patch("/users/{user_id}/role", response_model=AdminUserRecord)
async def update_admin_user_role(
    user_id: str,
    payload: AdminUpdateUserRoleRequest,
    request: Request,
    super_admin: AuthenticatedPrincipal = Depends(require_super_admin),
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminUserRecord:
    """Change a user's role between USER and ADMIN (SUPER_ADMIN only)."""
    svc = _get_admin_user_service(request, settings)
    repo = _get_repository(request)
    ip = request.client.host if request.client else None
    return await svc.update_user_role(
        actor=super_admin,
        target_user_id=user_id,
        new_role=payload.role,
        repository=repo,
        ip_address=ip,
    )


@router.get("/audit-logs", response_model=AuditLogsResponse)
async def list_admin_audit_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    _admin: AuthenticatedPrincipal = Depends(require_admin),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AuditLogsResponse:
    """View critical security and moderation audit entries (ADMIN / OWNER only)."""
    repo = _get_repository(request)
    db_rows = []
    if repo is not None and repo.pool is not None:
        try:
            db_rows = await repo.list_audit_events(limit=limit)
        except Exception:
            db_rows = []

    mem_rows = get_recent_audit_events(limit=limit)

    merged_by_sig = {}
    for row in db_rows + mem_rows:
        sig = f"{row.get('event_type')}|{row.get('action')}|{row.get('owner_user_id')}|{str(row.get('created_at'))[:19]}"
        if sig not in merged_by_sig:
            merged_by_sig[sig] = AuditLogEntry(
                id=str(row.get("id")),
                owner_user_id=row.get("owner_user_id"),
                actor_role=row.get("actor_role"),
                event_type=str(row.get("event_type")),
                action=str(row.get("action")),
                details=scrub_sensitive_details(row.get("details")),
                ip_address=row.get("ip_address"),
                request_id=row.get("request_id"),
                created_at=str(row.get("created_at")),
            )

    items = sorted(merged_by_sig.values(), key=lambda entry: entry.created_at, reverse=True)[:limit]
    return AuditLogsResponse(total_count=len(items), items=items)


@router.get("/reports", response_model=AdminReportsResponse)
async def list_admin_reports(
    request: Request,
    limit: int = Query(default=100, ge=1, le=200),
    _admin: AuthenticatedPrincipal = Depends(require_admin),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminReportsResponse:
    """Return full moderation queue of community scam reports (ADMIN / OWNER only)."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    return await svc.list_reports_for_admin(repository=repo, limit=limit)


@router.patch("/reports/{report_id}/status", response_model=AdminReportRecord)
async def moderate_report_status(
    report_id: str,
    payload: ReportModerationRequest,
    request: Request,
    admin: AuthenticatedPrincipal = Depends(require_admin),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AdminReportRecord:
    """Verify or dismiss a reported scam cluster and log the action to the audit trail."""
    svc = _get_community_service(request)
    repo = _get_repository(request)
    updated = await svc.update_report_status(
        report_id=report_id,
        status=payload.status,
        moderation_note=payload.note,
        repository=repo,
    )
    if updated is None:
        raise ResourceNotFoundException("Scam report was not found.")

    ip = request.client.host if request.client else None
    details = {
        "report_id": report_id,
        "new_status": payload.status,
        "category": updated.category,
        "group_key": updated.group_key,
    }
    if payload.note:
        details["note"] = payload.note

    record_security_audit(
        event_type=AuditEventType.REPORT_MODERATED,
        action=f"report_status_{payload.status.lower()}",
        actor_user_id=admin.user_id,
        actor_role=admin.role,
        details=details,
        ip_address=ip,
    )
    if repo is not None and repo.pool is not None:
        try:
            await repo.record_rbac_audit_event(
                owner_user_id=admin.user_id,
                actor_role=admin.role.value,
                event_type=AuditEventType.REPORT_MODERATED.value,
                action=f"report_status_{payload.status.lower()}",
                details=details,
                ip_address=ip,
            )
        except Exception:
            pass

    return updated
