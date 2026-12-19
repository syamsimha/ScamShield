"""R4 Role-Aware Authentication Endpoints (Register, Bcrypt Login, Profile, Gated Demo Login)."""

from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import APIRouter, Body, Depends, Request, status

from app.core.audit import record_security_audit
from app.core.config import Settings, get_settings
from app.core.dependencies import get_current_principal, require_authenticated_user
from app.core.errors import ForbiddenException
from app.core.permissions import ROLE_PERMISSIONS
from app.core.scan_rate_limit import require_scan_rate_limit
from app.db.repository import ScanRepository
from app.schemas.auth import (
    AuthMeResponse,
    AuthSessionResponse,
    AuthenticatedPrincipal,
    DemoLoginRequest,
    DemoLoginResponse,
    LoginRequest,
    ProfileUpdateRequest,
    RegisterRequest,
)
from app.schemas.enums import AuditEventType, UserRole
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _get_auth_service(request: Request, settings: Settings) -> AuthService:
    svc = getattr(request.app.state, "auth_service", None)
    if isinstance(svc, AuthService):
        return svc
    svc = AuthService(settings=settings)
    request.app.state.auth_service = svc
    return svc


def _get_repository(request: Request) -> Optional[ScanRepository]:
    database = getattr(request.app.state, "database", None)
    if database is not None and hasattr(database, "pool"):
        return ScanRepository(database)
    return None


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AuthSessionResponse:
    """Legacy registration endpoint; disabled outside isolated test environments (use Supabase Auth)."""
    if settings.ENVIRONMENT != "test":
        raise ForbiddenException(
            "Legacy registration is disabled. Use Supabase Auth to create an account."
        )
    svc = _get_auth_service(request, settings)
    repo = _get_repository(request)
    ip = request.client.host if request.client else None
    return await svc.register_user(payload, repository=repo, ip_address=ip)


@router.post("/login", response_model=AuthSessionResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    settings: Settings = Depends(get_settings),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AuthSessionResponse:
    """Legacy login endpoint; disabled outside isolated test environments (use Supabase Auth)."""
    if settings.ENVIRONMENT != "test":
        raise ForbiddenException(
            "Legacy password login is disabled. Use Supabase Auth to sign in."
        )
    svc = _get_auth_service(request, settings)
    repo = _get_repository(request)
    ip = request.client.host if request.client else None
    return await svc.authenticate_user(payload, repository=repo, ip_address=ip)


@router.get("/me", response_model=AuthMeResponse)
async def get_auth_me(
    principal: Optional[AuthenticatedPrincipal] = Depends(get_current_principal),
) -> AuthMeResponse:
    """Return current authenticated user's role and permissions (or GUEST in demo mode)."""
    if principal is None:
        return AuthMeResponse(
            is_authenticated=False,
            user_id=None,
            email=None,
            full_name=None,
            role="GUEST",
            account_status="ACTIVE",
            auth_provider=None,
            permissions=[],
        )
    perms = sorted(p.value for p in ROLE_PERMISSIONS.get(principal.role, set()))
    return AuthMeResponse(
        is_authenticated=True,
        user_id=principal.user_id,
        email=principal.email,
        full_name=principal.full_name,
        role=principal.role.value,
        account_status=principal.account_status.value,
        auth_provider=principal.provider.value,
        permissions=perms,
    )


@router.patch("/profile", response_model=AuthMeResponse)
async def update_own_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AuthMeResponse:
    """Update the authenticated user's own display name (never role or account_status)."""
    repo = _get_repository(request)
    if repo is not None and repo.pool is not None:
        async with repo.pool.acquire() as conn:
            await conn.execute(
                """
                UPDATE public.profiles
                SET full_name = $2, updated_at = timezone('utc', now())
                WHERE id::text = $1
                """,
                principal.user_id,
                payload.full_name,
            )

    ip = request.client.host if request.client else None
    record_security_audit(
        event_type=AuditEventType.PROFILE_UPDATED,
        action="self_profile_update",
        actor_user_id=principal.user_id,
        actor_role=principal.role,
        details={"updated_fields": ["full_name"]},
        ip_address=ip,
    )
    perms = sorted(p.value for p in ROLE_PERMISSIONS.get(principal.role, set()))
    return AuthMeResponse(
        is_authenticated=True,
        user_id=principal.user_id,
        email=principal.email,
        full_name=payload.full_name,
        role=principal.role.value,
        account_status=principal.account_status.value,
        auth_provider=principal.provider.value,
        permissions=perms,
    )


@router.post("/demo-login", response_model=DemoLoginResponse)
async def demo_login(
    request: Request,
    payload: Optional[DemoLoginRequest] = Body(default=None),
    settings: Settings = Depends(get_settings),
) -> DemoLoginResponse:
    """Issue a short-lived local-demo bearer token strictly for isolated test environments."""
    if settings.ENVIRONMENT != "test":
        raise ForbiddenException("Demo authentication is not available in this environment.")
    if not settings.DEMO_AUTH_ENABLED:
        raise ForbiddenException("Demo authentication is disabled.")
    if not settings.DEMO_AUTH_SECRET or not settings.DEMO_AUTH_SECRET.strip():
        raise ForbiddenException("Demo authentication is not configured.")

    requested_role = payload.role if payload is not None else "USER"
    now = datetime.now(timezone.utc)
    expires_in = settings.DEMO_ACCESS_TOKEN_TTL_SECONDS
    is_admin = requested_role == "ADMIN"

    user_id = "demo-hackathon-admin" if is_admin else "demo-hackathon-user"
    email = "admin.demo@scamshield.local" if is_admin else "demo.user@scamshield.local"
    full_name = "Local Security Admin" if is_admin else "Local Demo User"

    jwt_payload = {
        "sub": user_id,
        "email": email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
        "aud": settings.SUPABASE_JWT_AUDIENCE,
        "app_metadata": {
            "role": requested_role,
            "account_status": "ACTIVE",
        },
        "user_metadata": {
            "full_name": full_name,
        },
    }
    access_token = jwt.encode(
        jwt_payload,
        settings.DEMO_AUTH_SECRET,
        algorithm="HS256",
    )

    ip = request.client.host if request.client else None
    record_security_audit(
        event_type=AuditEventType.LOGIN_SUCCESS,
        action="demo_role_login",
        actor_user_id=user_id,
        actor_role=UserRole(requested_role),
        details={"email": email, "role": requested_role, "mode": "demo_login"},
        ip_address=ip,
    )
    repo = _get_repository(request)
    if repo is not None and repo.pool is not None:
        try:
            await repo.record_rbac_audit_event(
                owner_user_id=user_id,
                actor_role=requested_role,
                event_type=AuditEventType.LOGIN_SUCCESS.value,
                action="demo_role_login",
                details={"email": email, "role": requested_role, "mode": "demo_login"},
                ip_address=ip,
            )
        except Exception:
            pass

    return DemoLoginResponse(
        access_token=access_token,
        expires_in=expires_in,
        user_id=user_id,
        email=email,
        role=requested_role,
        full_name=full_name,
    )
