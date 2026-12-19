"""Reusable FastAPI authentication and authorization dependency providers for ScamShield AI."""

import inspect
from typing import Callable, Optional
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.audit import record_security_audit
from app.core.auth import TokenVerifier, get_token_verifier
from app.core.config import Settings, get_settings
from app.core.errors import (
    ForbiddenException,
    ServiceUnavailableException,
    UnauthorizedException,
)
from app.core.permissions import has_permission
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import AccountStatus, AuditEventType, Permission, UserRole

# HTTP Bearer authentication scheme without automatic error raising
# (auto_error=False allows optional auth and clean custom 401 responses)
http_bearer = HTTPBearer(auto_error=False)

# Explicit storage scope for unauthenticated local demo sessions (never represents an authenticated user)
ANONYMOUS_DEMO_OWNER_ID = "anonymous-demo"


def resolve_storage_owner_id(principal: Optional[AuthenticatedPrincipal]) -> str:
    """Return authenticated user_id or explicit anonymous demo owner scope."""
    return principal.user_id if principal is not None else ANONYMOUS_DEMO_OWNER_ID


async def get_current_principal(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(http_bearer),
    verifier: TokenVerifier = Depends(get_token_verifier),
    settings: Settings = Depends(get_settings),
) -> Optional[AuthenticatedPrincipal]:
    """Extract and verify bearer credentials from the Authorization header if provided.

    In staging/production, authoritative role & account_status MUST be verified from
    public.profiles; if the database is unreachable or profile is missing, fails closed.
    """
    if credentials is None:
        return None

    token = credentials.credentials
    if not token or not token.strip():
        raise UnauthorizedException(message="Invalid or empty authorization token provided.")

    principal = await verifier.verify_token(token.strip())

    require_authoritative_db = settings.ENVIRONMENT in {"production", "staging"}
    database = getattr(request.app.state, "database", None)
    pool = getattr(database, "pool", None) if database is not None else None

    if pool is None:
        if require_authoritative_db:
            raise ServiceUnavailableException(
                message="Authorization profile store is temporarily unavailable."
            )
        return principal

    try:
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT role, account_status, full_name, auth_provider
                FROM public.profiles
                WHERE id::text = $1
                LIMIT 1
                """,
                principal.user_id,
            )
    except Exception:
        raise ServiceUnavailableException(
            message="Authorization profile store is temporarily unavailable."
        )

    if row is None:
        if require_authoritative_db:
            raise UnauthorizedException(
                message="User profile record not found or account not provisioned."
            )
        return principal

    updates: dict = {}
    raw_role = row.get("role")
    if raw_role:
        try:
            updates["role"] = UserRole(str(raw_role).upper().strip())
        except ValueError:
            # Invalid role in DB fails safely to least-privilege USER
            updates["role"] = UserRole.USER
    else:
        updates["role"] = UserRole.USER

    raw_status = row.get("account_status")
    if raw_status:
        try:
            updates["account_status"] = AccountStatus(str(raw_status).upper().strip())
        except ValueError:
            # Invalid status fails closed to SUSPENDED
            updates["account_status"] = AccountStatus.SUSPENDED
    else:
        updates["account_status"] = AccountStatus.SUSPENDED

    if row.get("full_name"):
        updates["full_name"] = str(row["full_name"])

    return principal.model_copy(update=updates)


async def require_authenticated_user(
    principal: Optional[AuthenticatedPrincipal] = Depends(get_current_principal),
) -> AuthenticatedPrincipal:
    """Enforce that the request originates from a verified, active user.

    Raises:
        UnauthorizedException (HTTP 401): If missing authentication credentials.
        ForbiddenException (HTTP 403): If authenticated user is suspended or pending activation.
    """
    if principal is None:
        raise UnauthorizedException(message="Authentication credentials required.")

    if not principal.is_active:
        raise ForbiddenException(message="Access forbidden: User account is inactive or suspended.")

    return principal


async def require_admin(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """Enforce that the requesting principal holds administrative authority (ADMIN or OWNER).

    Raises:
        ForbiddenException (HTTP 403): If the authenticated principal is a regular USER.
    """
    if not has_permission(principal, Permission.ADMIN_OPERATIONS):
        record_security_audit(
            event_type=AuditEventType.PERMISSION_DENIED,
            action="admin_access_denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            details={
                "attempted_path": request.url.path,
                "attempted_method": request.method,
                "required_role": "ADMIN",
            },
        )
        raise ForbiddenException(
            message="Access forbidden: Administrator privileges required for this operation."
        )

    return principal


async def require_owner(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    """Enforce that the requesting principal holds root OWNER authority.

    Rules:
    - Regular users are denied (HTTP 403).
    - Administrators (ADMIN) are denied (HTTP 403).
    - Only OWNER is granted access.

    Raises:
        ForbiddenException (HTTP 403): If the authenticated principal is not the OWNER.
    """
    if not has_permission(principal, Permission.OWNER_OPERATIONS):
        record_security_audit(
            event_type=AuditEventType.PERMISSION_DENIED,
            action="owner_access_denied",
            actor_user_id=principal.user_id,
            actor_role=principal.role,
            details={
                "attempted_path": request.url.path,
                "attempted_method": request.method,
                "required_role": "OWNER",
            },
        )
        raise ForbiddenException(
            message="Access forbidden: System OWNER privileges required for this operation."
        )

    return principal


require_super_admin = require_owner


def require_permission(permission: Permission) -> Callable:
    """Factory dependency to enforce a specific granular application permission."""

    async def permission_dependency(
        request: Request,
        principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    ) -> AuthenticatedPrincipal:
        if not has_permission(principal, permission):
            record_security_audit(
                event_type=AuditEventType.PERMISSION_DENIED,
                action=f"permission_denied_{permission.value}",
                actor_user_id=principal.user_id,
                actor_role=principal.role,
                details={
                    "attempted_path": request.url.path,
                    "attempted_method": request.method,
                    "required_permission": permission.value,
                },
            )
            raise ForbiddenException(
                message=f"Access forbidden: Lacking required permission '{permission.value}'."
            )
        return principal

    return permission_dependency


def require_permission_or_demo(permission: Permission) -> Callable:
    """Allow authenticated RBAC access, or unauthenticated access in local development demo mode.

    Never fabricates a fake authenticated principal when credentials are omitted.
    """

    async def demo_or_permission_dependency(
        request: Request,
        principal: Optional[AuthenticatedPrincipal] = Depends(get_current_principal),
        settings: Settings = Depends(get_settings),
    ) -> Optional[AuthenticatedPrincipal]:
        override = request.app.dependency_overrides.get(require_authenticated_user)
        if override is not None:
            resolved = override()
            if inspect.isawaitable(resolved):
                resolved = await resolved
            principal = resolved

        if principal is not None:
            if not principal.is_active:
                raise ForbiddenException(
                    message="Access forbidden: User account is inactive or suspended."
                )
            if not has_permission(principal, permission):
                record_security_audit(
                    event_type=AuditEventType.PERMISSION_DENIED,
                    action=f"permission_denied_{permission.value}",
                    actor_user_id=principal.user_id,
                    actor_role=principal.role,
                    details={
                        "attempted_path": request.url.path,
                        "attempted_method": request.method,
                        "required_permission": permission.value,
                    },
                )
                raise ForbiddenException(
                    message=f"Access forbidden: Lacking required permission '{permission.value}'."
                )
            return principal

        has_supabase_secret = bool(
            settings.SUPABASE_JWT_SECRET and settings.SUPABASE_JWT_SECRET.strip()
        )
        has_supabase_url = bool(
            settings.SUPABASE_URL
            and settings.SUPABASE_URL.strip()
            and "your-project-id" not in settings.SUPABASE_URL.lower()
        )
        has_supabase_auth = (
            has_supabase_secret or has_supabase_url or bool(settings.expected_jwt_issuer)
        )
        if (
            settings.ENVIRONMENT == "development"
            and settings.ALLOW_UNAUTHENTICATED_DEMO
            and not has_supabase_auth
        ):
            return None

        raise UnauthorizedException(message="Authentication credentials required.")

    return demo_or_permission_dependency

