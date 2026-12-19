"""R4 Authentication Service with bcrypt password hashing and role-aware JWT issuance."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
from uuid import uuid4

import jwt

from app.core.audit import record_security_audit
from app.core.config import Settings, get_settings
from app.core.errors import ForbiddenException, InvalidInputException, ServiceUnavailableException, UnauthorizedException
from app.core.passwords import hash_password, verify_password
from app.db.repository import ScanRepository
from app.schemas.auth import AuthSessionResponse, AuthUserProfile, LoginRequest, RegisterRequest
from app.schemas.enums import AccountStatus, AuditEventType, UserRole


class AuthService:
    """Manage user registration, bcrypt login verification, and JWT issuance."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        # In-memory user store for test/offline fallback; Supabase app_users takes precedence when connected
        self._memory_users: Dict[str, Dict[str, Any]] = {}

    def _get_signing_secret(self) -> str:
        if self.settings.SUPABASE_JWT_SECRET and self.settings.SUPABASE_JWT_SECRET.strip():
            return self.settings.SUPABASE_JWT_SECRET.strip()
        if (
            self.settings.DEMO_AUTH_ENABLED
            and self.settings.ENVIRONMENT in {"development", "test"}
            and self.settings.DEMO_AUTH_SECRET
            and self.settings.DEMO_AUTH_SECRET.strip()
        ):
            return self.settings.DEMO_AUTH_SECRET.strip()
        raise ServiceUnavailableException(
            message="Authentication signing secret is not configured."
        )

    def issue_jwt_for_user(self, user: Dict[str, Any]) -> AuthSessionResponse:
        secret = self._get_signing_secret()
        now = datetime.now(timezone.utc)
        expires_in = self.settings.DEMO_ACCESS_TOKEN_TTL_SECONDS
        role_enum = UserRole(str(user["role"]).upper())
        status_enum = AccountStatus(str(user.get("account_status", "ACTIVE")).upper())

        payload = {
            "sub": str(user["id"]),
            "email": str(user["email"]),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
            "aud": self.settings.SUPABASE_JWT_AUDIENCE,
            "app_metadata": {
                "role": role_enum.value,
                "account_status": status_enum.value,
            },
            "user_metadata": {
                "full_name": str(user["full_name"]),
            },
        }
        token = jwt.encode(payload, secret, algorithm="HS256")
        return AuthSessionResponse(
            access_token=token,
            token_type="bearer",
            expires_in=expires_in,
            user=AuthUserProfile(
                user_id=str(user["id"]),
                email=str(user["email"]),
                full_name=str(user["full_name"]),
                role=role_enum,
                account_status=status_enum,
            ),
        )

    async def register_user(
        self,
        request: RegisterRequest,
        *,
        repository: Optional[ScanRepository] = None,
        ip_address: Optional[str] = None,
        role_override: Optional[UserRole] = None,
    ) -> AuthSessionResponse:
        """Create a bcrypt-hashed account (strictly USER role on public registration)."""
        email = request.email.strip().lower()
        assigned_role = role_override.value if role_override else UserRole.USER.value

        existing = None
        if repository is not None and repository.pool is not None:
            existing = await repository.get_app_user_by_email(email)
        if existing is None:
            existing = self._memory_users.get(email)

        if existing is not None:
            raise InvalidInputException(f"An account with email '{email}' is already registered.")

        hashed = hash_password(request.password)

        stored_user: Optional[Dict[str, Any]] = None
        if repository is not None and repository.pool is not None:
            stored_user = await repository.create_app_user(
                email=email,
                full_name=request.full_name,
                password_hash=hashed,
                role=assigned_role,
            )

        if stored_user is None:
            stored_user = {
                "id": str(uuid4()),
                "email": email,
                "full_name": request.full_name,
                "password_hash": hashed,
                "role": assigned_role,
                "account_status": AccountStatus.ACTIVE.value,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        else:
            stored_user["password_hash"] = hashed

        self._memory_users[email] = dict(stored_user)

        record_security_audit(
            event_type=AuditEventType.USER_REGISTERED,
            action="user_registered",
            actor_user_id=stored_user["id"],
            actor_role=UserRole(assigned_role),
            details={"email": email, "role": assigned_role},
            ip_address=ip_address,
        )
        if repository is not None and repository.pool is not None:
            try:
                await repository.record_rbac_audit_event(
                    owner_user_id=stored_user["id"],
                    actor_role=assigned_role,
                    event_type=AuditEventType.USER_REGISTERED.value,
                    action="user_registered",
                    details={"email": email, "role": assigned_role},
                    ip_address=ip_address,
                )
            except Exception:
                pass

        return self.issue_jwt_for_user(stored_user)

    async def authenticate_user(
        self,
        request: LoginRequest,
        *,
        repository: Optional[ScanRepository] = None,
        ip_address: Optional[str] = None,
    ) -> AuthSessionResponse:
        """Verify email + password against stored bcrypt hash and return role-bearing JWT."""
        email = request.email.strip().lower()
        user: Optional[Dict[str, Any]] = None
        if repository is not None and repository.pool is not None:
            user = await repository.get_app_user_by_email(email)
        if user is None:
            user = self._memory_users.get(email)

        if user is None or not verify_password(request.password, str(user.get("password_hash", ""))):
            record_security_audit(
                event_type=AuditEventType.AUTHENTICATION_FAILED,
                action="login_failed",
                actor_user_id=email,
                details={"email": email, "reason": "INVALID_CREDENTIALS"},
                ip_address=ip_address,
            )
            if repository is not None and repository.pool is not None:
                try:
                    await repository.record_rbac_audit_event(
                        owner_user_id=email,
                        actor_role="NONE",
                        event_type=AuditEventType.AUTHENTICATION_FAILED.value,
                        action="login_failed",
                        details={"email": email, "reason": "INVALID_CREDENTIALS"},
                        ip_address=ip_address,
                    )
                except Exception:
                    pass
            raise UnauthorizedException("Invalid email or password.")

        if str(user.get("account_status", "ACTIVE")).upper() != "ACTIVE":
            raise ForbiddenException("Account is suspended or pending activation.")

        role_val = str(user["role"]).upper()
        record_security_audit(
            event_type=AuditEventType.LOGIN_SUCCESS,
            action="login_succeeded",
            actor_user_id=str(user["id"]),
            actor_role=UserRole(role_val),
            details={"email": email, "role": role_val},
            ip_address=ip_address,
        )
        if repository is not None and repository.pool is not None:
            try:
                await repository.record_rbac_audit_event(
                    owner_user_id=str(user["id"]),
                    actor_role=role_val,
                    event_type=AuditEventType.LOGIN_SUCCESS.value,
                    action="login_succeeded",
                    details={"email": email, "role": role_val},
                    ip_address=ip_address,
                )
            except Exception:
                pass

        return self.issue_jwt_for_user(user)
