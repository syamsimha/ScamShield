"""Production Admin User Management Service backed by Supabase Auth Admin API & PostgreSQL."""

from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional
import httpx

from app.core.audit import record_security_audit
from app.core.config import Settings
from app.core.errors import (
    ForbiddenException,
    InvalidInputException,
    ResourceNotFoundException,
    ServiceUnavailableException,
)
from app.core.permissions import is_super_admin_role
from app.db.repository import ScanRepository
from app.schemas.auth import (
    AdminCreateUserRequest,
    AdminUserRecord,
    AdminUsersListResponse,
    AuthenticatedPrincipal,
)
from app.schemas.enums import AuditEventType

logger = logging.getLogger("scamshield.admin_users")


class AdminUserService:
    """Manages user provisioning, status changes, and role updates via Supabase Admin API."""

    def __init__(self, settings: Settings, http_client: Optional[httpx.AsyncClient] = None):
        self.settings = settings
        self._http_client = http_client

    def _require_supabase_admin_config(self) -> tuple[str, str]:
        url = (self.settings.SUPABASE_URL or "").strip().rstrip("/")
        service_key = (self.settings.SUPABASE_SERVICE_ROLE_KEY or "").strip()
        if not url or "your-project-id" in url.lower() or not service_key or "your_" in service_key.lower():
            raise ServiceUnavailableException(
                "Supabase Admin API is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY on the backend."
            )
        return url, service_key

    def _admin_headers(self, service_key: str) -> Dict[str, str]:
        return {
            "apikey": service_key,
            "Authorization": f"Bearer {service_key}",
            "Content-Type": "application/json",
        }

    async def _request_supabase(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        url, service_key = self._require_supabase_admin_config()
        full_url = f"{url}{path}"
        headers = self._admin_headers(service_key)

        if self._http_client is not None:
            resp = await self._http_client.request(method, full_url, headers=headers, json=json_body, timeout=15.0)
        else:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.request(method, full_url, headers=headers, json=json_body)

        if resp.status_code in (400, 422):
            detail = "Invalid user provisioning request."
            try:
                body = resp.json()
                msg = str(body.get("msg") or body.get("message") or body.get("error_description") or "")
                if "already" in msg.lower() or "exists" in msg.lower() or "registered" in msg.lower():
                    detail = "An account with this email address already exists."
                elif msg:
                    detail = msg
            except Exception:
                pass
            raise InvalidInputException(detail)

        if resp.status_code == 404:
            raise ResourceNotFoundException("Target user account was not found in Supabase Auth.")

        if resp.status_code >= 400:
            logger.error("Supabase Admin API error (%s %s): status=%s", method, path, resp.status_code)
            raise ServiceUnavailableException("Identity provider rejected the administrative operation.")

        try:
            return resp.json()
        except Exception:
            return {}

    async def list_users(
        self,
        *,
        repository: Optional[ScanRepository],
        search: Optional[str] = None,
        role_filter: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> AdminUsersListResponse:
        if repository is None or repository.pool is None:
            # Fallback to Supabase Auth Admin API when direct DB pool is unavailable
            data = await self._request_supabase("GET", "/auth/v1/admin/users?per_page=200")
            raw_users = data.get("users", []) if isinstance(data, dict) else []
            items: List[AdminUserRecord] = []
            for u in raw_users:
                app_meta = u.get("app_metadata") or {}
                user_meta = u.get("user_metadata") or {}
                role = str(app_meta.get("role") or "USER").upper()
                status_val = str(app_meta.get("account_status") or "ACTIVE").upper()
                email = str(u.get("email") or "").lower()
                full_name = str(user_meta.get("full_name") or user_meta.get("name") or email.split("@")[0] or "User")
                if search:
                    q = search.strip().lower()
                    if q not in email and q not in full_name.lower():
                        continue
                if role_filter and role != role_filter.upper():
                    continue
                if status_filter and status_val != status_filter.upper():
                    continue
                items.append(
                    AdminUserRecord(
                        user_id=str(u.get("id")),
                        email=email,
                        full_name=full_name,
                        role=role,
                        account_status=status_val,
                        auth_provider=str(app_meta.get("provider") or "email"),
                        created_at=str(u.get("created_at") or datetime.now(timezone.utc).isoformat()),
                        last_sign_in_at=u.get("last_sign_in_at"),
                    )
                )
            sliced = items[offset : offset + limit]
            return AdminUsersListResponse(total_count=len(items), items=sliced)

        where_clauses = ["1=1"]
        params: List[Any] = []
        idx = 1

        if search and search.strip():
            where_clauses.append(f"(LOWER(email) LIKE ${idx} OR LOWER(full_name) LIKE ${idx})")
            params.append(f"%{search.strip().lower()}%")
            idx += 1

        if role_filter and role_filter.strip():
            where_clauses.append(f"role = ${idx}")
            params.append(role_filter.strip().upper())
            idx += 1

        if status_filter and status_filter.strip():
            where_clauses.append(f"account_status = ${idx}")
            params.append(status_filter.strip().upper())
            idx += 1

        where_sql = " AND ".join(where_clauses)
        async with repository.pool.acquire() as conn:
            total_row = await conn.fetchrow(
                f"SELECT COUNT(*) AS cnt FROM public.profiles WHERE {where_sql}",
                *params,
            )
            rows = await conn.fetch(
                f"""
                SELECT id::text AS user_id, email, full_name, role, account_status,
                       auth_provider, created_at, last_sign_in_at
                FROM public.profiles
                WHERE {where_sql}
                ORDER BY created_at DESC
                LIMIT ${idx} OFFSET ${idx + 1}
                """,
                *params,
                limit,
                offset,
            )

        items = [
            AdminUserRecord(
                user_id=str(r["user_id"]),
                email=str(r["email"]),
                full_name=str(r["full_name"] or ""),
                role=str(r["role"]),
                account_status=str(r["account_status"]),
                auth_provider=str(r["auth_provider"] or "email"),
                created_at=r["created_at"].isoformat(),
                last_sign_in_at=r["last_sign_in_at"].isoformat() if r["last_sign_in_at"] else None,
            )
            for r in rows
        ]
        return AdminUsersListResponse(total_count=int(total_row["cnt"]) if total_row else len(items), items=items)

    async def create_user(
        self,
        *,
        actor: AuthenticatedPrincipal,
        payload: AdminCreateUserRequest,
        repository: Optional[ScanRepository],
        ip_address: Optional[str] = None,
    ) -> AdminUserRecord:
        requested_role = payload.role.upper()
        if requested_role == "ADMIN" and not is_super_admin_role(actor.role):
            raise ForbiddenException("Access forbidden: Only SUPER_ADMIN can create ADMIN accounts.")

        if payload.onboarding_method == "INVITE":
            # Invite user via Supabase Auth Admin invite endpoint (sends onboarding email)
            created = await self._request_supabase(
                "POST",
                "/auth/v1/invite",
                json_body={
                    "email": payload.email,
                    "data": {"full_name": payload.full_name},
                },
            )
            user_id = str(created.get("id") or "")
            if user_id:
                await self._request_supabase(
                    "PUT",
                    f"/auth/v1/admin/users/{user_id}",
                    json_body={
                        "app_metadata": {"role": requested_role, "account_status": "ACTIVE"},
                        "user_metadata": {"full_name": payload.full_name},
                    },
                )
        else:
            created = await self._request_supabase(
                "POST",
                "/auth/v1/admin/users",
                json_body={
                    "email": payload.email,
                    "password": payload.temporary_password,
                    "email_confirm": True,
                    "user_metadata": {"full_name": payload.full_name},
                    "app_metadata": {"role": requested_role, "account_status": "ACTIVE"},
                },
            )
            user_id = str(created.get("id") or "")

        if not user_id:
            raise ServiceUnavailableException("Supabase Auth did not return a valid user identifier.")

        created_at = str(created.get("created_at") or datetime.now(timezone.utc).isoformat())

        if repository is not None and repository.pool is not None:
            async with repository.pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO public.profiles (id, email, full_name, role, account_status, auth_provider, created_by)
                    VALUES ($1::uuid, $2, $3, $4, 'ACTIVE', 'email', $5::uuid)
                    ON CONFLICT (id) DO UPDATE SET
                        email = EXCLUDED.email,
                        full_name = EXCLUDED.full_name,
                        role = EXCLUDED.role,
                        account_status = 'ACTIVE',
                        updated_at = timezone('utc', now())
                    """,
                    user_id,
                    payload.email,
                    payload.full_name,
                    requested_role,
                    actor.user_id if len(actor.user_id) == 36 else None,
                )

        audit_details = {
            "target_user_id": user_id,
            "target_email": payload.email,
            "assigned_role": requested_role,
            "onboarding_method": payload.onboarding_method,
        }
        record_security_audit(
            event_type=AuditEventType.USER_CREATED_BY_ADMIN,
            action="admin_create_user",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            details=audit_details,
            ip_address=ip_address,
        )
        if repository is not None and repository.pool is not None:
            try:
                await repository.record_rbac_audit_event(
                    owner_user_id=actor.user_id,
                    actor_role=actor.role.value,
                    event_type=AuditEventType.USER_CREATED_BY_ADMIN.value,
                    action="admin_create_user",
                    details=audit_details,
                    ip_address=ip_address,
                )
            except Exception:
                pass

        return AdminUserRecord(
            user_id=user_id,
            email=payload.email,
            full_name=payload.full_name,
            role=requested_role,
            account_status="ACTIVE",
            auth_provider="email",
            created_at=created_at,
            last_sign_in_at=None,
        )

    async def update_user_status(
        self,
        *,
        actor: AuthenticatedPrincipal,
        target_user_id: str,
        new_status: str,
        repository: Optional[ScanRepository],
        ip_address: Optional[str] = None,
    ) -> AdminUserRecord:
        if actor.user_id == target_user_id:
            raise InvalidInputException("You cannot deactivate or suspend your own active account.")

        target_profile = await self._get_target_profile(target_user_id, repository)
        if target_profile.role in ("SUPER_ADMIN", "ADMIN") and not is_super_admin_role(actor.role):
            raise ForbiddenException(
                f"Access forbidden: Only SUPER_ADMIN can modify a {target_profile.role} account."
            )

        if target_profile.role == "SUPER_ADMIN" and new_status != "ACTIVE":
            await self._ensure_another_active_super_admin(target_user_id, repository)

        ban_duration = "876000h" if new_status == "SUSPENDED" else "none"
        await self._request_supabase(
            "PUT",
            f"/auth/v1/admin/users/{target_user_id}",
            json_body={
                "ban_duration": ban_duration,
                "app_metadata": {"role": target_profile.role, "account_status": new_status},
            },
        )

        if repository is not None and repository.pool is not None:
            async with repository.pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE public.profiles
                    SET account_status = $2, updated_at = timezone('utc', now())
                    WHERE id::text = $1
                    """,
                    target_user_id,
                    new_status,
                )

        details = {
            "target_user_id": target_user_id,
            "target_email": target_profile.email,
            "previous_status": target_profile.account_status,
            "new_status": new_status,
        }
        record_security_audit(
            event_type=AuditEventType.ACCOUNT_STATUS_CHANGED,
            action=f"account_status_{new_status.lower()}",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            details=details,
            ip_address=ip_address,
        )
        if repository is not None and repository.pool is not None:
            try:
                await repository.record_rbac_audit_event(
                    owner_user_id=actor.user_id,
                    actor_role=actor.role.value,
                    event_type=AuditEventType.ACCOUNT_STATUS_CHANGED.value,
                    action=f"account_status_{new_status.lower()}",
                    details=details,
                    ip_address=ip_address,
                )
            except Exception:
                pass

        return target_profile.model_copy(update={"account_status": new_status})

    async def update_user_role(
        self,
        *,
        actor: AuthenticatedPrincipal,
        target_user_id: str,
        new_role: str,
        repository: Optional[ScanRepository],
        ip_address: Optional[str] = None,
    ) -> AdminUserRecord:
        if not is_super_admin_role(actor.role):
            raise ForbiddenException("Access forbidden: Only SUPER_ADMIN can modify user roles.")

        target_profile = await self._get_target_profile(target_user_id, repository)
        if target_profile.role == "SUPER_ADMIN":
            await self._ensure_another_active_super_admin(target_user_id, repository)

        await self._request_supabase(
            "PUT",
            f"/auth/v1/admin/users/{target_user_id}",
            json_body={
                "app_metadata": {"role": new_role, "account_status": target_profile.account_status},
            },
        )

        if repository is not None and repository.pool is not None:
            async with repository.pool.acquire() as conn:
                await conn.execute(
                    """
                    UPDATE public.profiles
                    SET role = $2, updated_at = timezone('utc', now())
                    WHERE id::text = $1
                    """,
                    target_user_id,
                    new_role,
                )

        details = {
            "target_user_id": target_user_id,
            "target_email": target_profile.email,
            "previous_role": target_profile.role,
            "new_role": new_role,
        }
        record_security_audit(
            event_type=AuditEventType.ROLE_CHANGED,
            action="admin_change_user_role",
            actor_user_id=actor.user_id,
            actor_role=actor.role,
            details=details,
            ip_address=ip_address,
        )
        if repository is not None and repository.pool is not None:
            try:
                await repository.record_rbac_audit_event(
                    owner_user_id=actor.user_id,
                    actor_role=actor.role.value,
                    event_type=AuditEventType.ROLE_CHANGED.value,
                    action="admin_change_user_role",
                    details=details,
                    ip_address=ip_address,
                )
            except Exception:
                pass

        return target_profile.model_copy(update={"role": new_role})

    async def _get_target_profile(
        self,
        target_user_id: str,
        repository: Optional[ScanRepository],
    ) -> AdminUserRecord:
        if repository is not None and repository.pool is not None:
            async with repository.pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT id::text AS user_id, email, full_name, role, account_status,
                           auth_provider, created_at, last_sign_in_at
                    FROM public.profiles
                    WHERE id::text = $1
                    LIMIT 1
                    """,
                    target_user_id,
                )
            if row is None:
                raise ResourceNotFoundException("Target user profile was not found.")
            return AdminUserRecord(
                user_id=str(row["user_id"]),
                email=str(row["email"]),
                full_name=str(row["full_name"] or ""),
                role=str(row["role"]),
                account_status=str(row["account_status"]),
                auth_provider=str(row["auth_provider"] or "email"),
                created_at=row["created_at"].isoformat(),
                last_sign_in_at=row["last_sign_in_at"].isoformat() if row["last_sign_in_at"] else None,
            )

        user_data = await self._request_supabase("GET", f"/auth/v1/admin/users/{target_user_id}")
        app_meta = user_data.get("app_metadata") or {}
        user_meta = user_data.get("user_metadata") or {}
        email = str(user_data.get("email") or "").lower()
        return AdminUserRecord(
            user_id=str(user_data.get("id") or target_user_id),
            email=email,
            full_name=str(user_meta.get("full_name") or email.split("@")[0] or "User"),
            role=str(app_meta.get("role") or "USER").upper(),
            account_status=str(app_meta.get("account_status") or "ACTIVE").upper(),
            auth_provider=str(app_meta.get("provider") or "email"),
            created_at=str(user_data.get("created_at") or datetime.now(timezone.utc).isoformat()),
            last_sign_in_at=user_data.get("last_sign_in_at"),
        )

    async def _ensure_another_active_super_admin(
        self,
        excluded_user_id: str,
        repository: Optional[ScanRepository],
    ) -> None:
        if repository is not None and repository.pool is not None:
            async with repository.pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT COUNT(*) AS cnt
                    FROM public.profiles
                    WHERE role = 'SUPER_ADMIN'
                      AND account_status = 'ACTIVE'
                      AND id::text <> $1
                    """,
                    excluded_user_id,
                )
            if not row or int(row["cnt"]) == 0:
                raise ForbiddenException(
                    "Operation denied: Cannot demote or deactivate the last active SUPER_ADMIN account."
                )
            return

        data = await self._request_supabase("GET", "/auth/v1/admin/users?per_page=200")
        users = data.get("users", []) if isinstance(data, dict) else []
        other_active = [
            u
            for u in users
            if str(u.get("id")) != excluded_user_id
            and str((u.get("app_metadata") or {}).get("role") or "").upper() == "SUPER_ADMIN"
            and str((u.get("app_metadata") or {}).get("account_status") or "ACTIVE").upper() == "ACTIVE"
        ]
        if not other_active:
            raise ForbiddenException(
                "Operation denied: Cannot demote or deactivate the last active SUPER_ADMIN account."
            )
