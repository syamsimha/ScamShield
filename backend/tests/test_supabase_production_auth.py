"""Automated tests for Supabase Production Auth, SUPER_ADMIN/ADMIN/USER RBAC, and Admin User Management."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
import httpx
import jwt
from fastapi.testclient import TestClient

from app.core.audit import clear_recent_audit_events, get_recent_audit_events
from app.core.config import Settings
from app.core.scan_rate_limit import scan_rate_limiter
from app.main import create_application
from app.services.admin_user_service import AdminUserService


TEST_JWT_SECRET = "supabase-production-auth-test-secret-minimum-32-chars"
TEST_SUPABASE_URL = "https://exampleproject.supabase.co"


def _make_settings() -> Settings:
    return Settings(
        ENVIRONMENT="test",
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        SUPABASE_SERVICE_ROLE_KEY="test-service-role-key-secret",
        RATE_LIMIT_PER_MINUTE=200,
    )


def _mint_supabase_jwt(
    *,
    user_id: str,
    email: str,
    role: str = "USER",
    account_status: str = "ACTIVE",
    full_name: str = "Test User",
    provider: str = "email",
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "aud": "authenticated",
        "iss": f"{TEST_SUPABASE_URL}/auth/v1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "app_metadata": {
            "role": role,
            "account_status": account_status,
            "provider": provider,
        },
        "user_metadata": {
            "full_name": full_name,
        },
    }
    return jwt.encode(payload, TEST_JWT_SECRET, algorithm="HS256")


class _MockSupabaseAdminTransport(httpx.AsyncBaseTransport):
    """In-memory mock of Supabase Auth Admin REST API for isolated testing."""

    def __init__(self) -> None:
        self.users: Dict[str, Dict[str, Any]] = {
            "super-admin-1": {
                "id": "super-admin-1",
                "email": "owner@scamshield.ai",
                "app_metadata": {"role": "SUPER_ADMIN", "account_status": "ACTIVE", "provider": "email"},
                "user_metadata": {"full_name": "Shyam Simha"},
                "created_at": "2026-01-01T00:00:00Z",
            },
            "admin-1": {
                "id": "admin-1",
                "email": "admin@scamshield.ai",
                "app_metadata": {"role": "ADMIN", "account_status": "ACTIVE", "provider": "google"},
                "user_metadata": {"full_name": "Ops Admin"},
                "created_at": "2026-01-02T00:00:00Z",
            },
            "user-1": {
                "id": "user-1",
                "email": "analyst@scamshield.ai",
                "app_metadata": {"role": "USER", "account_status": "ACTIVE", "provider": "facebook"},
                "user_metadata": {"full_name": "Normal Analyst"},
                "created_at": "2026-01-03T00:00:00Z",
            },
        }
        self._counter = 10

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method.upper()

        if method == "GET" and path == "/auth/v1/admin/users":
            return httpx.Response(200, json={"users": list(self.users.values())})

        if method == "GET" and path.startswith("/auth/v1/admin/users/"):
            uid = path.rsplit("/", 1)[-1]
            if uid not in self.users:
                return httpx.Response(404, json={"message": "User not found"})
            return httpx.Response(200, json=self.users[uid])

        if method == "POST" and path in ("/auth/v1/admin/users", "/auth/v1/invite"):
            import json
            body = json.loads(request.content.decode("utf-8"))
            email = str(body.get("email", "")).lower()
            if any(u["email"] == email for u in self.users.values()):
                return httpx.Response(422, json={"msg": "A user with this email address has already been registered"})
            self._counter += 1
            uid = f"user-created-{self._counter}"
            user_meta = body.get("user_metadata") or body.get("data") or {}
            app_meta = body.get("app_metadata") or {"role": "USER", "account_status": "ACTIVE"}
            record = {
                "id": uid,
                "email": email,
                "app_metadata": app_meta,
                "user_metadata": user_meta,
                "created_at": "2026-12-19T00:00:00Z",
            }
            self.users[uid] = record
            return httpx.Response(200, json=record)

        if method == "PUT" and path.startswith("/auth/v1/admin/users/"):
            import json
            uid = path.rsplit("/", 1)[-1]
            if uid not in self.users:
                return httpx.Response(404, json={"message": "User not found"})
            body = json.loads(request.content.decode("utf-8"))
            if "app_metadata" in body:
                self.users[uid]["app_metadata"] = {
                    **self.users[uid].get("app_metadata", {}),
                    **body["app_metadata"],
                }
            if "user_metadata" in body:
                self.users[uid]["user_metadata"] = {
                    **self.users[uid].get("user_metadata", {}),
                    **body["user_metadata"],
                }
            return httpx.Response(200, json=self.users[uid])

        return httpx.Response(404, json={"message": "Not found"})


def _build_app_with_mock_supabase() -> tuple[Any, _MockSupabaseAdminTransport]:
    settings = _make_settings()
    app = create_application(settings)
    transport = _MockSupabaseAdminTransport()
    client = httpx.AsyncClient(transport=transport)
    app.state.admin_user_service = AdminUserService(settings=settings, http_client=client)
    return app, transport


def test_supabase_jwt_roles_google_facebook_and_suspended_blocking():
    clear_recent_audit_events()
    scan_rate_limiter.reset()
    app, _ = _build_app_with_mock_supabase()

    user_token = _mint_supabase_jwt(
        user_id="user-1",
        email="analyst@scamshield.ai",
        role="USER",
        full_name="Normal Analyst",
        provider="facebook",
    )
    admin_token = _mint_supabase_jwt(
        user_id="admin-1",
        email="admin@scamshield.ai",
        role="ADMIN",
        full_name="Ops Admin",
        provider="google",
    )
    super_token = _mint_supabase_jwt(
        user_id="super-admin-1",
        email="owner@scamshield.ai",
        role="SUPER_ADMIN",
        full_name="Shyam Simha",
    )
    suspended_token = _mint_supabase_jwt(
        user_id="user-2",
        email="blocked@scamshield.ai",
        role="USER",
        account_status="SUSPENDED",
    )

    with TestClient(app) as client:
        me_user = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_token}"})
        assert me_user.status_code == 200
        assert me_user.json()["role"] == "USER"
        assert me_user.json()["auth_provider"] == "FACEBOOK"

        me_admin = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
        assert me_admin.status_code == 200
        assert me_admin.json()["role"] == "ADMIN"
        assert me_admin.json()["auth_provider"] == "GOOGLE"

        me_super = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {super_token}"})
        assert me_super.status_code == 200
        assert me_super.json()["role"] == "SUPER_ADMIN"

        # Suspended user cannot update profile or access protected endpoints
        upd_suspended = client.patch(
            "/api/v1/auth/profile",
            headers={"Authorization": f"Bearer {suspended_token}"},
            json={"full_name": "Hacker"},
        )
        assert upd_suspended.status_code == 403

        # Regular USER cannot access /admin/users
        denied = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {user_token}"})
        assert denied.status_code == 403


def test_admin_and_super_admin_user_provisioning_and_escalation_guards():
    clear_recent_audit_events()
    scan_rate_limiter.reset()
    app, transport = _build_app_with_mock_supabase()

    admin_token = _mint_supabase_jwt(
        user_id="admin-1",
        email="admin@scamshield.ai",
        role="ADMIN",
        full_name="Ops Admin",
    )
    super_token = _mint_supabase_jwt(
        user_id="super-admin-1",
        email="owner@scamshield.ai",
        role="SUPER_ADMIN",
        full_name="Shyam Simha",
    )

    with TestClient(app) as client:
        # ADMIN can create a USER account
        create_user = client.post(
            "/api/v1/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "email": "new.user@scamshield.ai",
                "full_name": "New Analyst",
                "role": "USER",
                "onboarding_method": "TEMP_PASSWORD",
                "temporary_password": "StrongTempPass2026!",
            },
        )
        assert create_user.status_code == 201
        assert create_user.json()["role"] == "USER"
        assert "StrongTempPass2026!" not in create_user.text

        # Duplicate email rejected
        dup_user = client.post(
            "/api/v1/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "email": "new.user@scamshield.ai",
                "full_name": "Duplicate",
                "role": "USER",
                "onboarding_method": "INVITE",
            },
        )
        assert dup_user.status_code == 422

        # ADMIN CANNOT create an ADMIN account
        admin_creates_admin = client.post(
            "/api/v1/admin/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "email": "rogue.admin@scamshield.ai",
                "full_name": "Rogue Admin",
                "role": "ADMIN",
                "onboarding_method": "INVITE",
            },
        )
        assert admin_creates_admin.status_code == 403

        # SUPER_ADMIN CAN create an ADMIN account
        super_creates_admin = client.post(
            "/api/v1/admin/users",
            headers={"Authorization": f"Bearer {super_token}"},
            json={
                "email": "trusted.admin@scamshield.ai",
                "full_name": "Trusted Admin",
                "role": "ADMIN",
                "onboarding_method": "INVITE",
            },
        )
        assert super_creates_admin.status_code == 201
        assert super_creates_admin.json()["role"] == "ADMIN"

        # ADMIN cannot suspend SUPER_ADMIN
        suspend_super = client.patch(
            "/api/v1/admin/users/super-admin-1/status",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"account_status": "SUSPENDED"},
        )
        assert suspend_super.status_code == 403

        # Last active SUPER_ADMIN cannot be demoted even by SUPER_ADMIN
        demote_last_super = client.patch(
            "/api/v1/admin/users/super-admin-1/role",
            headers={"Authorization": f"Bearer {super_token}"},
            json={"role": "ADMIN"},
        )
        assert demote_last_super.status_code == 403

        # SUPER_ADMIN can promote USER -> ADMIN
        promote = client.patch(
            "/api/v1/admin/users/user-1/role",
            headers={"Authorization": f"Bearer {super_token}"},
            json={"role": "ADMIN"},
        )
        assert promote.status_code == 200
        assert promote.json()["role"] == "ADMIN"

        # ADMIN cannot suspend another ADMIN (403), but SUPER_ADMIN can (200)
        admin_suspend_admin = client.patch(
            "/api/v1/admin/users/user-1/status",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"account_status": "SUSPENDED"},
        )
        assert admin_suspend_admin.status_code == 403

        suspend_admin = client.patch(
            "/api/v1/admin/users/user-1/status",
            headers={"Authorization": f"Bearer {super_token}"},
            json={"account_status": "SUSPENDED"},
        )
        assert suspend_admin.status_code == 200
        assert suspend_admin.json()["account_status"] == "SUSPENDED"
        assert transport.users["user-1"]["app_metadata"]["account_status"] == "SUSPENDED"

        # ADMIN can suspend a regular USER
        created_user_id = create_user.json()["user_id"]
        suspend_user = client.patch(
            f"/api/v1/admin/users/{created_user_id}/status",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={"account_status": "SUSPENDED"},
        )
        assert suspend_user.status_code == 200
        assert suspend_user.json()["account_status"] == "SUSPENDED"

        # Audit events recorded without exposing passwords
        events = get_recent_audit_events(limit=20)
        assert any(e["event_type"] == "USER_CREATED_BY_ADMIN" for e in events)
        assert any(e["event_type"] == "ROLE_CHANGED" for e in events)
        assert any(e["event_type"] == "ACCOUNT_STATUS_CHANGED" for e in events)
