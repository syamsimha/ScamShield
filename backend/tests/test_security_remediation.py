"""Security remediation regression tests for all 7 audit findings."""

import base64
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Optional

from fastapi.testclient import TestClient
import jwt
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError

from app.core.auth import SupabaseTokenVerifier
from app.core.config import Settings
from app.core.scan_rate_limit import scan_rate_limiter
from app.main import create_application

TEST_JWT_SECRET = "security-remediation-test-secret-minimum-32-chars"
TEST_SUPABASE_URL = "https://exampleproject.supabase.co"


def _mint_hs256(
    *,
    user_id: str = "user-1",
    email: str = "user@scamshield.ai",
    role: str = "USER",
    account_status: str = "ACTIVE",
    exp_delta_seconds: int = 3600,
) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": user_id,
            "email": email,
            "aud": "authenticated",
            "iss": f"{TEST_SUPABASE_URL}/auth/v1",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=exp_delta_seconds)).timestamp()),
            "app_metadata": {"role": role, "account_status": account_status},
            "user_metadata": {"full_name": "Security Test User"},
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )


class _FakePool:
    def __init__(self, row: Optional[Dict[str, Any]] = None, raise_on_acquire: bool = False):
        self._row = row
        self._raise = raise_on_acquire

    @asynccontextmanager
    async def acquire(self):
        if self._raise:
            raise RuntimeError("DB connection lost")
        yield self

    async def fetchrow(self, *_args, **_kwargs):
        return self._row


class _FakeDatabase:
    def __init__(self, pool: Any = None):
        self.pool = pool

    async def stop(self) -> None:
        return None


def test_unauthenticated_access_blocked_when_jwks_configured_without_hs256_secret():
    scan_rate_limiter.reset()
    # Even with ALLOW_UNAUTHENTICATED_DEMO=True in development, having SUPABASE_URL
    # configured must disable the unauthenticated demo bypass!
    settings = Settings(
        ENVIRONMENT="development",
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=None,
        ALLOW_UNAUTHENTICATED_DEMO=True,
    )
    app = create_application(settings)

    with TestClient(app) as client:
        assert client.post("/api/v1/scan/url", json={"url": "https://example.com"}).status_code == 401
        assert client.post("/api/v1/scan/message", json={"message_text": "Verify your KYC now"}).status_code == 401
        assert client.get("/api/v1/history").status_code == 401
        assert client.get("/api/v1/analytics/overview").status_code == 401
        assert client.get("/api/v1/community/reports").status_code == 401
        assert client.get("/api/v1/community/trending").status_code == 401
        # Public health endpoint remains accessible
        assert client.get("/api/v1/health").status_code == 200


def test_legacy_auth_endpoints_disabled_outside_test_environment():
    for env_name in ("development", "production"):
        settings = Settings(
            ENVIRONMENT=env_name,
            SUPABASE_URL=TEST_SUPABASE_URL,
            SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
            DEMO_AUTH_ENABLED=True,
            DEMO_AUTH_SECRET="demo-secret-minimum-32-characters-long",
        )
        app = create_application(settings)
        with TestClient(app) as client:
            reg = client.post(
                "/api/v1/auth/register",
                json={"email": "a@b.com", "full_name": "Alice Test", "password": "Password123!"},
            )
            login = client.post(
                "/api/v1/auth/login",
                json={"email": "a@b.com", "password": "Password123!"},
            )
            demo = client.post("/api/v1/auth/demo-login", json={"role": "USER"})
            assert reg.status_code == 403
            assert login.status_code == 403
            assert demo.status_code == 403


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_async_jwks_verification_and_network_vs_invalid_key_handling(monkeypatch):
    now = datetime.now(timezone.utc)
    header_b64 = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "test-kid-1"}).encode())
    payload_dict = {
        "sub": "jwks-user-1",
        "email": "jwks@scamshield.ai",
        "aud": "authenticated",
        "iss": f"{TEST_SUPABASE_URL}/auth/v1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "app_metadata": {"role": "USER", "account_status": "ACTIVE"},
    }
    payload_b64 = _b64url(json.dumps(payload_dict).encode())
    rs256_token = f"{header_b64}.{payload_b64}.{_b64url(b'fake-rs256-signature')}"

    settings = Settings(
        ENVIRONMENT="test",
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=None,
    )
    app = create_application(settings)
    verifier = SupabaseTokenVerifier(settings)
    verifier._jwks_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key="mock-rsa-public-key")
    )
    from app.core.auth import get_token_verifier
    app.dependency_overrides[get_token_verifier] = lambda: verifier

    real_decode = jwt.decode

    def _patched_decode(tok, key=None, algorithms=None, **_kwargs):
        if key == "mock-rsa-public-key" and algorithms == ["RS256"]:
            return payload_dict
        return real_decode(tok, key=key, algorithms=algorithms, **_kwargs)

    monkeypatch.setattr(jwt, "decode", _patched_decode)

    with TestClient(app) as client:
        # Valid RS256 token via async JWKS lookup succeeds
        ok = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rs256_token}"})
        assert ok.status_code == 200
        assert ok.json()["user_id"] == "jwks-user-1"

        # Invalid alg=none rejected with 401
        none_tok = jwt.encode({"sub": "x", "exp": int((now + timedelta(hours=1)).timestamp())}, "", algorithm="none")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {none_tok}"}).status_code == 401

        # JWKS network outage -> 503 Service Unavailable
        def _raise_conn_err(_tok):
            raise PyJWKClientConnectionError("JWKS endpoint unreachable")

        verifier._jwks_client = SimpleNamespace(get_signing_key_from_jwt=_raise_conn_err)
        outage = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rs256_token}"})
        assert outage.status_code == 503

        # Unknown signing key -> 401 Unauthorized
        def _raise_key_err(_tok):
            raise PyJWKClientError("Unable to find signing key")

        verifier._jwks_client = SimpleNamespace(get_signing_key_from_jwt=_raise_key_err)
        bad_key = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {rs256_token}"})
        assert bad_key.status_code == 401


def test_production_fail_secure_on_db_outage_missing_profile_and_suspended_user():
    settings = Settings(
        ENVIRONMENT="production",
        SUPABASE_URL=TEST_SUPABASE_URL,
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
        THREAT_FEED_AUTO_REFRESH=False,
        TRENDING_FEED_AUTO_REFRESH=False,
    )
    admin_token = _mint_hs256(user_id="admin-1", role="ADMIN", account_status="ACTIVE")

    # 1. Disconnected DB in production -> 503 (never falls back to JWT role)
    app = create_application(settings)
    with TestClient(app) as client:
        app.state.database = _FakeDatabase(pool=None)
        res = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res.status_code == 503

    # 2. DB query error -> 503
    app_err = create_application(settings)
    with TestClient(app_err) as client:
        app_err.state.database = _FakeDatabase(pool=_FakePool(raise_on_acquire=True))
        res = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res.status_code == 503

    # 3. Missing profile record in production -> 401
    app_missing = create_application(settings)
    with TestClient(app_missing) as client:
        app_missing.state.database = _FakeDatabase(pool=_FakePool(row=None))
        res = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res.status_code == 401

    # 4. Suspended user with unexpired ACTIVE JWT -> 403
    app_susp = create_application(settings)
    with TestClient(app_susp) as client:
        app_susp.state.database = _FakeDatabase(
            pool=_FakePool(row={"role": "ADMIN", "account_status": "SUSPENDED", "full_name": "Ops"})
        )
        res = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res.status_code == 403

    # 5. Invalid role in DB -> downgraded safely to USER -> 403 on admin endpoint
    app_bad_role = create_application(settings)
    with TestClient(app_bad_role) as client:
        app_bad_role.state.database = _FakeDatabase(
            pool=_FakePool(row={"role": "INVALID_ROLE", "account_status": "ACTIVE", "full_name": "Ops"})
        )
        res = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {admin_token}"})
        assert res.status_code == 403

    # 6. Active user with connected DB succeeds on /scan/url
    user_token = _mint_hs256(user_id="user-1", role="USER", account_status="ACTIVE")
    app_ok = create_application(settings)
    with TestClient(app_ok) as client:
        app_ok.state.database = _FakeDatabase(
            pool=_FakePool(row={"role": "USER", "account_status": "ACTIVE", "full_name": "Analyst"})
        )
        scan_res = client.post(
            "/api/v1/scan/url",
            headers={"Authorization": f"Bearer {user_token}"},
            json={"url": "https://example.com"},
        )
        assert scan_res.status_code == 200


def test_migration_005_contains_required_rls_and_privilege_hardening():
    migration_path = Path(__file__).resolve().parents[1] / "migrations" / "005_supabase_production_auth.sql"
    sql = migration_path.read_text(encoding="utf-8")

    assert "DROP POLICY IF EXISTS audit_own_rows ON public.audit_events;" in sql
    assert "REVOKE INSERT, UPDATE, DELETE ON TABLE public.audit_events FROM authenticated;" in sql
    assert "REVOKE ALL ON TABLE public.profiles FROM authenticated;" in sql
    assert "GRANT UPDATE (full_name, updated_at) ON TABLE public.profiles TO authenticated;" in sql
    assert "DROP POLICY IF EXISTS scam_reports_own_rows ON public.scam_reports;" in sql
    assert "REVOKE UPDATE, DELETE ON TABLE public.scam_reports FROM authenticated;" in sql
    assert "SET search_path = public" in sql
