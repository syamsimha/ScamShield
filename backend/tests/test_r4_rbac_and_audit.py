"""Automated verification suite for R4 Role-Based Access Control, Bcrypt Auth, Rate Limits, and Audit Logs."""

from fastapi.testclient import TestClient

from app.core.audit import clear_recent_audit_events, scrub_sensitive_details
from app.core.config import Settings
from app.core.passwords import hash_password, verify_password
from app.core.scan_rate_limit import scan_rate_limiter
from app.main import create_application


def _r4_settings(**overrides) -> Settings:
    base = {
        "ENVIRONMENT": "test",
        "DEMO_AUTH_ENABLED": True,
        "DEMO_AUTH_SECRET": "r4-test-jwt-signing-secret-minimum-32-chars",
        "RATE_LIMIT_PER_MINUTE": 100,
    }
    base.update(overrides)
    return Settings(**base)


def test_r4_bcrypt_password_hashing_and_sensitive_scrubbing():
    hashed = hash_password("StrongPass!2026")
    assert hashed.startswith("$2")
    assert hashed != "StrongPass!2026"
    assert verify_password("StrongPass!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False

    scrubbed = scrub_sensitive_details(
        {
            "email": "user@example.com",
            "password": "secret-password",
            "api_key": "vt-key-123",
            "nested": {"otp": "482910", "safe": "ok"},
        }
    )
    assert scrubbed["email"] == "user@example.com"
    assert scrubbed["password"] == "[REDACTED]"
    assert scrubbed["api_key"] == "[REDACTED]"
    assert scrubbed["nested"]["otp"] == "[REDACTED]"
    assert scrubbed["nested"]["safe"] == "ok"


def test_r4_register_login_role_escalation_protection_and_no_secret_exposure():
    clear_recent_audit_events()
    scan_rate_limiter.reset()
    app = create_application(_r4_settings())

    with TestClient(app) as client:
        # Attempt to pass role=ADMIN during public registration -> must ignore & assign USER
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "email": "alice@example.com",
                "full_name": "Alice Analyst",
                "password": "Password123!",
                "role": "ADMIN",
            },
        )
        assert reg.status_code == 201
        reg_body = reg.json()
        assert reg_body["user"]["role"] == "USER"
        assert "password" not in reg.text.lower()
        assert "$2" not in reg.text

        # Duplicate registration fails safely (InvalidInputException -> 422 INVALID_INPUT_FORMAT)
        dup = client.post(
            "/api/v1/auth/register",
            json={
                "email": "alice@example.com",
                "full_name": "Alice Clone",
                "password": "Password123!",
            },
        )
        assert dup.status_code == 422
        assert dup.json()["error_code"] == "INVALID_INPUT_FORMAT"

        # Invalid password rejected cleanly with 401
        bad_login = client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword99"},
        )
        assert bad_login.status_code == 401

        # Valid bcrypt password login returns USER JWT
        ok_login = client.post(
            "/api/v1/auth/login",
            json={"email": "alice@example.com", "password": "Password123!"},
        )
        assert ok_login.status_code == 200
        token = ok_login.json()["access_token"]
        assert ok_login.json()["user"]["role"] == "USER"

        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200
        assert me.json()["role"] == "USER"
        assert me.json()["is_authenticated"] is True


def test_r4_rbac_403_for_user_and_200_audit_trail_for_admin():
    clear_recent_audit_events()
    scan_rate_limiter.reset()
    app = create_application(_r4_settings())

    with TestClient(app) as client:
        user_login = client.post("/api/v1/auth/demo-login", json={"role": "USER"})
        admin_login = client.post("/api/v1/auth/demo-login", json={"role": "ADMIN"})
        assert user_login.status_code == 200
        assert admin_login.status_code == 200

        user_headers = {"Authorization": f"Bearer {user_login.json()['access_token']}"}
        admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # Regular USER submits a scam report (allowed: 201 Created)
        rep = client.post(
            "/api/v1/community/reports",
            headers=user_headers,
            json={
                "target_type": "URL",
                "target_value": "https://fake-sbi-kyc-demo.top/login?token=secret",
                "category": "BANKING_KYC",
                "description": "Phishing KYC alert",
            },
        )
        assert rep.status_code == 201
        report_id = rep.json()["id"]

        # Unauthenticated call to admin routes returns 401
        assert client.get("/api/v1/admin/audit-logs").status_code == 401

        # Regular USER attempting admin audit-logs or moderation receives 403 FORBIDDEN
        denied_audit = client.get("/api/v1/admin/audit-logs", headers=user_headers)
        assert denied_audit.status_code == 403
        assert denied_audit.json()["error_code"] == "FORBIDDEN"

        denied_mod = client.patch(
            f"/api/v1/admin/reports/{report_id}/status",
            headers=user_headers,
            json={"status": "VERIFIED"},
        )
        assert denied_mod.status_code == 403
        assert denied_mod.json()["error_code"] == "FORBIDDEN"

        # ADMIN moderates the report cleanly (200 OK)
        admin_mod = client.patch(
            f"/api/v1/admin/reports/{report_id}/status",
            headers=admin_headers,
            json={"status": "VERIFIED", "note": "Confirmed phishing link"},
        )
        assert admin_mod.status_code == 200
        assert admin_mod.json()["status"] == "VERIFIED"

        # ADMIN retrieves audit trail showing critical actions + denied attempt
        audit_resp = client.get("/api/v1/admin/audit-logs", headers=admin_headers)
        assert audit_resp.status_code == 200
        events = audit_resp.json()["items"]
        event_types = {ev["event_type"] for ev in events}
        assert "REPORT_SUBMITTED" in event_types
        assert "PERMISSION_DENIED" in event_types
        assert "REPORT_MODERATED" in event_types
        assert "LOGIN_SUCCESS" in event_types


def test_r4_rate_limiting_429_and_input_validation_never_crash():
    scan_rate_limiter.reset()
    app = create_application(_r4_settings(RATE_LIMIT_PER_MINUTE=2))

    with TestClient(app) as client:
        admin_login = client.post("/api/v1/auth/demo-login", json={"role": "ADMIN"})
        headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}

        # Invalid registration input returns 422 cleanly
        bad_input = client.post(
            "/api/v1/auth/register",
            json={"email": "not-an-email", "full_name": "A", "password": "123"},
        )
        assert bad_input.status_code == 422

        scan_rate_limiter.reset()

        # Admin endpoint rate-limited after 2 requests -> 429 RATE_LIMITED
        r1 = client.get("/api/v1/admin/audit-logs", headers=headers)
        r2 = client.get("/api/v1/admin/audit-logs", headers=headers)
        r3 = client.get("/api/v1/admin/audit-logs", headers=headers)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert r3.json()["error_code"] == "RATE_LIMITED"
