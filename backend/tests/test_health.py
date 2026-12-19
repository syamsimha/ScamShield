"""Tests for genuine health evaluation and dependency reporting."""

from fastapi.testclient import TestClient
from app.core.config import Settings
from app.main import create_application


def test_health_endpoint_returns_200_and_schema(client: TestClient):
    """GET /api/v1/health must return 200 OK and conform to specification."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "OPERATIONAL"
    assert data["version"] == "1.0.0"
    assert data["environment"] == "test"
    assert "timestamp" in data
    assert "components" in data
    assert "providers" in data
    assert "provider_telemetry" in data


def test_health_reports_genuine_component_status_without_assumptions(client: TestClient):
    """Components must report genuine state: database NOT_CONFIGURED, ML verified."""
    response = client.get("/api/v1/health")
    data = response.json()
    components = data["components"]

    assert components["api_gateway"] == "HEALTHY"
    assert components["supabase_connection"] in ["NOT_CONFIGURED", "NOT_CONNECTED"]
    assert components["supabase_connection"] != "CONNECTED"
    assert components["ml_models_loaded"] is True


def test_health_reports_genuine_provider_status_without_assumptions(client: TestClient):
    """Providers must report UNCONFIGURED when keys are absent, never claim HEALTHY falsely."""
    response = client.get("/api/v1/health")
    data = response.json()
    providers = data["providers"]

    assert set(providers.keys()) == {"virustotal", "google_web_risk", "urlhaus", "phishtank"}
    assert all(status == "UNCONFIGURED" for status in providers.values())

    telemetry = data["provider_telemetry"]
    assert len(telemetry) == 4
    assert all(item["configured"] is False for item in telemetry)
    assert all(item["operational_status"] == "UNCONFIGURED" for item in telemetry)


def test_health_with_configured_keys_reports_not_verified_without_false_healthy():
    """When API keys are supplied in settings, providers report CONFIGURED_NOT_VERIFIED, not false HEALTHY."""
    settings = Settings(
        ENVIRONMENT="test",
        VIRUSTOTAL_API_KEY="vt_dummy_key_for_testing",
        GOOGLE_WEB_RISK_API_KEY="AIzaSyDummyWebRiskKeyForTesting",
        URLHAUS_API_KEY="dummy_urlhaus_key",
        PHISHTANK_API_KEY="dummy_phishtank_key",
        SUPABASE_URL="https://testproject.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="eyDummyServiceRoleKeyForTesting",
    )
    app = create_application(settings=settings)
    with TestClient(app) as test_client:
        response = test_client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()

        assert data["components"]["supabase_connection"] == "NOT_CONNECTED"

        assert data["providers"]["virustotal"] == "CONFIGURED_NOT_VERIFIED"
        assert data["providers"]["google_web_risk"] == "CONFIGURED_NOT_VERIFIED"
        assert data["providers"]["urlhaus"] == "CONFIGURED_NOT_VERIFIED"
        assert data["providers"]["phishtank"] == "CONFIGURED_NOT_VERIFIED"

        telemetry_res = test_client.get("/api/v1/health/providers")
        assert telemetry_res.status_code == 200
        t_data = telemetry_res.json()
        assert t_data["configured_count"] == 4
        assert t_data["total_count"] == 4
        assert all(item["operational_status"] == "READY" for item in t_data["providers"])
        assert all(item["auth_mode"] == "AUTHENTICATED" for item in t_data["providers"])


def test_health_reports_phishtank_unauthenticated_and_rejects_placeholder_keys():
    """Anonymous PhishTank mode reports UNAUTHENTICATED, and placeholder keys report UNCONFIGURED."""
    settings_unauth = Settings(
        ENVIRONMENT="test",
        VIRUSTOTAL_API_KEY="vt_dummy_key_for_testing",
        GOOGLE_WEB_RISK_API_KEY="AIzaSyDummyWebRiskKeyForTesting",
        URLHAUS_API_KEY="dummy_urlhaus_key",
        PHISHTANK_API_KEY="",
        PHISHTANK_ALLOW_UNAUTHENTICATED=True,
    )
    app_unauth = create_application(settings=settings_unauth)
    with TestClient(app_unauth) as tc:
        h = tc.get("/api/v1/health").json()
        assert h["providers"]["phishtank"] == "UNAUTHENTICATED"
        by_slug = {p["provider_slug"]: p for p in h["provider_telemetry"]}
        assert by_slug["phishtank"]["auth_mode"] == "UNAUTHENTICATED"
        assert by_slug["phishtank"]["configured"] is True
        assert by_slug["virustotal"]["auth_mode"] == "AUTHENTICATED"

        hp = tc.get("/api/v1/health/providers").json()
        hp_by_slug = {p["provider_slug"]: p for p in hp["providers"]}
        assert hp_by_slug["phishtank"]["auth_mode"] == "UNAUTHENTICATED"

    settings_placeholder = Settings(
        ENVIRONMENT="test",
        PHISHTANK_API_KEY="your_phishtank_api_key_here",
        PHISHTANK_ALLOW_UNAUTHENTICATED=True,
    )
    app_placeholder = create_application(settings=settings_placeholder)
    with TestClient(app_placeholder) as tc:
        h = tc.get("/api/v1/health").json()
        assert h["providers"]["phishtank"] == "UNCONFIGURED"
        by_slug = {p["provider_slug"]: p for p in h["provider_telemetry"]}
        assert by_slug["phishtank"]["auth_mode"] == "UNCONFIGURED"
        assert by_slug["phishtank"]["configured"] is False
