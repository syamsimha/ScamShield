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
    """Keyed providers report UNCONFIGURED without keys; unloaded community feeds report DEGRADED."""
    response = client.get("/api/v1/health")
    data = response.json()
    providers = data["providers"]

    assert set(providers.keys()) == {"virustotal", "google_web_risk", "urlhaus", "phishtank", "openphish"}
    assert providers["virustotal"] == "UNCONFIGURED"
    assert providers["google_web_risk"] == "UNCONFIGURED"
    assert providers["phishtank"] == "UNCONFIGURED"
    # Keyless community feeds are present but DEGRADED until a snapshot is ingested
    assert providers["urlhaus"] == "DEGRADED"
    assert providers["openphish"] == "DEGRADED"

    telemetry = {item["provider_slug"]: item for item in data["provider_telemetry"]}
    assert len(telemetry) == 5
    for slug in ("virustotal", "google_web_risk", "phishtank"):
        assert telemetry[slug]["configured"] is False
        assert telemetry[slug]["operational_status"] == "UNCONFIGURED"
    for slug in ("urlhaus", "openphish"):
        assert telemetry[slug]["configured"] is True
        assert telemetry[slug]["auth_mode"] == "UNAUTHENTICATED"
        assert telemetry[slug]["operational_status"] == "DEGRADED"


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
        assert data["providers"]["openphish"] == "DEGRADED"

        telemetry_res = test_client.get("/api/v1/health/providers")
        assert telemetry_res.status_code == 200
        t_data = telemetry_res.json()
        assert t_data["configured_count"] == 5
        assert t_data["total_count"] == 5
        by_slug = {item["provider_slug"]: item for item in t_data["providers"]}
        for slug in ("virustotal", "google_web_risk", "urlhaus", "phishtank"):
            assert by_slug[slug]["operational_status"] == "READY"
            assert by_slug[slug]["auth_mode"] == "AUTHENTICATED"
        assert by_slug["openphish"]["auth_mode"] == "UNAUTHENTICATED"
        assert by_slug["openphish"]["operational_status"] == "DEGRADED"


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


def test_disabled_webrisk_reports_unconfigured_even_when_key_present():
    """GOOGLE_WEB_RISK_ENABLED=false keeps Google Web Risk UNCONFIGURED without requiring key deletion."""
    s = Settings(
        ENVIRONMENT="test",
        GOOGLE_WEB_RISK_API_KEY="AIzaSyDummyKey",
        GOOGLE_WEB_RISK_ENABLED=False,
    )
    app = create_application(settings=s)
    with TestClient(app) as tc:
        h = tc.get("/api/v1/health").json()
        assert h["providers"]["google_web_risk"] == "UNCONFIGURED"
        by_slug = {p["provider_slug"]: p for p in h["provider_telemetry"]}
        assert by_slug["google_web_risk"]["configured"] is False
        assert by_slug["google_web_risk"]["auth_mode"] == "UNCONFIGURED"
