"""Phase A database configuration, migration, persistence, history detail, and analytics tests."""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.v1.endpoints import scan_message as scan_message_module
from app.api.v1.endpoints import scan_url as scan_url_module
from app.core.config import Settings
from app.core.dependencies import ANONYMOUS_DEMO_OWNER_ID
from app.db.connection import DatabaseManager
from app.db.repository import ScanRepository
from app.main import create_application
from app.schemas.enums import ConfidenceLevel, ProviderStatus, TargetType, Verdict
from app.schemas.ml_analysis import URLMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.services.inspection_orchestrator import InspectionOrchestrator


class RecordingConnection:
    def __init__(self):
        self.executed = []

    async def execute(self, query, *args):
        self.executed.append((query, args))
        return "OK"

    async def fetchval(self, query, *args):
        return 1

    def transaction(self):
        return _AsyncNoopContext()


class _AsyncNoopContext:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _AcquireContext:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, exc_type, exc, tb):
        return False


class RecordingPool:
    def __init__(self, conn=None):
        self.conn = conn or RecordingConnection()

    def acquire(self):
        return _AcquireContext(self.conn)

    async def close(self):
        pass


class _ManagerWrapper:
    def __init__(self, pool):
        self.pool = pool


def test_database_config_supports_supabase_and_database_url_and_ssl_modes():
    s1 = Settings(
        ENVIRONMENT="test",
        SUPABASE_DB_URL="postgresql://supabase-user:pw@db.example.com:5432/postgres",
        DATABASE_URL="postgresql://local:pw@localhost:5432/scamshield",
    )
    assert s1.effective_database_url == "postgresql://supabase-user:pw@db.example.com:5432/postgres"

    s2 = Settings(
        ENVIRONMENT="test",
        SUPABASE_DB_URL="postgresql://postgres.your-project-id:password@host:5432/postgres",
        DATABASE_URL="postgresql://local:pw@localhost:5432/scamshield",
        DB_SSL_MODE="prefer",
    )
    assert s2.effective_database_url == "postgresql://local:pw@localhost:5432/scamshield"
    assert s2.DB_SSL_MODE == "prefer"

    with pytest.raises(ValidationError):
        Settings(ENVIRONMENT="test", DB_SSL_MODE="invalid-ssl-mode")


@pytest.mark.asyncio
async def test_database_manager_passes_configured_ssl_mode(monkeypatch):
    seen_ssl = []

    async def fake_create_pool(**kwargs):
        seen_ssl.append(kwargs["ssl"])
        return RecordingPool()

    monkeypatch.setattr("app.db.connection.asyncpg.create_pool", fake_create_pool)

    mgr_disabled = DatabaseManager(Settings(
        ENVIRONMENT="test",
        DATABASE_URL="postgresql://postgres:pw@localhost:5432/scamshield",
        DB_SSL_MODE="disable",
    ))
    await mgr_disabled.start()
    assert mgr_disabled.status == "CONNECTED"
    await mgr_disabled.stop()

    mgr_prefer = DatabaseManager(Settings(
        ENVIRONMENT="test",
        DATABASE_URL="postgresql://postgres:pw@localhost:5432/scamshield",
        DB_SSL_MODE="prefer",
    ))
    await mgr_prefer.start()
    assert mgr_prefer.status == "CONNECTED"
    await mgr_prefer.stop()

    assert seen_ssl == [False, "prefer"]


def test_phase2_migration_contains_required_tables_constraints_and_indexes():
    migration = (
        Path(__file__).resolve().parents[1] / "migrations" / "002_phase2_scamshield.sql"
    ).read_text(encoding="utf-8")

    for table in ("threat_intel_cache", "ml_model_metadata", "scam_reports", "trending_scams"):
        assert f"CREATE TABLE IF NOT EXISTS public.{table}" in migration

    assert "REFERENCES public.scans(id)" in migration
    assert "JSONB" in migration
    assert "CREATE INDEX IF NOT EXISTS idx_threat_intel_cache_expires" in migration
    assert "CREATE INDEX IF NOT EXISTS idx_ml_model_active" in migration
    assert "CREATE INDEX IF NOT EXISTS idx_scam_reports_owner_created" in migration
    assert "CREATE INDEX IF NOT EXISTS idx_trending_scams_active_count" in migration
    assert "ENABLE ROW LEVEL SECURITY" in migration


def test_demo_mode_persists_url_and_message_scans_with_risk_band(monkeypatch):
    saved_calls = []
    audit_calls = []

    async def fake_save(self, **kwargs):
        saved_calls.append(kwargs)
        return kwargs["scan_id"]

    async def fake_audit(self, **kwargs):
        audit_calls.append(kwargs)
        return str(uuid4())

    monkeypatch.setattr("app.db.repository.ScanRepository.save_completed_scan", fake_save)
    monkeypatch.setattr("app.db.repository.ScanRepository.record_audit_event", fake_audit)

    class StubClassifier:
        def predict_from_features(self, features):
            return URLMLAnalysis(
                prediction="PHISHING",
                threat_probability=0.92,
                evaluation_metadata={"status": "INFERRED"},
            )

    class StubIntel:
        async def inspect_url(self, target):
            return [ProviderReport(provider_name="MockIntel", status=ProviderStatus.AVAILABLE_CLEAN)]

    monkeypatch.setattr(
        scan_url_module,
        "InspectionOrchestrator",
        lambda: InspectionOrchestrator(classifier=StubClassifier(), threat_intel=StubIntel()),
    )
    monkeypatch.setattr(
        scan_message_module,
        "InspectionOrchestrator",
        lambda: InspectionOrchestrator(classifier=StubClassifier(), threat_intel=StubIntel()),
    )

    app = create_application(Settings(ENVIRONMENT="development", ALLOW_UNAUTHENTICATED_DEMO=True))
    app.state.database = object()

    with TestClient(app) as client:
        url_res = client.post("/api/v1/scan/url", json={"url": "https://sbi.example.com/login"})
        msg_res = client.post(
            "/api/v1/scan/message",
            json={"message_text": "Mee SBI YONO account block aindi. Ventane update cheyandi"},
        )

    assert url_res.status_code == 200
    assert msg_res.status_code == 200
    assert len(saved_calls) == 2

    url_saved, msg_saved = saved_calls
    assert url_saved["scan_id"] == url_res.json()["scan_id"]
    assert url_saved["owner_user_id"] == ANONYMOUS_DEMO_OWNER_ID
    assert url_saved["risk_band"] in {"MODERATE", "HIGH", "CRITICAL"}
    assert url_saved["reasoning_summary"]
    assert msg_saved["scan_id"] == msg_res.json()["scan_id"]
    assert msg_saved["owner_user_id"] == ANONYMOUS_DEMO_OWNER_ID
    assert msg_saved["risk_band"] == "HIGH"
    assert all(call["owner_user_id"] is None for call in audit_calls)


def test_repository_save_completed_scan_preserves_scan_id_and_risk_band():
    conn = RecordingConnection()
    repo = ScanRepository(_ManagerWrapper(RecordingPool(conn)))
    expected_id = str(uuid4())

    returned_id = asyncio.run(repo.save_completed_scan(
        scan_id=expected_id,
        owner_user_id=ANONYMOUS_DEMO_OWNER_ID,
        target_type=TargetType.URL,
        target_preview="https://example.com/login",
        canonical_target="https://example.com/login",
        verdict=Verdict.SUSPICIOUS,
        risk_score=64,
        risk_band="HIGH",
        confidence_level=ConfidenceLevel.MEDIUM.value,
        detected_language=None,
        execution_time_ms=42,
        reasoning_summary="Suspicious URL pattern.",
        evidence_status={"url_ml": "INFERRED"},
    ))

    assert returned_id == expected_id
    scan_insert = next(args for sql, args in conn.executed if "INSERT INTO public.scans" in sql)
    assert scan_insert[0] == expected_id
    assert scan_insert[1] == ANONYMOUS_DEMO_OWNER_ID
    assert scan_insert[7] == "HIGH"


def test_repository_get_scan_detail_serializes_uuid_datetime_and_jsonb():
    scan_uuid = uuid4()
    finding_uuid = uuid4()
    provider_uuid = uuid4()
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    class DetailConnection:
        async def fetchrow(self, query, *args):
            if "FROM public.scans" in query:
                return {
                    "id": scan_uuid,
                    "created_at": now,
                    "target_type": "URL",
                    "target_preview": "https://phish.example/login",
                    "canonical_target": "https://phish.example/login",
                    "verdict": "MALICIOUS",
                    "risk_score": 95,
                    "risk_band": "CRITICAL",
                    "confidence_level": "HIGH",
                    "detected_language": None,
                    "execution_time_ms": 115,
                }
            if "FROM public.risk_assessments" in query:
                return {
                    "risk_score": 95,
                    "risk_band": "CRITICAL",
                    "verdict": "MALICIOUS",
                    "confidence_level": "HIGH",
                    "reasoning_summary": "Confirmed by threat feed.",
                    "safety_disclaimer": "No known indicators do not guarantee safety.",
                    "evidence_status": '{"intel:URLhaus": "AVAILABLE_FLAGGED"}',
                }
            if "FROM public.url_analysis_records" in query:
                return {
                    "canonical_url": "https://phish.example/login",
                    "target_domain": "phish.example",
                    "ml_status": "INFERRED",
                    "ml_prediction": "PHISHING",
                    "ml_threat_probability": 0.91,
                    "feature_count": 32,
                }
            return None

        async def fetch(self, query, *args):
            if "FROM public.threat_findings" in query:
                return [{
                    "id": finding_uuid,
                    "category": "INTEL",
                    "rule_name": "INTEL_URLHAUS",
                    "severity": "CRITICAL",
                    "title": "Threat intelligence hit",
                    "description": "Flagged by URLhaus.",
                    "source": "URLhaus",
                    "is_confirmed": True,
                    "raw_evidence": '{"threat": "malware"}',
                }]
            if "FROM public.provider_reports" in query:
                return [{
                    "id": provider_uuid,
                    "provider_name": "URLhaus",
                    "status": "AVAILABLE_FLAGGED",
                    "response_time_ms": 88,
                    "threat_details": "malware_download",
                    "error_category": None,
                    "check_timestamp": now,
                    "raw_evidence": '{"query_status": "ok"}',
                }]
            return []

    repo = ScanRepository(_ManagerWrapper(RecordingPool(DetailConnection())))
    detail = asyncio.run(repo.get_scan_detail(ANONYMOUS_DEMO_OWNER_ID, str(scan_uuid)))

    assert detail is not None
    payload = detail.model_dump()
    assert payload["scan"]["scan_id"] == str(scan_uuid)
    assert payload["scan"]["risk_band"] == "CRITICAL"
    assert payload["risk"]["evidence_status"] == {"intel:URLhaus": "AVAILABLE_FLAGGED"}
    assert payload["findings"][0]["id"] == str(finding_uuid)
    assert payload["findings"][0]["raw_evidence"] == {"threat": "malware"}
    assert payload["providers"][0]["id"] == str(provider_uuid)
    assert payload["url_analysis"]["ml_threat_probability"] == 0.91
    assert asyncio.run(repo.get_scan_detail(ANONYMOUS_DEMO_OWNER_ID, "not-a-uuid")) is None


def test_history_detail_endpoint_returns_serialized_detail_in_demo_mode(monkeypatch):
    scan_uuid = str(uuid4())

    class MockRepo:
        def __init__(self, database):
            pass

        async def get_scan_detail(self, owner_user_id, scan_id):
            assert owner_user_id == ANONYMOUS_DEMO_OWNER_ID
            assert scan_id == scan_uuid
            from app.schemas.history import HistoryDetailResponse, HistoryScanRecord
            return HistoryDetailResponse(
                scan=HistoryScanRecord(
                    scan_id=scan_uuid,
                    scanned_at="2026-12-18T12:00:00+00:00",
                    target_type=TargetType.MESSAGE,
                    target_preview="Suspicious message preview",
                    verdict=Verdict.SUSPICIOUS,
                    risk_score=60,
                    risk_band="HIGH",
                    confidence_level="MEDIUM",
                    detected_language="TELUGISH",
                    execution_time_ms=12,
                )
            )

    monkeypatch.setattr("app.api.v1.endpoints.history.ScanRepository", MockRepo)
    app = create_application(Settings(ENVIRONMENT="development", ALLOW_UNAUTHENTICATED_DEMO=True))
    app.state.database = object()

    with TestClient(app) as client:
        res = client.get(f"/api/v1/history/{scan_uuid}")

    assert res.status_code == 200
    body = res.json()
    assert body["scan"]["scan_id"] == scan_uuid
    assert body["scan"]["risk_band"] == "HIGH"


def test_repository_analytics_aggregates_real_database_rows():
    class AnalyticsConnection:
        async def fetchrow(self, query, *args):
            return {"total": 3, "avg_ms": 145}

        async def fetch(self, query, *args):
            if "GROUP BY verdict" in query:
                return [
                    {"verdict": "MALICIOUS", "count": 1},
                    {"verdict": "SUSPICIOUS", "count": 2},
                ]
            if "GROUP BY detected_language" in query:
                return [{"detected_language": "TELUGISH", "count": 2}]
            if "GROUP BY category" in query:
                return [{"category": "LINGUISTIC", "count": 2}]
            return []

    repo = ScanRepository(_ManagerWrapper(RecordingPool(AnalyticsConnection())))
    analytics = asyncio.run(repo.get_analytics(ANONYMOUS_DEMO_OWNER_ID))

    assert analytics.total_scans == 3
    assert analytics.average_scan_latency_ms == 145
    assert analytics.verdict_distribution.MALICIOUS == 1
    assert analytics.verdict_distribution.SUSPICIOUS == 2
    assert analytics.verdict_distribution.NO_KNOWN_THREAT == 0
    assert analytics.detected_language_distribution == {"TELUGISH": 2}
    assert analytics.top_threat_categories[0].category == "LINGUISTIC"
    assert analytics.top_threat_categories[0].count == 2
