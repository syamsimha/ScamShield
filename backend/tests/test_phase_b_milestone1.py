"""Phase B Milestone 1 tests: B.1 schemas/privacy sanitizer and B.2 migration 003 + cache repository."""

import asyncio
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from app.db.repository import ScanRepository
from app.schemas.analyze import AnalyzeResponse
from app.schemas.enums import ConfidenceLevel, IntelVerdict, ProviderStatus, TargetType, Verdict
from app.schemas.history import HistoryProviderRecord
from app.schemas.ml_analysis import URLMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.schemas.url_scan import URLScanRequest, URLScanResponse
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.threat_intel.privacy import sanitize_url_for_threat_intel
from app.services.unified_analysis.orchestrator import UnifiedAnalysisOrchestrator


class _FakeTx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeAcquire:
    def __init__(self, conn):
        self.conn = conn

    async def __aenter__(self):
        return self.conn

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakePool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        return _FakeAcquire(self.conn)


class _ManagerStub:
    def __init__(self, pool):
        self.pool = pool


def test_intel_verdict_and_extended_schemas_preserve_backward_compatibility():
    assert [v.value for v in IntelVerdict] == [
        "MALICIOUS",
        "SUSPICIOUS",
        "CLEAN",
        "UNKNOWN",
        "PROVIDER_UNAVAILABLE",
    ]

    report = ProviderReport(
        provider_name="VirusTotal",
        status=ProviderStatus.AVAILABLE_FLAGGED,
        source_verdict=IntelVerdict.MALICIOUS,
        response_time_ms=95,
        threat_details="malicious:4 suspicious:1",
        from_cache=True,
        cache_expires_at="2026-12-18T13:00:00+00:00",
        sanitized_lookup=True,
    )
    assert report.source_verdict == IntelVerdict.MALICIOUS
    assert report.from_cache is True
    assert report.sanitized_lookup is True

    url_res = URLScanResponse(
        scan_id=str(uuid4()),
        scanned_at="2026-12-18T12:00:00+00:00",
        target_url="https://example.com",
        canonical_url="https://example.com/",
        target_domain="example.com",
        verdict=Verdict.UNVERIFIED,
        confidence_level=ConfidenceLevel.PROVISIONAL,
        threat_intel_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
        intel_lookup_sanitized=True,
        intel_sanitization_note="Redacted query token.",
        execution_time_ms=10,
    )
    assert url_res.threat_intel_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
    assert url_res.intel_lookup_sanitized is True

    analyze_res = AnalyzeResponse(
        scan_id=str(uuid4()),
        scanned_at="2026-12-18T12:00:00+00:00",
        target_type=TargetType.URL,
        verdict=Verdict.NO_KNOWN_THREAT,
        confidence_level=ConfidenceLevel.PROVISIONAL,
        threat_intel_verdict=IntelVerdict.UNKNOWN,
        reasoning_summary="No detections found.",
        execution_time_ms=12,
    )
    assert analyze_res.threat_intel_verdict == IntelVerdict.UNKNOWN
    assert analyze_res.intel_lookup_sanitized is False


def test_url_privacy_sanitizer_redacts_userinfo_fragments_keys_and_pii():
    dirty = (
        "https://alice:supersecret@login.example.com/verify"
        "?token=abc123&next=/home&ref_phone=9876543210#session=frag99"
    )
    sanitized = sanitize_url_for_threat_intel(dirty)

    assert sanitized.was_sanitized is True
    assert "alice" not in sanitized.sanitized_url
    assert "supersecret" not in sanitized.sanitized_url
    assert "abc123" not in sanitized.sanitized_url
    assert "9876543210" not in sanitized.sanitized_url
    assert "frag99" not in sanitized.sanitized_url
    assert "next=%2Fhome" in sanitized.sanitized_url
    assert sanitized.disclosure_note is not None
    assert "userinfo" in sanitized.disclosure_note
    assert "query:token" in sanitized.disclosure_note
    assert "pii:ref_phone" in sanitized.disclosure_note
    assert "fragment" in sanitized.disclosure_note

    clean = "https://example.org/docs?page=2&lang=en"
    clean_result = sanitize_url_for_threat_intel(clean)
    assert clean_result.was_sanitized is False
    assert clean_result.disclosure_note is None
    assert clean_result.sanitized_url == clean


@pytest.mark.asyncio
async def test_orchestrators_send_sanitized_url_to_providers_while_preserving_original():
    seen_targets = []

    class CapturingIntel:
        async def inspect_url(self, target_url: str):
            seen_targets.append(target_url)
            return [
                ProviderReport(
                    provider_name="URLhaus",
                    status=ProviderStatus.AVAILABLE_CLEAN,
                    source_verdict=IntelVerdict.CLEAN,
                )
            ]

    class StubClassifier:
        def predict_from_features(self, features):
            return URLMLAnalysis(prediction="UNKNOWN", evaluation_metadata={"status": "DISABLED"})

    raw_url = "https://user:pw@example.com/reset?otp=123456&page=1"
    inspection = InspectionOrchestrator(classifier=StubClassifier(), threat_intel=CapturingIntel())
    url_res = await inspection.scan_url(URLScanRequest(url=raw_url))

    assert seen_targets == ["https://example.com/reset?otp=%5BREDACTED%5D&page=1"]
    assert url_res.intel_lookup_sanitized is True
    assert url_res.intel_sanitization_note is not None
    assert url_res.canonical_url is not None and "example.com/reset" in url_res.canonical_url
    assert "otp" in url_res.canonical_url

    unified = UnifiedAnalysisOrchestrator(classifier=StubClassifier(), threat_intel=CapturingIntel())
    from app.schemas.analyze import AnalyzeRequest
    analyze_res = await unified.analyze(AnalyzeRequest(url=raw_url))

    assert len(seen_targets) == 2
    assert seen_targets[1] == "https://example.com/reset?otp=%5BREDACTED%5D&page=1"
    assert analyze_res.intel_lookup_sanitized is True
    assert analyze_res.intel_sanitization_note is not None


def test_migration_003_is_additive_and_extends_cache_and_provider_reports():
    sql = (
        Path(__file__).resolve().parents[1] / "migrations" / "003_phase_b_threat_intel.sql"
    ).read_text(encoding="utf-8")

    assert "DROP TABLE" not in sql.upper()
    assert "TRUNCATE" not in sql.upper()
    assert "ALTER TABLE public.threat_intel_cache" in sql
    assert "response_time_ms" in sql
    assert "source_verdict" in sql
    assert "provider_expires_at" in sql
    assert "CHECK (status IN ('AVAILABLE_CLEAN', 'AVAILABLE_FLAGGED', 'UNKNOWN'))" in sql
    assert "idx_threat_intel_cache_provider_expires" in sql
    assert "ALTER TABLE public.provider_reports" in sql
    assert "from_cache" in sql


@pytest.mark.asyncio
async def test_repository_intel_cache_roundtrip_and_non_cacheable_guard():
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    ttl_exp = now + timedelta(minutes=30)
    provider_exp = now + timedelta(minutes=10)
    url_hash = hashlib.sha256(b"https://malware.example/dropper").hexdigest()
    cache_key = f"{url_hash}_virustotal"

    class CacheConnection:
        def __init__(self):
            self.rows = {}

        async def execute(self, query, *args):
            if "INSERT INTO public.threat_intel_cache" in query:
                self.rows[args[0]] = {
                    "cache_key": args[0],
                    "canonical_url_hash": args[1],
                    "provider_name": args[2],
                    "status": args[3],
                    "source_verdict": args[4],
                    "response_time_ms": args[5],
                    "threat_details": args[6],
                    "error_category": args[7],
                    "raw_evidence": json.loads(args[8]),
                    "cached_at": args[9],
                    "expires_at": args[10],
                    "provider_expires_at": args[11],
                }
                return "INSERT 0 1"
            if "DELETE FROM public.threat_intel_cache" in query:
                self.rows.clear()
                return "DELETE 1"
            return "OK"

        async def fetchrow(self, query, *args):
            return self.rows.get(args[0])

    conn = CacheConnection()
    repo = ScanRepository(_ManagerStub(_FakePool(conn)))

    # Outage / unconfigured statuses must NEVER be written to cache
    for non_cacheable in (
        ProviderStatus.TIMEOUT,
        ProviderStatus.ERROR,
        ProviderStatus.UNCONFIGURED,
    ):
        skipped = await repo.upsert_cached_intel(
            cache_key=cache_key,
            canonical_url_hash=url_hash,
            report=ProviderReport(
                provider_name="VirusTotal",
                status=non_cacheable,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="TRANSIENT_FAILURE",
            ),
            expires_at=ttl_exp,
        )
        assert skipped is False
    assert conn.rows == {}

    flagged = ProviderReport(
        provider_name="VirusTotal",
        status=ProviderStatus.AVAILABLE_FLAGGED,
        source_verdict=IntelVerdict.MALICIOUS,
        response_time_ms=145,
        threat_details="malicious:6 suspicious:1",
        check_timestamp=now.isoformat(),
        raw_evidence={"malicious": 6, "suspicious": 1},
    )
    stored = await repo.upsert_cached_intel(
        cache_key=cache_key,
        canonical_url_hash=url_hash,
        report=flagged,
        expires_at=ttl_exp,
        provider_expires_at=provider_exp,
    )
    assert stored is True

    cached = await repo.get_cached_intel(cache_key)
    assert cached is not None
    assert cached.from_cache is True
    assert cached.provider_name == "VirusTotal"
    assert cached.status == ProviderStatus.AVAILABLE_FLAGGED
    assert cached.source_verdict == IntelVerdict.MALICIOUS
    assert cached.response_time_ms == 145
    assert cached.cache_expires_at == provider_exp.isoformat()
    assert cached.raw_evidence == {"malicious": 6, "suspicious": 1}

    purged = await repo.purge_expired_intel()
    assert purged == 1
    assert await repo.get_cached_intel(cache_key) is None


@pytest.mark.asyncio
async def test_repository_persists_provider_source_verdict_and_from_cache():
    executed = []

    class ProviderPersistConn:
        async def execute(self, query, *args):
            executed.append((query, args))
            return "OK"

        def transaction(self):
            return _FakeTx()

    repo = ScanRepository(_ManagerStub(_FakePool(ProviderPersistConn())))
    await repo.save_completed_scan(
        scan_id=str(uuid4()),
        owner_user_id="00000000-0000-0000-0000-000000000000",
        target_type=TargetType.URL,
        target_preview="https://example.com/phish",
        canonical_target="https://example.com/phish",
        verdict=Verdict.MALICIOUS,
        risk_score=92,
        risk_band="CRITICAL",
        confidence_level=ConfidenceLevel.HIGH.value,
        detected_language=None,
        execution_time_ms=80,
        reasoning_summary="Flagged by cached VirusTotal hit.",
        provider_reports=[
            ProviderReport(
                provider_name="VirusTotal",
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=IntelVerdict.MALICIOUS,
                response_time_ms=4,
                threat_details="malicious:5",
                from_cache=True,
                raw_evidence={"malicious": 5},
            )
        ],
    )

    pr_insert = next(args for sql, args in executed if "INSERT INTO public.provider_reports" in sql)
    assert pr_insert[1] == "VirusTotal"
    assert pr_insert[2] == "AVAILABLE_FLAGGED"
    assert pr_insert[3] == "MALICIOUS"
    assert pr_insert[8] is True

    record = HistoryProviderRecord(
        id=str(uuid4()),
        provider_name="VirusTotal",
        status="AVAILABLE_FLAGGED",
        source_verdict="MALICIOUS",
        response_time_ms=4,
        from_cache=True,
    )
    assert record.source_verdict == "MALICIOUS"
    assert record.from_cache is True
