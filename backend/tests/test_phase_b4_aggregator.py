"""Phase B.4 tests for 4-provider ThreatIntelAggregator, L1/L2 caching, telemetry, and RiskEngine."""

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import httpx
import pytest

from app.core.config import Settings
from app.main import create_application
from app.schemas.enums import ConfidenceLevel, IntelVerdict, ProviderStatus, TargetType, Verdict
from app.schemas.ml_analysis import URLMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.services.scanners.url_extractor import URLFeatureExtractor
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.threat_intel.cache import ThreatIntelCache
from app.services.unified_analysis.evidence_combiner import EvidenceCombiner
from app.services.unified_analysis.risk_engine import RiskEngine


def _all_configured_settings(**overrides) -> Settings:
    defaults = {
        "ENVIRONMENT": "test",
        "VIRUSTOTAL_API_KEY": "vt_key_test",
        "GOOGLE_WEB_RISK_API_KEY": "wr_key_test",
        "URLHAUS_API_KEY": "uh_key_test",
        "PHISHTANK_API_KEY": "pt_key_test",
        "INTEL_RETRY_BASE_DELAY_SECONDS": 0.0,
        "INTEL_TIMEOUT_SECONDS": 2.5,
        "INTEL_CONNECT_TIMEOUT_SECONDS": 1.0,
        "INTEL_CACHE_TTL_HOURS": 2,
    }
    defaults.update(overrides)
    return Settings(**defaults)


class InMemoryL2Repository:
    """Stub repository simulating Supabase threat_intel_cache + optional DB outage."""

    def __init__(self, fail_read: bool = False, fail_write: bool = False):
        self.rows = {}
        self.read_calls = 0
        self.write_calls = 0
        self.fail_read = fail_read
        self.fail_write = fail_write

    async def get_cached_intel(self, cache_key: str):
        self.read_calls += 1
        if self.fail_read:
            raise ConnectionError("Simulated Supabase outage on read")
        item = self.rows.get(cache_key)
        if item is None:
            return None
        report, expires_at = item
        if datetime.now(timezone.utc) >= expires_at:
            return None
        return report.model_copy(
            update={"from_cache": True, "cache_expires_at": expires_at.isoformat()}
        )

    async def upsert_cached_intel(
        self,
        *,
        cache_key: str,
        canonical_url_hash: str,
        report: ProviderReport,
        expires_at: datetime,
        provider_expires_at=None,
    ) -> bool:
        self.write_calls += 1
        if self.fail_write:
            raise ConnectionError("Simulated Supabase outage on write")
        if report.status not in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}:
            return False
        effective = min(expires_at, provider_expires_at) if provider_expires_at else expires_at
        self.rows[cache_key] = (report, effective)
        return True


def _clean_4_provider_handler(call_counter: dict, web_risk_expire_iso: str | None = None):
    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        call_counter[host] = call_counter.get(host, 0) + 1
        if host == "www.virustotal.com":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 70,
                                "undetected": 5,
                            }
                        }
                    }
                },
            )
        if host == "webrisk.googleapis.com":
            if web_risk_expire_iso:
                return httpx.Response(
                    200,
                    json={
                        "threat": {
                            "threatTypes": ["SOCIAL_ENGINEERING"],
                            "expireTime": web_risk_expire_iso,
                        }
                    },
                )
            return httpx.Response(200, json={})
        if host == "urlhaus-api.abuse.ch":
            return httpx.Response(200, json={"query_status": "no_results"})
        if host == "checkurl.phishtank.com":
            return httpx.Response(200, json={"results": {"in_database": False}})
        return httpx.Response(404)

    return handler


class TestPhaseB4CacheAndDBOutage:
    @pytest.mark.asyncio
    async def test_l1_then_l2_then_provider_cache_hierarchy(self):
        calls = {}
        l1 = ThreatIntelCache(default_ttl_hours=2)
        l2 = InMemoryL2Repository()
        agg1 = ThreatIntelAggregator(
            settings=_all_configured_settings(),
            cache=l1,
            repository=l2,
        )

        # 1. Cold start -> hits all 4 upstream providers, populates L1 and L2
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_clean_4_provider_handler(calls))
        ) as client:
            r1 = await agg1.inspect_url("https://clean.example/docs", client=client, sanitized_lookup=True)

        assert len(r1) == 4
        assert sum(calls.values()) == 4
        assert all(item.from_cache is False for item in r1)
        assert all(item.sanitized_lookup is True for item in r1)
        assert l2.write_calls == 4
        assert ThreatIntelAggregator.aggregate_verdict(r1) == IntelVerdict.CLEAN

        # 2. Warm L1 -> hits L1 cache, zero L2 extra reads, zero HTTP calls
        l2_reads_before = l2.read_calls
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_clean_4_provider_handler(calls))
        ) as client:
            r2 = await agg1.inspect_url("https://clean.example/docs", client=client)

        assert sum(calls.values()) == 4
        assert l2.read_calls == l2_reads_before
        assert all(item.from_cache is True for item in r2)

        # 3. Fresh instance with empty L1 -> hits L2 Supabase cache and backfills L1, zero HTTP calls
        fresh_l1 = ThreatIntelCache(default_ttl_hours=2)
        agg2 = ThreatIntelAggregator(
            settings=_all_configured_settings(),
            cache=fresh_l1,
            repository=l2,
        )
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_clean_4_provider_handler(calls))
        ) as client:
            r3 = await agg2.inspect_url("https://clean.example/docs", client=client)

        assert sum(calls.values()) == 4
        assert all(item.from_cache is True for item in r3)
        assert fresh_l1.size() == 4
        telemetry = {t.provider_name: t for t in agg2.get_provider_health()}
        assert telemetry["VirusTotal"].last_cache_result == "L2_HIT"
        assert telemetry["VirusTotal"].cache_hits == 1

    @pytest.mark.asyncio
    async def test_database_outage_falls_back_gracefully_without_failing_scan(self):
        calls = {}
        l1 = ThreatIntelCache(default_ttl_hours=2)
        failing_l2 = InMemoryL2Repository(fail_read=True, fail_write=True)
        agg = ThreatIntelAggregator(
            settings=_all_configured_settings(),
            cache=l1,
            repository=failing_l2,
        )

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_clean_4_provider_handler(calls))
        ) as client:
            reports = await agg.inspect_url("https://resilient.example/", client=client)

        assert len(reports) == 4
        assert sum(calls.values()) == 4
        assert ThreatIntelAggregator.aggregate_verdict(reports) == IntelVerdict.CLEAN

    @pytest.mark.asyncio
    async def test_transient_failures_credentials_and_cooldowns_never_cached(self):
        async def failing_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "www.virustotal.com":
                raise httpx.ReadTimeout("slow", request=request)
            if host == "webrisk.googleapis.com":
                return httpx.Response(401)
            if host == "urlhaus-api.abuse.ch":
                return httpx.Response(429, headers={"Retry-After": "120"})
            if host == "checkurl.phishtank.com":
                return httpx.Response(509, headers={"Retry-After": "120"})
            return httpx.Response(500)

        l1 = ThreatIntelCache(default_ttl_hours=2)
        l2 = InMemoryL2Repository()
        agg = ThreatIntelAggregator(settings=_all_configured_settings(), cache=l1, repository=l2)

        async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
            first = await agg.inspect_url("https://broken.example/", client=client)
            second = await agg.inspect_url("https://broken.example/", client=client)

        assert l1.size() == 0
        assert l2.rows == {}
        assert l2.write_calls == 0
        assert ThreatIntelAggregator.aggregate_verdict(first) == IntelVerdict.PROVIDER_UNAVAILABLE

        by_name_second = {r.provider_name: r for r in second}
        assert by_name_second["URLhaus"].error_category == "COOLDOWN_ACTIVE_HTTP_429"
        assert by_name_second["PhishTank"].error_category == "COOLDOWN_ACTIVE_HTTP_509"

        health = {t.provider_name: t for t in agg.get_provider_health()}
        assert health["URLhaus"].operational_status == "COOLDOWN"
        assert health["URLhaus"].cooldown_active is True
        assert health["PhishTank"].cooldown_active is True
        assert health["Google Web Risk"].last_error_category == "INVALID_CREDENTIALS_HTTP_401"
        assert health["VirusTotal"].last_error_category == "UPSTREAM_TIMEOUT"


class TestFiveStateVerdictAndRiskEngine:
    def test_all_five_intel_verdict_states_and_disagreement_rules(self):
        # 1. MALICIOUS overrides CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_FLAGGED, source_verdict=IntelVerdict.MALICIOUS),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ])
            == IntelVerdict.MALICIOUS
        )

        # 2. SUSPICIOUS remains visible over CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_FLAGGED, source_verdict=IntelVerdict.SUSPICIOUS),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ])
            == IntelVerdict.SUSPICIOUS
        )

        # 3. UNKNOWN + CLEAN never becomes CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.ERROR, source_verdict=IntelVerdict.UNKNOWN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ])
            == IntelVerdict.UNKNOWN
        )

        # 4. Single CLEAN provider alone never establishes CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ])
            == IntelVerdict.UNKNOWN
        )

        # 5. Multiple CLEAN + PROVIDER_UNAVAILABLE never becomes CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.TIMEOUT, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.UNCONFIGURED, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
            ])
            == IntelVerdict.UNKNOWN
        )

        # 6. All PROVIDER_UNAVAILABLE -> PROVIDER_UNAVAILABLE
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.UNCONFIGURED, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.ERROR, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
            ])
            == IntelVerdict.PROVIDER_UNAVAILABLE
        )

        # 7. All 4 CLEAN -> CLEAN
        assert (
            ThreatIntelAggregator.aggregate_verdict([
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ])
            == IntelVerdict.CLEAN
        )

    def test_ml_unavailable_does_not_invalidate_malicious_intel_and_participation_explained(self):
        features = URLFeatureExtractor.extract("https://phish.example/login")
        bundle = EvidenceCombiner.combine(
            url_features=features,
            ml_analysis=URLMLAnalysis(evaluation_metadata={"status": "UNAVAILABLE"}),
            provider_reports=[
                ProviderReport(
                    provider_name="VirusTotal",
                    status=ProviderStatus.AVAILABLE_FLAGGED,
                    source_verdict=IntelVerdict.MALICIOUS,
                    threat_details="Flagged by VirusTotal (8 malicious)",
                ),
                ProviderReport(
                    provider_name="Google Web Risk",
                    status=ProviderStatus.TIMEOUT,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="UPSTREAM_TIMEOUT",
                ),
                ProviderReport(
                    provider_name="URLhaus",
                    status=ProviderStatus.UNCONFIGURED,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                ),
                ProviderReport(
                    provider_name="PhishTank",
                    status=ProviderStatus.UNCONFIGURED,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                ),
            ],
        )

        scored = RiskEngine.score(bundle, TargetType.URL)
        assert scored.verdict == Verdict.MALICIOUS
        assert scored.risk_score == 95
        assert scored.threat_intel_verdict == IntelVerdict.MALICIOUS
        assert scored.confidence_level == ConfidenceLevel.PROVISIONAL
        assert "VirusTotal" in scored.reasoning_summary
        assert "ML classifier (UNAVAILABLE)" in scored.reasoning_summary
        assert "Google Web Risk" in scored.reasoning_summary

    def test_intel_unavailable_with_ml_phishing_surfaces_suspicious_never_clean(self):
        features = URLFeatureExtractor.extract("https://urgent-kyc-update.example/login")
        bundle = EvidenceCombiner.combine(
            url_features=features,
            ml_analysis=URLMLAnalysis(
                prediction="PHISHING",
                threat_probability=0.90,
                evaluation_metadata={"status": "INFERRED"},
            ),
            provider_reports=[
                ProviderReport(
                    provider_name="VirusTotal",
                    status=ProviderStatus.UNCONFIGURED,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                ),
                ProviderReport(
                    provider_name="Google Web Risk",
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="UPSTREAM_HTTP_503",
                ),
            ],
        )

        scored = RiskEngine.score(bundle, TargetType.URL)
        assert scored.threat_intel_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert scored.verdict == Verdict.SUSPICIOUS
        assert scored.risk_score == 63
        assert scored.confidence_level == ConfidenceLevel.PROVISIONAL
        assert "ML classifier (INFERRED)" in scored.reasoning_summary
        assert "UPSTREAM_HTTP_503" in scored.reasoning_summary

    def test_fastapi_runtime_scan_updates_health_provider_telemetry(self, monkeypatch):
        from fastapi.testclient import TestClient

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "www.virustotal.com":
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 3,
                                    "suspicious": 0,
                                    "harmless": 60,
                                    "undetected": 5,
                                }
                            }
                        }
                    },
                )
            if host == "webrisk.googleapis.com":
                return httpx.Response(429, headers={"Retry-After": "90"})
            if host == "urlhaus-api.abuse.ch":
                return httpx.Response(200, json={"query_status": "no_results"})
            return httpx.Response(500)

        transport = httpx.MockTransport(mock_handler)
        orig_async_client = httpx.AsyncClient
        monkeypatch.setattr(
            "app.services.threat_intel.aggregator.httpx.AsyncClient",
            lambda *args, **kwargs: orig_async_client(transport=transport),
        )

        settings = Settings(
            ENVIRONMENT="development",
            ALLOW_UNAUTHENTICATED_DEMO=True,
            VIRUSTOTAL_API_KEY="vt_secret_demo_key_never_expose",
            GOOGLE_WEB_RISK_API_KEY="wr_secret_demo_key_never_expose",
            URLHAUS_API_KEY="uh_secret_demo_key_never_expose",
            PHISHTANK_API_KEY=None,
            INTEL_RETRY_BASE_DELAY_SECONDS=0.0,
        )
        app = create_application(settings=settings)

        with TestClient(app) as client:
            scan_res = client.post(
                "/api/v1/scan/url",
                json={"url": "https://user:pw@example.com/login?token=abc"},
            )
            assert scan_res.status_code == 200
            scan_body = scan_res.json()
            assert scan_body["threat_intel_verdict"] == "MALICIOUS"
            assert scan_body["verdict"] == "MALICIOUS"
            assert scan_body["intel_lookup_sanitized"] is True
            assert scan_body["intel_sanitization_note"]
            assert scan_body["reasoning_summary"]

            health_res = client.get("/api/v1/health/providers")
            assert health_res.status_code == 200
            h_body = health_res.json()
            assert h_body["configured_count"] == 3
            assert h_body["total_count"] == 4
            by_name = {p["provider_name"]: p for p in h_body["providers"]}
            assert by_name["VirusTotal"]["operational_status"] == "HEALTHY"
            assert by_name["VirusTotal"]["last_source_verdict"] == "MALICIOUS"
            assert by_name["Google Web Risk"]["cooldown_active"] is True
            assert by_name["Google Web Risk"]["last_error_category"] == "RATE_LIMITED_HTTP_429"
            assert by_name["URLhaus"]["operational_status"] == "HEALTHY"
            assert by_name["PhishTank"]["operational_status"] == "UNCONFIGURED"
            assert by_name["PhishTank"]["last_response_time_ms"] is None
            assert "[OTP-REDACTED]" not in scan_res.text
            for secret in ("vt_secret", "wr_secret", "uh_secret"):
                assert secret not in health_res.text
                assert secret not in scan_res.text

