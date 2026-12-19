"""Comprehensive tests for R1 extracted URL scanning inside the message inspection pipeline.

Covers Scenarios A through J:
A. Message with no URLs
B. Message with one harmless URL
C. Message with a verified malicious URL
D. Message containing multiple URLs (including MAX_MESSAGE_EXTRACTED_URLS cap)
E. Duplicate URLs (exact and canonical duplicates)
F. Private/internal SSRF URL
G. Malformed URL alongside valid URLs
H. Threat-intelligence provider unavailable / timeout / error
I. URL containing sensitive query parameters, userinfo, and fragments
J. Message with zero suspicious keywords + verified malicious URL
"""

import logging
import socket
from typing import Dict, List, Optional

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints import scan_message as scan_message_endpoint
from app.core.config import Settings
from app.core.dependencies import require_authenticated_user
from app.core.scan_rate_limit import scan_rate_limiter
from app.main import create_application
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import (
    ConfidenceLevel,
    EvidenceCategory,
    IntelVerdict,
    ProviderStatus,
    Verdict,
)
from app.schemas.message_scan import MessageScanRequest
from app.schemas.ml_analysis import URLMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.services.inspection_orchestrator import InspectionOrchestrator


class StubURLClassifier:
    def __init__(self, *, prediction: str = "BENIGN", prob: float = 0.05, status: str = "INFERRED"):
        self.prediction = prediction
        self.prob = prob
        self.status = status
        self.calls = 0

    def predict_from_features(self, features) -> URLMLAnalysis:
        self.calls += 1
        if self.status != "INFERRED":
            return URLMLAnalysis(evaluation_metadata={"status": self.status})
        return URLMLAnalysis(
            model_id="url_classifier_v1",
            prediction=self.prediction,
            threat_probability=self.prob,
            evaluation_metadata={"status": "INFERRED"},
        )


class MapStubThreatIntel:
    """Async stub mimicking ThreatIntelAggregator with per-URL report maps or injected errors."""

    def __init__(
        self,
        per_url_reports: Optional[Dict[str, List[ProviderReport]]] = None,
        per_url_errors: Optional[Dict[str, Exception]] = None,
        default_reports: Optional[List[ProviderReport]] = None,
    ):
        self.per_url_reports = per_url_reports or {}
        self.per_url_errors = per_url_errors or {}
        self.default_reports = default_reports or [
            ProviderReport(
                provider_name="VirusTotal",
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                response_time_ms=25,
            ),
            ProviderReport(
                provider_name="URLhaus",
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                response_time_ms=30,
            ),
        ]
        self.inspected_urls: List[str] = []

    async def inspect_url(self, target: str) -> List[ProviderReport]:
        self.inspected_urls.append(target)
        if target in self.per_url_errors:
            raise self.per_url_errors[target]
        return list(self.per_url_reports.get(target, self.default_reports))


def _make_orchestrator(
    *,
    intel: Optional[MapStubThreatIntel] = None,
    classifier: Optional[StubURLClassifier] = None,
    max_urls: int = 5,
) -> InspectionOrchestrator:
    settings = Settings(
        ENVIRONMENT="test",
        MAX_MESSAGE_EXTRACTED_URLS=max_urls,
        TOTAL_SCAN_TIMEOUT_SECONDS=4.0,
    )
    return InspectionOrchestrator(
        classifier=classifier or StubURLClassifier(),
        threat_intel=intel or MapStubThreatIntel(),
        settings=settings,
    )


class TestMessageExtractedURLScanning:
    @pytest.mark.asyncio
    async def test_a_message_with_no_urls(self):
        """Scenario A: Message with no URLs keeps existing local-only NLP behavior."""
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text="Hey, are we still meeting at 2 PM for coffee?")
        )

        assert intel.inspected_urls == []
        assert response.extracted_urls == []
        assert response.extracted_url_reports == []
        assert response.threat_intelligence == []
        assert response.threat_intel_verdict is None
        assert response.verdict == Verdict.NO_KNOWN_THREAT
        assert response.risk_score == 0

    @pytest.mark.asyncio
    async def test_b_message_with_one_harmless_url(self):
        """Scenario B: Message with one clean public URL checked passively returns NO_KNOWN_THREAT when complete."""
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text="Documentation is here: https://fastapi.tiangolo.com/")
        )

        assert intel.inspected_urls == ["https://fastapi.tiangolo.com/"]
        assert response.extracted_urls == ["https://fastapi.tiangolo.com/"]
        assert len(response.extracted_url_reports) == 1
        url_rep = response.extracted_url_reports[0]
        assert url_rep.status == "ANALYZED"
        assert url_rep.threat_intel_verdict == IntelVerdict.CLEAN
        assert response.threat_intel_verdict == IntelVerdict.CLEAN
        assert response.verdict == Verdict.NO_KNOWN_THREAT
        assert response.risk_score == 0
        assert "Extracted URL inspection (ANALYZED)" in (response.reasoning_summary or "")

    @pytest.mark.asyncio
    async def test_c_message_with_verified_malicious_url(self):
        """Scenario C: Scam message containing verified malicious URL escalates with intel evidence."""
        malicious_url = "https://sbi-kyc-update.com/login"
        intel = MapStubThreatIntel(
            per_url_reports={
                malicious_url: [
                    ProviderReport(
                        provider_name="VirusTotal",
                        status=ProviderStatus.AVAILABLE_CLEAN,
                        source_verdict=IntelVerdict.CLEAN,
                        response_time_ms=20,
                    ),
                    ProviderReport(
                        provider_name="PhishTank",
                        status=ProviderStatus.AVAILABLE_FLAGGED,
                        source_verdict=IntelVerdict.MALICIOUS,
                        response_time_ms=45,
                        threat_details="Verified phishing URL (Phish ID: 999111)",
                        raw_evidence={"phish_id": 999111, "verified_phish": True},
                    ),
                ]
            }
        )
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(
                message_text=f"Dear SBI user, your YONO account blocked. Update your KYC immediately at {malicious_url}"
            )
        )

        assert response.verdict == Verdict.MALICIOUS
        assert response.risk_score is not None and response.risk_score >= 95
        assert response.threat_intel_verdict == IntelVerdict.MALICIOUS
        assert len(response.extracted_url_reports) == 1
        assert response.extracted_url_reports[0].verdict == Verdict.MALICIOUS
        assert any(
            f.category == EvidenceCategory.INTEL and f.source == "PhishTank"
            for f in response.findings
        )
        assert any(f.category == EvidenceCategory.LINGUISTIC for f in response.findings)

    @pytest.mark.asyncio
    async def test_d_multiple_urls_and_max_limit_enforcement(self):
        """Scenario D: Multiple URLs are evaluated independently and strictly capped at MAX_MESSAGE_EXTRACTED_URLS."""
        url1 = "https://clean-one.com/"
        url2 = "https://malware-drop.org/payload"
        url3 = "https://overflow-three.net/"
        intel = MapStubThreatIntel(
            per_url_reports={
                url2: [
                    ProviderReport(
                        provider_name="URLhaus",
                        status=ProviderStatus.AVAILABLE_FLAGGED,
                        source_verdict=IntelVerdict.MALICIOUS,
                        response_time_ms=33,
                        threat_details="Active malware_download",
                    )
                ]
            }
        )
        orchestrator = _make_orchestrator(intel=intel, max_urls=2)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text=f"Links: {url1} , {url2} , {url3}")
        )

        assert intel.inspected_urls == [url1, url2]
        assert len(response.extracted_url_reports) == 3
        assert response.extracted_url_reports[0].status == "ANALYZED"
        assert response.extracted_url_reports[1].status == "ANALYZED"
        assert response.extracted_url_reports[1].verdict == Verdict.MALICIOUS
        assert response.extracted_url_reports[2].status == "SKIPPED_LIMIT"
        assert response.verdict == Verdict.MALICIOUS

    @pytest.mark.asyncio
    async def test_e_duplicate_urls_deduplicated_before_lookup(self):
        """Scenario E: Exact and canonical duplicates in the same message trigger only one lookup."""
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(
                message_text=(
                    "Check https://example.com/path and HTTPS://EXAMPLE.COM:443/path "
                    "or https://example.com/path#section"
                )
            )
        )

        assert intel.inspected_urls == ["https://example.com/path"]
        assert response.extracted_urls == ["https://example.com/path"]
        assert len(response.extracted_url_reports) == 1

    @pytest.mark.asyncio
    async def test_f_private_internal_ssrf_url_blocked_without_lookup(self):
        """Scenario F: Internal/private extracted URLs are blocked by SSRFGuard and never queried externally."""
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(
                message_text="Internal link test http://127.0.0.1/admin and http://169.254.169.254/latest/meta-data/"
            )
        )

        assert intel.inspected_urls == []
        assert len(response.extracted_url_reports) == 2
        assert all(r.status == "BLOCKED_SSRF" for r in response.extracted_url_reports)
        assert response.verdict == Verdict.MALICIOUS
        assert response.risk_score == 100
        assert any(f.rule_name == "EXTRACTED_URL_SSRF_REJECTED" for f in response.findings)

    @pytest.mark.asyncio
    async def test_g_malformed_url_does_not_crash_and_marks_unverified(self):
        """Scenario G: Malformed URL does not crash scan, leaves other URLs working, and prevents NO_KNOWN_THREAT."""
        good_url = "https://safe-partner.org/"
        bad_url = "https://bad-host.com:99999/login"
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text=f"See {bad_url} or {good_url}")
        )

        assert intel.inspected_urls == [good_url]
        by_status = {r.status: r for r in response.extracted_url_reports}
        assert "MALFORMED" in by_status
        assert "ANALYZED" in by_status
        assert response.verdict == Verdict.UNVERIFIED
        assert response.risk_score is None
        assert response.confidence_level == ConfidenceLevel.PROVISIONAL

    @pytest.mark.asyncio
    async def test_h_provider_unavailable_never_becomes_clean_and_isolates_failures(self):
        """Scenario H: Timeout/ERROR/UNCONFIGURED never becomes NO_KNOWN_THREAT and isolates per-URL crashes."""
        failing_url = "https://boom.net/"
        ok_url = "https://partial.org/"
        intel = MapStubThreatIntel(
            per_url_errors={failing_url: TimeoutError("timed out")},
            per_url_reports={
                ok_url: [
                    ProviderReport(
                        provider_name="VirusTotal",
                        status=ProviderStatus.AVAILABLE_CLEAN,
                        source_verdict=IntelVerdict.CLEAN,
                        response_time_ms=15,
                    ),
                    ProviderReport(
                        provider_name="Google Web Risk",
                        status=ProviderStatus.ERROR,
                        source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                        error_category="INVALID_CREDENTIALS_HTTP_403",
                        response_time_ms=40,
                    ),
                ]
            },
        )
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text=f"Compare {failing_url} and {ok_url}")
        )

        assert len(intel.inspected_urls) == 2
        assert response.verdict == Verdict.UNVERIFIED
        assert response.risk_score is None
        assert response.threat_intel_verdict == IntelVerdict.UNKNOWN
        assert response.extracted_url_reports[0].threat_intel_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert response.confidence_level == ConfidenceLevel.PROVISIONAL

    @pytest.mark.asyncio
    async def test_i_sensitive_query_params_and_credentials_masked_everywhere(self, caplog):
        """Scenario I: Credentials, OTPs, tokens, phones, and fragments are redacted in outputs and intel calls."""
        raw_url = "https://alice:top_secret_pw@bank-help.com/reset?otp=482910&token=jwt_secret_123&phone=9876543210#frag999"
        intel = MapStubThreatIntel()
        orchestrator = _make_orchestrator(intel=intel)

        with caplog.at_level(logging.INFO):
            response = await orchestrator.scan_message(
                MessageScanRequest(message_text=f"Reset link {raw_url}")
            )

        serialized = response.model_dump_json()
        for sensitive in ("top_secret_pw", "482910", "jwt_secret_123", "9876543210", "frag999"):
            assert sensitive not in serialized
            assert sensitive not in caplog.text
            assert all(sensitive not in u for u in intel.inspected_urls)

        assert response.intel_lookup_sanitized is True
        assert response.intel_sanitization_note is not None
        assert response.extracted_url_reports[0].intel_lookup_sanitized is True

    @pytest.mark.asyncio
    async def test_j_benign_message_text_with_malicious_url_is_still_malicious(self):
        """Scenario J: Harmless wording with zero scam keywords still detects a malicious URL."""
        phish_url = "https://verified-phish-portal.com/auth"
        intel = MapStubThreatIntel(
            per_url_reports={
                phish_url: [
                    ProviderReport(
                        provider_name="URLhaus",
                        status=ProviderStatus.AVAILABLE_FLAGGED,
                        source_verdict=IntelVerdict.MALICIOUS,
                        response_time_ms=42,
                        threat_details="Known phishing distribution endpoint",
                    ),
                    ProviderReport(
                        provider_name="VirusTotal",
                        status=ProviderStatus.AVAILABLE_CLEAN,
                        source_verdict=IntelVerdict.CLEAN,
                        response_time_ms=50,
                    ),
                ]
            }
        )
        orchestrator = _make_orchestrator(intel=intel)

        response = await orchestrator.scan_message(
            MessageScanRequest(message_text=f"Hi friend, see this photo here {phish_url}")
        )

        # Confirm zero linguistic NLP hits caused the detection
        assert not any(f.category == EvidenceCategory.LINGUISTIC for f in response.findings)
        assert response.threat_intel_verdict == IntelVerdict.MALICIOUS
        assert response.verdict == Verdict.MALICIOUS
        assert response.risk_score is not None and response.risk_score >= 95
        assert any(f.category == EvidenceCategory.INTEL for f in response.findings)


def test_endpoint_scan_message_never_fetches_urls_and_reuses_shared_intel(monkeypatch):
    """Verify POST /api/v1/scan/message stays strictly passive and reuses app.state.threat_intel."""
    scan_rate_limiter.reset()
    phish_url = "https://phish-endpoint.com/login"
    intel = MapStubThreatIntel(
        per_url_reports={
            phish_url: [
                ProviderReport(
                    provider_name="VirusTotal",
                    status=ProviderStatus.AVAILABLE_FLAGGED,
                    source_verdict=IntelVerdict.MALICIOUS,
                    response_time_ms=19,
                    threat_details="Flagged malicious by VirusTotal",
                )
            ]
        }
    )

    def forbid_network(*args, **kwargs):
        raise AssertionError("Message endpoint must never resolve or connect to extracted URL hosts")

    monkeypatch.setattr(socket, "getaddrinfo", forbid_network)
    monkeypatch.setattr(socket, "create_connection", forbid_network)

    app = create_application(Settings(ENVIRONMENT="test"))
    app.dependency_overrides[require_authenticated_user] = lambda: AuthenticatedPrincipal(
        user_id="msg-url-test-user"
    )

    class OriginalShimOrchestrator(InspectionOrchestrator):
        pass

    monkeypatch.setattr(scan_message_endpoint, "InspectionOrchestrator", OriginalShimOrchestrator)

    with TestClient(app) as client:
        # Override app.state.threat_intel with a ThreatIntelAggregator-typed proxy OR verify via Stub
        from app.services.threat_intel.aggregator import ThreatIntelAggregator

        shared = ThreatIntelAggregator(settings=Settings(ENVIRONMENT="test"))

        async def mock_inspect(target: str):
            return await intel.inspect_url(target)

        shared.inspect_url = mock_inspect  # type: ignore[method-assign]
        app.state.threat_intel = shared

        resp = client.post(
            "/api/v1/scan/message",
            json={"message_text": f"Hello, check this link please: {phish_url}"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "MALICIOUS"
    assert body["risk_score"] >= 95
    assert body["threat_intel_verdict"] == "MALICIOUS"
    assert len(body["extracted_url_reports"]) == 1
    assert body["extracted_url_reports"][0]["threat_intelligence"][0]["provider_name"] == "VirusTotal"
    assert intel.inspected_urls == [phish_url]
