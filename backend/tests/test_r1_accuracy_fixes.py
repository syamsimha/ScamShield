"""Regression tests for R1 Accuracy Fixes 1, 2, and 3."""

import asyncio
import httpx
import pytest

from app.core.config import Settings
from app.schemas.enums import (
    EvidenceCategory,
    FindingSeverity,
    IntelVerdict,
    ProviderStatus,
    TargetType,
    Verdict,
)
from app.schemas.message_scan import MessageScanRequest
from app.schemas.threat_intelligence import ProviderReport
from app.schemas.url_scan import URLScanRequest
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.message_nlp.analyzer import MessageAnalyzer
from app.services.ml_classifier import URLClassifierService
from app.services.scanners.ssrf_guard import SSRFGuard
from app.services.scanners.url_extractor import URLFeatureExtractor
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.threat_intel.cache import ThreatIntelCache, is_cacheable_report, is_inactive_unknown_record
from app.services.unified_analysis.evidence_combiner import EvidenceCombiner
from app.services.unified_analysis.risk_engine import RiskEngine


class _FixedProvidersIntel:
    def __init__(self, reports):
        self.reports = reports
        self.calls = 0

    async def inspect_url(self, target: str):
        self.calls += 1
        return list(self.reports)


# ==============================================================================
# Fix 1: Message NLP False-Negative & False-Positive Regression Tests
# ==============================================================================


class TestFix1MessageNLPAccuracy:
    @pytest.mark.parametrize(
        "benign_text",
        [
            "Hi Rahul, bring your Java notes tomorrow.",
            "Your appointment is scheduled for tomorrow at 10 AM.",
            "The bank is open from 10 AM to 4 PM.",
        ],
    )
    def test_benign_messages_score_zero_and_no_known_threat(self, benign_text: str):
        result = MessageAnalyzer.analyze(benign_text)
        assert result.indicators == []
        assert result.threat_score_estimate == 0

        orchestrator = InspectionOrchestrator()
        resp = asyncio.run(orchestrator.scan_message(MessageScanRequest(message_text=benign_text)))
        assert resp.verdict == Verdict.NO_KNOWN_THREAT
        assert resp.risk_score == 0
        assert resp.findings == []

    @pytest.mark.parametrize(
        "scam_text,expected_rule",
        [
            (
                "Your bank account will be suspended. Verify your account immediately.",
                "BANKING_KYC_SUSPENSION",
            ),
            (
                "Your account will be blocked unless you verify your details.",
                "BANKING_KYC_SUSPENSION",
            ),
            (
                "Congratulations! You won a prize. Pay a processing fee to claim your reward.",
                "LOTTERY_PRIZE_SCAM",
            ),
        ],
    )
    def test_suspicious_bank_and_advance_fee_scams_detected(self, scam_text: str, expected_rule: str):
        result = MessageAnalyzer.analyze(scam_text)
        assert any(ind.rule_name == expected_rule for ind in result.indicators)
        assert result.threat_score_estimate >= 25

        orchestrator = InspectionOrchestrator()
        resp = asyncio.run(orchestrator.scan_message(MessageScanRequest(message_text=scam_text)))
        assert resp.verdict in {Verdict.SUSPICIOUS, Verdict.MALICIOUS}
        assert resp.risk_score is not None and resp.risk_score >= 25


# ==============================================================================
# Fix 2: Untrained Heuristic URL Baseline Separation Tests
# ==============================================================================


class TestFix2HeuristicBaselineHandling:
    GENUINE_URLS = [
        "https://www.google.com/",
        "https://www.youtube.com/",
        "https://www.microsoft.com/",
        "https://www.amazon.com/",
        "https://www.wikipedia.org/",
        "https://www.github.com/",
        "https://docs.python.org/",
        "https://accounts.google.com/",
    ]

    @pytest.mark.parametrize("url", GENUINE_URLS)
    def test_genuine_urls_not_falsely_flagged_suspicious_by_untrained_baseline(self, url: str):
        # Verify explicit untrained baseline artifact cannot produce SUSPICIOUS/CLEAN alone
        baseline_weights = {name: 0.0 for name in (
            "url_length", "hostname_length", "path_length", "query_length", "count_dot",
            "count_hyphen", "count_underscore", "count_slash", "count_question", "count_equal",
            "count_at", "count_ampersand", "count_percent", "subdomain_count", "domain_depth",
            "domain_entropy", "has_login_keyword", "has_verify_keyword", "has_account_keyword",
            "has_banking_keyword", "has_kyc_keyword", "has_upi_keyword", "has_support_keyword",
            "has_ip_address", "is_punycode", "has_non_standard_port", "digit_count", "digit_ratio",
            "letter_count", "path_depth", "query_param_count", "suspicious_token_count",
        )}
        baseline_weights["has_login_keyword"] = 5.0
        baseline_result = __import__(
            "app.services.ml.artifact_manager", fromlist=["ArtifactLoadResult"]
        ).ArtifactLoadResult(
            is_loaded=True,
            status="LOADED",
            model_id="url_lexical_heuristic_reference_v1.0",
            model_version="1.0.0",
            model_type="HEURISTIC_BASELINE",
            model_data={
                "model_type": "HEURISTIC_BASELINE",
                "training_status": "BLOCKED_PENDING_VERIFIED_DATASET",
                "weights": baseline_weights,
                "intercept": 1.0,
            },
        )
        clf = URLClassifierService(artifact_loader_result=baseline_result)
        # With incomplete threat intel (e.g. Web Risk ERROR), never SUSPICIOUS and never CLEAN
        partial_intel = _FixedProvidersIntel(
            [
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.ERROR, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE, error_category="INVALID_CREDENTIALS_HTTP_403"),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ]
        )
        orchestrator = InspectionOrchestrator(classifier=clf, threat_intel=partial_intel)
        resp = asyncio.run(orchestrator.scan_url(URLScanRequest(url=url)))

        assert resp.ml_analysis.evaluation_metadata["provenance"] == "HEURISTIC_BASELINE"
        assert resp.verdict == Verdict.UNVERIFIED
        assert resp.risk_score is None

        # With all 4 providers CLEAN, genuine URLs reach NO_KNOWN_THREAT cleanly
        all_clean_intel = _FixedProvidersIntel(
            [
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ]
        )
        orchestrator_clean = InspectionOrchestrator(classifier=clf, threat_intel=all_clean_intel)
        resp_clean = asyncio.run(orchestrator_clean.scan_url(URLScanRequest(url=url)))
        assert resp_clean.verdict == Verdict.NO_KNOWN_THREAT
        assert resp_clean.risk_score is not None and resp_clean.risk_score < 25

    @pytest.mark.parametrize(
        "url,expected_min_score",
        [
            ("https://sbi-bank-verify-login.xyz/kyc", 25),  # lookalike multi-keyword lexical evidence
            ("https://xn--pypal-4ve.com/", 25),             # punycode
            ("http://8.8.8.8/login", 40),                   # public IP literal + keyword
            ("https://portal.fake-login.org:8443/verify", 25),  # non-standard port + keywords
        ],
    )
    def test_strong_independent_lexical_and_structural_evidence_preserved(self, url: str, expected_min_score: int):
        clf = URLClassifierService()
        unavail_intel = _FixedProvidersIntel(
            [ProviderReport(provider_name="VirusTotal", status=ProviderStatus.UNCONFIGURED, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE)]
        )
        orchestrator = InspectionOrchestrator(classifier=clf, threat_intel=unavail_intel)
        resp = asyncio.run(orchestrator.scan_url(URLScanRequest(url=url)))

        assert resp.verdict == Verdict.SUSPICIOUS
        assert resp.risk_score is not None and resp.risk_score >= expected_min_score

    def test_informational_heuristic_baseline_note_preserved_when_prediction_non_benign(self):
        baseline_weights = {name: 0.0 for name in (
            "url_length", "hostname_length", "path_length", "query_length", "count_dot",
            "count_hyphen", "count_underscore", "count_slash", "count_question", "count_equal",
            "count_at", "count_ampersand", "count_percent", "subdomain_count", "domain_depth",
            "domain_entropy", "has_login_keyword", "has_verify_keyword", "has_account_keyword",
            "has_banking_keyword", "has_kyc_keyword", "has_upi_keyword", "has_support_keyword",
            "has_ip_address", "is_punycode", "has_non_standard_port", "digit_count", "digit_ratio",
            "letter_count", "path_depth", "query_param_count", "suspicious_token_count",
        )}
        baseline_weights["has_login_keyword"] = 5.0
        baseline_result = __import__(
            "app.services.ml.artifact_manager", fromlist=["ArtifactLoadResult"]
        ).ArtifactLoadResult(
            is_loaded=True,
            status="LOADED",
            model_id="url_lexical_heuristic_reference_v1.0",
            model_version="1.0.0",
            model_type="HEURISTIC_BASELINE",
            model_data={
                "model_type": "HEURISTIC_BASELINE",
                "training_status": "BLOCKED_PENDING_VERIFIED_DATASET",
                "weights": baseline_weights,
                "intercept": 1.0,
            },
        )
        clf = URLClassifierService(artifact_loader_result=baseline_result)
        features = URLFeatureExtractor.extract("https://accounts.google.com/")
        ml = clf.predict_from_features(features)
        bundle = EvidenceCombiner.combine(
            url_features=features,
            ssrf_result=SSRFGuard.check_target("https://accounts.google.com/"),
            ml_analysis=ml,
            provider_reports=[
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ],
        )
        scored = RiskEngine.score(bundle, TargetType.URL)
        ml_findings = [f for f in scored.findings if f.category == EvidenceCategory.ML]
        assert ml_findings and ml_findings[0].severity == FindingSeverity.INFO
        assert scored.verdict == Verdict.NO_KNOWN_THREAT


# ==============================================================================
# Fix 3: Provider Reliability, Timeouts & PhishTank Inactive Record L1 Cache
# ==============================================================================


class TestFix3ProviderReliabilityAndCaching:
    def test_default_timeout_budgets_safe(self):
        s = Settings(ENVIRONMENT="test")
        assert s.TOTAL_SCAN_TIMEOUT_SECONDS >= 9.0
        assert s.INTEL_TIMEOUT_SECONDS == 2.5

    @pytest.mark.asyncio
    async def test_slow_provider_timeout_isolated_and_phishtank_inactive_cached_in_l1_only(self):
        call_counts = {"virustotal": 0, "phishtank": 0, "urlhaus": 0, "webrisk": 0}

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "www.virustotal.com":
                call_counts["virustotal"] += 1
                await asyncio.sleep(0.35)  # Exceeds short test timeout 0.1s
                return httpx.Response(200, json={})
            if host == "urlhaus-api.abuse.ch":
                call_counts["urlhaus"] += 1
                return httpx.Response(200, json={"query_status": "no_results"})
            if host == "checkurl.phishtank.com":
                call_counts["phishtank"] += 1
                return httpx.Response(
                    200,
                    json={
                        "meta": {"status": "success"},
                        "results": {
                            "in_database": True,
                            "valid": False,
                            "verified": False,
                            "phish_id": 7216639,
                        },
                    },
                )
            if host == "webrisk.googleapis.com":
                call_counts["webrisk"] += 1
                return httpx.Response(200, json={})
            return httpx.Response(500)

        class RecordingRepo:
            def __init__(self):
                self.stored_providers = []

            async def get_cached_intel(self, cache_key: str):
                return None

            async def upsert_cached_intel(self, *, report, **kwargs):
                self.stored_providers.append((report.provider_name, report.status.value))
                return True

        settings = Settings(
            ENVIRONMENT="test",
            VIRUSTOTAL_API_KEY="vt_k",
            GOOGLE_WEB_RISK_API_KEY="wr_k",
            URLHAUS_API_KEY="uh_k",
            PHISHTANK_ALLOW_UNAUTHENTICATED=True,
            INTEL_TIMEOUT_SECONDS=0.1,
            INTEL_CONNECT_TIMEOUT_SECONDS=0.1,
            INTEL_MAX_RETRIES=0,
            PHISHTANK_INACTIVE_CACHE_TTL_SECONDS=900,
        )
        repo = RecordingRepo()
        cache = ThreatIntelCache(default_ttl_hours=2)
        agg = ThreatIntelAggregator(settings=settings, cache=cache, repository=repo)

        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            r1 = await agg.inspect_url("https://www.youtube.com/", client=client)
            r2 = await agg.inspect_url("https://www.youtube.com/", client=client)

        by_name_1 = {r.provider_name: r for r in r1}
        by_name_2 = {r.provider_name: r for r in r2}

        # Slow VirusTotal timed out without cancelling Google Web Risk, URLhaus, or PhishTank
        assert by_name_1["VirusTotal"].status == ProviderStatus.TIMEOUT
        assert by_name_1["URLhaus"].status == ProviderStatus.AVAILABLE_CLEAN
        assert by_name_1["Google Web Risk"].status == ProviderStatus.AVAILABLE_CLEAN

        # PhishTank inactive record preserves ERROR + UNKNOWN (never CLEAN) and hits L1 on 2nd call
        assert by_name_1["PhishTank"].error_category == "PHISHTANK_INACTIVE_RECORD"
        assert by_name_1["PhishTank"].source_verdict == IntelVerdict.UNKNOWN
        assert by_name_2["PhishTank"].from_cache is True
        assert by_name_2["PhishTank"].status == ProviderStatus.ERROR
        assert by_name_2["PhishTank"].source_verdict == IntelVerdict.UNKNOWN
        assert by_name_2["PhishTank"].error_category == "PHISHTANK_INACTIVE_RECORD"
        assert call_counts["phishtank"] == 1  # Avoided repeat network hit!

        # Inactive/timeout records were NEVER written to L2 DB
        stored_names = {p for p, _ in repo.stored_providers}
        assert "PhishTank" not in stored_names
        assert "VirusTotal" not in stored_names

        # Aggregate verdict never becomes CLEAN when inactive PhishTank record exists
        assert agg.aggregate_verdict(r2) == IntelVerdict.UNKNOWN

        # General is_cacheable_report remains strict False
        assert is_cacheable_report(by_name_1["PhishTank"]) is False
        assert is_inactive_unknown_record(by_name_1["PhishTank"]) is True


    def test_unconfigured_optional_providers_do_not_block_clean_verification(self):
        clf = URLClassifierService()
        # Google Web Risk & PhishTank intentionally UNCONFIGURED; 3 active feeds verify CLEAN
        intel = _FixedProvidersIntel(
            [
                ProviderReport(provider_name="VirusTotal", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="Google Web Risk", status=ProviderStatus.UNCONFIGURED, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
                ProviderReport(provider_name="URLhaus", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
                ProviderReport(provider_name="PhishTank", status=ProviderStatus.UNCONFIGURED, source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE),
                ProviderReport(provider_name="OpenPhish", status=ProviderStatus.AVAILABLE_CLEAN, source_verdict=IntelVerdict.CLEAN),
            ]
        )
        orchestrator = InspectionOrchestrator(classifier=clf, threat_intel=intel)
        resp = asyncio.run(orchestrator.scan_url(URLScanRequest(url="https://docs.python.org/")))
        assert resp.threat_intel_verdict == IntelVerdict.CLEAN
        assert resp.verdict == Verdict.NO_KNOWN_THREAT
        assert resp.risk_score == 0

    @pytest.mark.asyncio
    async def test_deadline_timeout_preserves_fast_provider_results(self):
        settings = Settings(
            ENVIRONMENT="test",
            VIRUSTOTAL_API_KEY="vt-dummy-key",
            GOOGLE_WEB_RISK_ENABLED=False,
            PHISHTANK_ENABLED=False,
            URLHAUS_API_KEY="uh-dummy-key",
            OPENPHISH_ENABLED=False,
            INTEL_MAX_RETRIES=0,
        )
        agg = ThreatIntelAggregator(settings=settings, cache=ThreatIntelCache())

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if "virustotal.com" in host:
                await asyncio.sleep(0.4)
                return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 0}}}})
            if "urlhaus-api.abuse.ch" in host:
                return httpx.Response(200, json={"query_status": "no_results"})
            raise AssertionError(f"Unexpected host: {host}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            reports = await agg.inspect_url("https://docs.python.org/", client=client, deadline_seconds=0.15)

        by_name = {r.provider_name: r for r in reports}
        assert by_name["URLhaus"].status == ProviderStatus.AVAILABLE_CLEAN
        assert by_name["VirusTotal"].status == ProviderStatus.TIMEOUT

