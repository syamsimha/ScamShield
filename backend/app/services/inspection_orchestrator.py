"""Coordinate URL and message scan services into established API responses."""

import asyncio
import inspect
import logging
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from uuid import uuid4

from app.core.config import Settings, get_settings
from app.core.errors import SSRFRejectedException
from app.schemas.common import UserGuidance
from app.schemas.enums import ConfidenceLevel, EvidenceCategory, FindingSeverity, IntelVerdict, ProviderStatus, TargetType, Verdict
from app.schemas.evidence import ThreatFinding
from app.schemas.message_scan import ExtractedURLReport, MessageScanRequest, MessageScanResponse
from app.schemas.ml_analysis import MessageMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.schemas.url_scan import (
    URLBatchScanItem,
    URLBatchScanRequest,
    URLBatchScanResponse,
    URLScanRequest,
    URLScanResponse,
)
from app.services.message_nlp.analyzer import MessageAnalyzer
from app.services.message_nlp.normalizer import MessageNormalizer
from app.services.message_ml import MessageClassifierService, get_message_classifier
from app.services.ml_classifier import URLClassifierService, get_url_classifier
from app.services.scanners.ssrf_guard import SSRFGuard
from app.services.scanners.url_extractor import URLFeatureExtractor
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.threat_intel.privacy import sanitize_url_for_threat_intel
from app.services.unified_analysis.evidence_combiner import EvidenceCombiner
from app.services.unified_analysis.risk_engine import RiskEngine
from app.services.url_normalizer import URLNormalizationError, URLNormalizer

logger = logging.getLogger(__name__)

ENGLISH_GUIDANCE = (
    "Do not share passwords, one-time codes, payment PINs, or financial details. "
    "Verify requests through an official channel."
)
TELUGU_GUIDANCE = "పాస్‌వర్డ్‌లు, OTPలు లేదా చెల్లింపు PINలను పంచుకోవద్దు. అధికారిక మార్గం ద్వారా అభ్యర్థనను ధృవీకరించండి."


def _safe_url_for_response(value: str) -> str:
    """Remove URL userinfo and redact sensitive query values for response display."""
    return sanitize_url_for_threat_intel(value).sanitized_url


def _build_safe_message_preview(raw_text: str, raw_candidates: List[str], fallback_preview: str) -> str:
    """Sanitize any extracted URLs inside message preview before PII masking and truncation."""
    if not raw_candidates:
        return fallback_preview
    normalized_text = MessageNormalizer.normalize(raw_text).normalized_text
    sanitized_text = normalized_text
    for candidate in raw_candidates:
        prepared = _prepare_candidate_url(candidate)
        sanitized = sanitize_url_for_threat_intel(prepared)
        if sanitized.was_sanitized:
            replacement = sanitized.sanitized_url
            if "://" not in candidate and replacement.startswith("http://"):
                replacement = replacement[len("http://"):]
            sanitized_text = sanitized_text.replace(candidate, replacement)
    return MessageNormalizer.create_safe_preview(sanitized_text)


def _prepare_candidate_url(raw_candidate: str) -> str:
    """Attach default http scheme to schemeless URLs without altering full URLs."""
    trimmed = raw_candidate.strip()
    if "://" in trimmed:
        return trimmed
    return f"http://{trimmed}"


def _annotate_url_finding(finding: ThreatFinding, safe_url: str, domain: Optional[str]) -> ThreatFinding:
    """Attach privacy-safe extracted URL context to a finding merged into a message report."""
    evidence = dict(finding.raw_evidence or {})
    evidence.setdefault("extracted_url", safe_url)
    label = domain or safe_url
    return finding.model_copy(
        update={
            "title": f"{finding.title} ({label})",
            "raw_evidence": evidence,
        }
    )


def _summarize_extracted_url_stage(reports: List[ExtractedURLReport]) -> str:
    """Derive concise component status string for extracted URL inspection."""
    if not reports:
        return "NO_URLS"
    statuses = {report.status for report in reports}
    if "SKIPPED_LIMIT" in statuses or "MALFORMED" in statuses or "ERROR" in statuses:
        return "PARTIAL"
    if "BLOCKED_SSRF" in statuses:
        return "BLOCKED_SSRF"
    for report in reports:
        for provider_report in report.threat_intelligence:
            if provider_report.status in {
                ProviderStatus.TIMEOUT,
                ProviderStatus.ERROR,
                ProviderStatus.UNCONFIGURED,
            }:
                return "PARTIAL"
            if provider_report.source_verdict in {
                IntelVerdict.UNKNOWN,
                IntelVerdict.PROVIDER_UNAVAILABLE,
            }:
                return "PARTIAL"
    return "ANALYZED"


class InspectionOrchestrator:
    """Run the existing passive scanners and apply Phase 8 evidence scoring."""

    def __init__(
        self,
        classifier: Optional[URLClassifierService] = None,
        threat_intel: Optional[ThreatIntelAggregator] = None,
        settings: Optional[Settings] = None,
        repository: Optional[object] = None,
        message_classifier: Optional[MessageClassifierService] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.classifier = classifier or get_url_classifier()
        self.message_classifier = message_classifier or get_message_classifier()
        self.threat_intel = threat_intel or ThreatIntelAggregator(settings=self.settings)
        if threat_intel is None and repository is not None and hasattr(self.threat_intel, "set_repository"):
            self.threat_intel.set_repository(repository)

    def _predict_url_ml(self, features, canonical_url: Optional[str] = None):
        """Invoke classifier.predict_from_features, passing canonical_url when supported."""
        predict_fn = self.classifier.predict_from_features
        try:
            supports_canonical = "canonical_url" in inspect.signature(predict_fn).parameters
        except (TypeError, ValueError):
            supports_canonical = False
        if supports_canonical:
            return predict_fn(features, canonical_url=canonical_url)
        return predict_fn(features)

    async def _inspect_intel_fast(self, safe_url: str, deadline_seconds: float) -> List[ProviderReport]:
        """Invoke threat_intel.inspect_url with interactive deadline when supported."""
        inspect_fn = self.threat_intel.inspect_url
        try:
            supports_deadline = "deadline_seconds" in inspect.signature(inspect_fn).parameters
        except (TypeError, ValueError):
            supports_deadline = False
        if supports_deadline:
            return await inspect_fn(safe_url, deadline_seconds=deadline_seconds)
        return await inspect_fn(safe_url)

    async def scan_url(self, request: URLScanRequest) -> URLScanResponse:
        started = time.perf_counter()
        normalized = URLNormalizer.normalize(request.url, raise_on_error=True)
        if not normalized.is_valid or normalized.components is None or normalized.canonical_url is None:
            raise URLNormalizationError("URL normalization failed.")

        ssrf_result = SSRFGuard.validate_target(normalized)
        features = URLFeatureExtractor.extract(normalized)
        ml_analysis = self._predict_url_ml(features, normalized.canonical_url)
        sanitized_target = sanitize_url_for_threat_intel(normalized.canonical_url)
        safe_url = sanitized_target.sanitized_url

        intel_budget = min(
            self.settings.TOTAL_SCAN_TIMEOUT_SECONDS,
            self.settings.FAST_SCAN_INTEL_DEADLINE_SECONDS,
        )
        try:
            reports = await asyncio.wait_for(
                self._inspect_intel_fast(safe_url, intel_budget),
                timeout=min(self.settings.TOTAL_SCAN_TIMEOUT_SECONDS, intel_budget + 1.2),
            )
        except (asyncio.TimeoutError, TimeoutError):
            reports = [ProviderReport(
                provider_name="Threat intelligence aggregation",
                status=ProviderStatus.TIMEOUT,
                error_category="AGGREGATOR_TIMEOUT",
            )]
        except Exception as exc:
            logger.warning("URL threat intelligence failed: %s", type(exc).__name__)
            reports = [ProviderReport(
                provider_name="Threat intelligence aggregation",
                status=ProviderStatus.ERROR,
                error_category=f"AGGREGATOR_ERROR_{type(exc).__name__.upper()}",
            )]

        if sanitized_target.was_sanitized:
            reports = [
                r.model_copy(update={"sanitized_lookup": True})
                for r in reports
            ]

        evidence = EvidenceCombiner.combine(
            url_features=features,
            ssrf_result=ssrf_result,
            ml_analysis=ml_analysis,
            provider_reports=reports,
        )
        risk = RiskEngine.score(evidence, TargetType.URL)
        return URLScanResponse(
            scan_id=str(uuid4()),
            scanned_at=datetime.now(timezone.utc).isoformat(),
            target_url=safe_url,
            canonical_url=safe_url,
            target_domain=normalized.components.ascii_hostname,
            verdict=risk.verdict,
            risk_score=risk.risk_score,
            confidence_level=risk.confidence_level,
            threat_intelligence=risk.provider_reports,
            threat_intel_verdict=risk.threat_intel_verdict,
            intel_lookup_sanitized=sanitized_target.was_sanitized,
            intel_sanitization_note=sanitized_target.disclosure_note,
            reasoning_summary=risk.reasoning_summary,
            evidence_status=risk.evidence_status,
            findings=risk.findings,
            ml_analysis=ml_analysis,
            execution_time_ms=max(0, int((time.perf_counter() - started) * 1000)),
        )

    async def _inspect_single_extracted_url(
        self,
        raw_candidate: str,
    ) -> Tuple[Optional[str], ExtractedURLReport, bool, bool, bool]:
        """Normalize, SSRF-check, extract features, classify, and query intel for one URL."""
        prepared = _prepare_candidate_url(raw_candidate)
        pre_sanitized = sanitize_url_for_threat_intel(prepared)
        safe_display = pre_sanitized.sanitized_url

        try:
            normalized = URLNormalizer.normalize(prepared, raise_on_error=True)
            if not normalized.is_valid or normalized.components is None or normalized.canonical_url is None:
                raise URLNormalizationError("URL normalization failed.")
        except (URLNormalizationError, Exception):
            malformed_report = ExtractedURLReport(
                original_url=safe_display,
                status="MALFORMED",
                error_reason="Extracted URL syntax or domain is malformed and could not be verified.",
            )
            return None, malformed_report, pre_sanitized.was_sanitized, False, False

        sanitized_target = sanitize_url_for_threat_intel(normalized.canonical_url)
        safe_url = sanitized_target.sanitized_url
        was_sanitized = pre_sanitized.was_sanitized or sanitized_target.was_sanitized
        sanitization_note = sanitized_target.disclosure_note or pre_sanitized.disclosure_note
        domain = normalized.components.ascii_hostname

        try:
            ssrf_result = SSRFGuard.validate_target(normalized)
        except SSRFRejectedException as exc:
            ssrf_finding = ThreatFinding(
                category=EvidenceCategory.HEURISTIC,
                rule_name="EXTRACTED_URL_SSRF_REJECTED",
                severity=FindingSeverity.CRITICAL,
                title=f"Extracted URL targets prohibited private/internal network ({domain})",
                description=exc.message,
                source="Static SSRF Guard",
                confidence="HIGH",
                is_confirmed=True,
                raw_evidence={"extracted_url": safe_url, "target_domain": domain},
            )
            blocked_report = ExtractedURLReport(
                original_url=safe_display,
                canonical_url=safe_url,
                target_domain=domain,
                status="BLOCKED_SSRF",
                verdict=Verdict.MALICIOUS,
                risk_score=100,
                intel_lookup_sanitized=was_sanitized,
                intel_sanitization_note=sanitization_note,
                findings=[ssrf_finding],
                error_reason=exc.message,
            )
            return safe_url, blocked_report, was_sanitized, True, True

        try:
            features = URLFeatureExtractor.extract(normalized)
            ml_analysis = self._predict_url_ml(features, safe_url)

            intel_budget = min(
                self.settings.TOTAL_SCAN_TIMEOUT_SECONDS,
                self.settings.FAST_SCAN_INTEL_DEADLINE_SECONDS,
            )
            try:
                reports = await asyncio.wait_for(
                    self._inspect_intel_fast(safe_url, intel_budget),
                    timeout=min(self.settings.TOTAL_SCAN_TIMEOUT_SECONDS, intel_budget + 1.2),
                )
            except (asyncio.TimeoutError, TimeoutError):
                reports = [
                    ProviderReport(
                        provider_name="Threat intelligence aggregation",
                        status=ProviderStatus.TIMEOUT,
                        source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                        error_category="AGGREGATOR_TIMEOUT",
                    )
                ]
            except Exception as exc:
                logger.warning("Extracted URL threat intelligence failed: %s", type(exc).__name__)
                reports = [
                    ProviderReport(
                        provider_name="Threat intelligence aggregation",
                        status=ProviderStatus.ERROR,
                        source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                        error_category=f"AGGREGATOR_ERROR_{type(exc).__name__.upper()}",
                    )
                ]

            annotated_reports = [
                report.model_copy(
                    update={
                        "sanitized_lookup": bool(report.sanitized_lookup or was_sanitized),
                        "raw_evidence": {**(report.raw_evidence or {}), "target_url": safe_url},
                    }
                )
                for report in reports
            ]

            url_evidence = EvidenceCombiner.combine(
                url_features=features,
                ssrf_result=ssrf_result,
                ml_analysis=ml_analysis,
                provider_reports=annotated_reports,
            )
            url_risk = RiskEngine.score(url_evidence, TargetType.URL)
            ml_status = (ml_analysis.evaluation_metadata or {}).get("status")
            is_ml_complete = str(ml_status) == "INFERRED"

            report = ExtractedURLReport(
                original_url=safe_display,
                canonical_url=safe_url,
                target_domain=domain,
                status="ANALYZED",
                verdict=url_risk.verdict,
                risk_score=url_risk.risk_score,
                threat_intel_verdict=url_risk.threat_intel_verdict,
                intel_lookup_sanitized=was_sanitized,
                intel_sanitization_note=sanitization_note,
                threat_intelligence=url_risk.provider_reports,
                findings=[_annotate_url_finding(f, safe_url, domain) for f in url_risk.findings],
                ml_analysis=ml_analysis,
            )
            return safe_url, report, was_sanitized, True, is_ml_complete
        except Exception as exc:
            logger.warning("Extracted URL inspection failed cleanly: %s", type(exc).__name__)
            error_report = ExtractedURLReport(
                original_url=safe_display,
                canonical_url=safe_url,
                target_domain=domain,
                status="ERROR",
                intel_lookup_sanitized=was_sanitized,
                intel_sanitization_note=sanitization_note,
                error_reason=f"URL inspection failed ({type(exc).__name__}).",
            )
            return safe_url, error_report, was_sanitized, False, False

    async def scan_message(self, request: MessageScanRequest) -> MessageScanResponse:
        started = time.perf_counter()
        message_analysis = MessageAnalyzer.analyze(request.message_text)

        raw_candidates = list(message_analysis.features.extracted_urls)
        max_urls = self.settings.MAX_MESSAGE_EXTRACTED_URLS
        seen_keys: set[str] = set()
        extracted_urls: List[str] = []
        extracted_url_reports: List[ExtractedURLReport] = []
        all_provider_reports: List[ProviderReport] = []
        url_findings: List[ThreatFinding] = []
        processed_count = 0
        any_sanitized = False
        sanitization_notes: List[str] = []
        ssrf_blocked_any = False
        lexical_complete = True
        ml_complete = True
        pipeline_failures = False

        inspect_candidates: List[str] = []
        skipped_entries: List[Tuple[str, ExtractedURLReport, bool, Optional[str]]] = []
        slot_order: List[Tuple[str, int]] = []

        for raw_candidate in raw_candidates:
            prepared = _prepare_candidate_url(raw_candidate)
            pre_sanitized = sanitize_url_for_threat_intel(prepared)
            dedup_key = pre_sanitized.sanitized_url

            # Attempt lightweight canonical key for deduplication across case/default-port variants
            try:
                norm_preview = URLNormalizer.normalize(prepared, raise_on_error=True)
                if norm_preview.is_valid and norm_preview.canonical_url:
                    dedup_key = sanitize_url_for_threat_intel(norm_preview.canonical_url).sanitized_url
            except Exception:
                pass

            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            if len(inspect_candidates) >= max_urls:
                skipped_report = ExtractedURLReport(
                    original_url=pre_sanitized.sanitized_url,
                    canonical_url=dedup_key if dedup_key != pre_sanitized.sanitized_url else None,
                    status="SKIPPED_LIMIT",
                    intel_lookup_sanitized=pre_sanitized.was_sanitized,
                    intel_sanitization_note=pre_sanitized.disclosure_note,
                    error_reason=f"Skipped: message exceeded limit of {max_urls} unique extracted URLs.",
                )
                slot_order.append(("skipped", len(skipped_entries)))
                skipped_entries.append((
                    dedup_key,
                    skipped_report,
                    pre_sanitized.was_sanitized,
                    pre_sanitized.disclosure_note,
                ))
                continue

            slot_order.append(("inspect", len(inspect_candidates)))
            inspect_candidates.append(raw_candidate)

        inspected_results: List[Tuple[Optional[str], ExtractedURLReport, bool, bool, bool]] = []
        if inspect_candidates:
            inspected_results = list(
                await asyncio.gather(
                    *(self._inspect_single_extracted_url(candidate) for candidate in inspect_candidates)
                )
            )

        for kind, idx in slot_order:
            if kind == "skipped":
                skipped_url, report, was_san, note = skipped_entries[idx]
                extracted_urls.append(skipped_url)
                extracted_url_reports.append(report)
                pipeline_failures = True
                if was_san:
                    any_sanitized = True
                    if note:
                        sanitization_notes.append(note)
                continue

            safe_url, report, was_sanitized, lex_ok, ml_ok = inspected_results[idx]
            extracted_urls.append(safe_url or report.original_url)
            extracted_url_reports.append(report)

            if was_sanitized:
                any_sanitized = True
                if report.intel_sanitization_note:
                    sanitization_notes.append(report.intel_sanitization_note)
            if report.status == "BLOCKED_SSRF":
                ssrf_blocked_any = True
            if report.status in {"MALFORMED", "ERROR", "SKIPPED_LIMIT"}:
                pipeline_failures = True
            if not lex_ok:
                lexical_complete = False
            if not ml_ok:
                ml_complete = False

            url_findings.extend(report.findings)
            all_provider_reports.extend(report.threat_intelligence)

        has_urls = bool(extracted_url_reports)
        url_stage_status = _summarize_extracted_url_stage(extracted_url_reports) if has_urls else None
        normalized_msg_text = MessageNormalizer.normalize(request.message_text).normalized_text
        message_ml_analysis = self.message_classifier.predict_message(normalized_msg_text)

        evidence = EvidenceCombiner.combine(
            message_analysis=message_analysis,
            message_ml_analysis=message_ml_analysis,
            provider_reports=all_provider_reports if all_provider_reports else None,
            additional_findings=url_findings,
            has_extracted_urls=has_urls,
            url_lexical_complete=lexical_complete,
            url_ml_complete=ml_complete,
            has_url_pipeline_failures=pipeline_failures,
            extracted_urls_status=url_stage_status,
            ssrf_blocked_override=ssrf_blocked_any,
        )
        risk = RiskEngine.score(evidence, TargetType.MESSAGE)

        sanitization_note = sanitization_notes[0] if sanitization_notes else None
        safe_preview = _build_safe_message_preview(
            request.message_text,
            raw_candidates,
            message_analysis.message_preview,
        )

        return MessageScanResponse(
            scan_id=str(uuid4()),
            scanned_at=datetime.now(timezone.utc).isoformat(),
            message_preview=safe_preview,
            detected_language=message_analysis.script_assessment.detected_language.value,
            extracted_urls=extracted_urls,
            extracted_url_reports=extracted_url_reports,
            threat_intelligence=risk.provider_reports,
            threat_intel_verdict=risk.threat_intel_verdict,
            intel_lookup_sanitized=any_sanitized,
            intel_sanitization_note=sanitization_note,
            reasoning_summary=risk.reasoning_summary,
            evidence_status=risk.evidence_status,
            verdict=risk.verdict,
            risk_score=risk.risk_score,
            confidence_level=risk.confidence_level,
            findings=risk.findings,
            ml_analysis=message_ml_analysis,
            user_guidance=UserGuidance(english=ENGLISH_GUIDANCE, telugu=TELUGU_GUIDANCE),
            execution_time_ms=max(0, int((time.perf_counter() - started) * 1000)),
        )

    async def scan_url_batch(self, request: URLBatchScanRequest) -> URLBatchScanResponse:
        """Passively scan up to MAX_BATCH_EXTENSION_URLS unique page links concurrently under <3s budget."""
        started = time.perf_counter()
        max_urls = self.settings.MAX_BATCH_EXTENSION_URLS
        seen_keys: set[str] = set()
        candidates: List[str] = []

        for raw_url in request.urls:
            sanitized = sanitize_url_for_threat_intel(_prepare_candidate_url(raw_url)).sanitized_url
            key = sanitized
            try:
                norm = URLNormalizer.normalize(_prepare_candidate_url(raw_url), raise_on_error=True)
                if norm.is_valid and norm.canonical_url:
                    key = sanitize_url_for_threat_intel(norm.canonical_url).sanitized_url
            except Exception:
                pass
            if key in seen_keys:
                continue
            seen_keys.add(key)
            candidates.append(raw_url)
            if len(candidates) >= max_urls:
                break

        inspected = await asyncio.gather(
            *(self._inspect_single_extracted_url(url) for url in candidates)
        )

        results: List[URLBatchScanItem] = []
        malicious_count = 0
        suspicious_count = 0
        safe_count = 0
        unverified_count = 0
        blocked_count = 0

        for safe_url, report, _was_san, _lex_ok, _ml_ok in inspected:
            item_status = (
                report.status
                if report.status in {"ANALYZED", "BLOCKED_SSRF", "MALFORMED", "ERROR"}
                else "ERROR"
            )
            if report.status == "BLOCKED_SSRF":
                blocked_count += 1
            if report.verdict == Verdict.MALICIOUS:
                malicious_count += 1
            elif report.verdict == Verdict.SUSPICIOUS:
                suspicious_count += 1
            elif report.verdict == Verdict.NO_KNOWN_THREAT:
                safe_count += 1
            else:
                unverified_count += 1

            summary_parts = [f.title for f in report.findings[:3] if f.severity.value != "INFO"]
            if summary_parts:
                reason = "; ".join(summary_parts)
            elif report.error_reason:
                reason = report.error_reason
            elif report.verdict == Verdict.NO_KNOWN_THREAT:
                reason = "No threats detected by participating feeds."
            else:
                reason = "Evidence incomplete; verification could not confirm safety."

            results.append(
                URLBatchScanItem(
                    url=safe_url or report.original_url,
                    canonical_url=report.canonical_url,
                    target_domain=report.target_domain,
                    status=item_status,  # type: ignore[arg-type]
                    verdict=report.verdict,
                    risk_score=report.risk_score,
                    confidence_level=ConfidenceLevel.PROVISIONAL
                    if report.verdict in {None, Verdict.UNVERIFIED}
                    else ConfidenceLevel.HIGH,
                    threat_intel_verdict=report.threat_intel_verdict,
                    reasoning_summary=reason,
                    findings=report.findings,
                    error_reason=report.error_reason,
                )
            )

        safe_page_url = _safe_url_for_response(request.page_url) if request.page_url else None
        return URLBatchScanResponse(
            scan_id=str(uuid4()),
            scanned_at=datetime.now(timezone.utc).isoformat(),
            page_url=safe_page_url,
            total_links=len(results),
            malicious_count=malicious_count,
            suspicious_count=suspicious_count,
            safe_count=safe_count,
            unverified_count=unverified_count,
            blocked_count=blocked_count,
            results=results,
            execution_time_ms=max(0, int((time.perf_counter() - started) * 1000)),
        )


async def scan_url(request: URLScanRequest) -> URLScanResponse:
    return await InspectionOrchestrator().scan_url(request)


async def scan_message(request: MessageScanRequest) -> MessageScanResponse:
    return await InspectionOrchestrator().scan_message(request)