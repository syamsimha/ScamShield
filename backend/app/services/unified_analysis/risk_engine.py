"""Deterministic risk scoring over separated ML, lexical, heuristic, and threat-intel evidence."""

from typing import List, Optional, Sequence

from app.schemas.analyze import AnalyzeResponse, RiskBand
from app.schemas.enums import ConfidenceLevel, IntelVerdict, ProviderStatus, TargetType, Verdict
from app.schemas.evidence import ThreatFinding
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.unified_analysis.evidence_combiner import EvidenceBundle


class RiskEngine:
    """Assign a heuristic score and evidence-qualified verdict, preserving component separation."""

    SEVERITY_POINTS = {"INFO": 0, "LOW": 12, "MEDIUM": 25, "HIGH": 40, "CRITICAL": 60}
    FAILURE_STATUSES = {"TIMEOUT", "ERROR", "UNCONFIGURED", "UNAVAILABLE", "EXTRACTION_FAILURE"}

    @staticmethod
    def classify_risk_band(score: Optional[int]) -> Optional[RiskBand]:
        """Map an integer risk score to its categorical RiskBand, or None if unverified."""
        if score is None:
            return None
        if score >= 75:
            return RiskBand.CRITICAL
        if score >= 50:
            return RiskBand.HIGH
        if score >= 25:
            return RiskBand.MODERATE
        return RiskBand.LOW

    @staticmethod
    def describe_participation(
        bundle: EvidenceBundle,
        target_type: TargetType,
        threat_intel_verdict: Optional[IntelVerdict] = None,
    ) -> str:
        """Build a concise explanation of which detection components participated or were unavailable."""
        active_parts: List[str] = []
        unavailable_parts: List[str] = []

        if target_type == TargetType.MESSAGE:
            nlp_status = bundle.evidence_status.get("message_nlp")
            if nlp_status in {"ANALYZED", "NO_KNOWN_INDICATORS"}:
                active_parts.append(f"Multilingual NLP ({nlp_status})")
            elif nlp_status:
                unavailable_parts.append(f"Multilingual NLP ({nlp_status})")

            msg_ml_status = bundle.evidence_status.get("message_ml")
            if msg_ml_status == "INFERRED":
                active_parts.append("Message ML classifier (INFERRED)")
            elif msg_ml_status:
                unavailable_parts.append(f"Message ML classifier ({msg_ml_status})")

            if bundle.has_extracted_urls:
                url_stage_status = bundle.evidence_status.get("extracted_urls", "ANALYZED")
                if url_stage_status == "ANALYZED":
                    active_parts.append("Extracted URL inspection (ANALYZED)")
                else:
                    unavailable_parts.append(f"Extracted URL inspection ({url_stage_status})")

                if bundle.ssrf_blocked:
                    active_parts.append("Static SSRF Guard (BLOCKED)")
                if bundle.provider_reports:
                    active_intel = sorted({
                        r.provider_name
                        for r in bundle.provider_reports
                        if r.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                    })
                    inactive_intel = sorted({
                        f"{r.provider_name} ({r.error_category or r.status.value})"
                        for r in bundle.provider_reports
                        if r.status not in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                    })
                    if active_intel:
                        verdict_label = threat_intel_verdict.value if threat_intel_verdict else "EVALUATED"
                        active_parts.append(
                            f"Threat Intelligence [{verdict_label}] ({', '.join(active_intel)})"
                        )
                    if inactive_intel:
                        unavailable_parts.append(f"Threat feeds incomplete: {', '.join(inactive_intel)}")
        else:
            if bundle.evidence_status.get("url_features") == "AVAILABLE":
                active_parts.append("URL lexical analysis")
            elif "url_features" in bundle.evidence_status:
                unavailable_parts.append(f"URL lexical analysis ({bundle.evidence_status['url_features']})")

            ml_status = bundle.evidence_status.get("url_ml")
            if ml_status == "INFERRED":
                active_parts.append("ML classifier (INFERRED)")
            elif ml_status:
                unavailable_parts.append(f"ML classifier ({ml_status})")

            if bundle.ssrf_blocked:
                active_parts.append("Static SSRF Guard (BLOCKED)")
            elif bundle.provider_reports:
                active_intel = [
                    r.provider_name
                    for r in bundle.provider_reports
                    if r.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                ]
                inactive_intel = [
                    f"{r.provider_name} ({r.error_category or r.status.value})"
                    for r in bundle.provider_reports
                    if r.status not in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                ]
                if active_intel:
                    verdict_label = threat_intel_verdict.value if threat_intel_verdict else "EVALUATED"
                    active_parts.append(
                        f"Threat Intelligence [{verdict_label}] ({', '.join(active_intel)})"
                    )
                if inactive_intel:
                    unavailable_parts.append(f"Threat feeds incomplete: {', '.join(inactive_intel)}")
            elif "threat_intel" in bundle.evidence_status:
                unavailable_parts.append(f"Threat Intelligence ({bundle.evidence_status['threat_intel']})")

        clauses: List[str] = []
        if active_parts:
            clauses.append(f"Participated: {'; '.join(active_parts)}.")
        if unavailable_parts:
            clauses.append(f"Unavailable or incomplete: {'; '.join(unavailable_parts)}.")
        return " ".join(clauses)

    @staticmethod
    def summarize_findings(
        findings: Sequence[ThreatFinding],
        score: Optional[int],
        participation_note: Optional[str] = None,
    ) -> str:
        """Build a concise, non-deceptive reasoning summary from findings, score, and participation."""
        if findings:
            base = "Risk assessment is based on: " + "; ".join(
                finding.title for finding in findings[:4]
            ) + "."
        elif score == 0:
            base = "No known risk indicators were detected by the available analysis. This is not a guarantee of safety."
        else:
            base = "Evidence was incomplete; a clean assessment cannot be made."
        if participation_note:
            return f"{base} {participation_note}"
        return base

    @classmethod
    def score(cls, bundle: EvidenceBundle, target_type: TargetType) -> AnalyzeResponse:
        candidate_scores = [
            cls.SEVERITY_POINTS.get(finding.severity.value, 0)
            for finding in bundle.findings
        ]
        if bundle.ssrf_blocked:
            candidate_scores.append(100)
        if any(f.category.value == "INTEL" and f.is_confirmed for f in bundle.findings):
            candidate_scores.append(95)
        if bundle.message_score is not None and bundle.message_score > 0:
            candidate_scores.append(min(100, bundle.message_score))
        if (
            not bundle.ml_is_informational_only
            and bundle.ml_probability is not None
            and any(finding.category.value == "ML" and not finding.rule_name.startswith("MESSAGE_ML_") for finding in bundle.findings)
        ):
            candidate_scores.append(round(bundle.ml_probability * 70))
        if (
            not bundle.message_ml_is_informational_only
            and bundle.message_ml_probability is not None
            and any(finding.rule_name.startswith("MESSAGE_ML_") for finding in bundle.findings)
        ):
            candidate_scores.append(round(bundle.message_ml_probability * 70))

        threat_intel_verdict: Optional[IntelVerdict] = None
        if target_type == TargetType.URL or (target_type == TargetType.MESSAGE and bundle.provider_reports):
            threat_intel_verdict = ThreatIntelAggregator.aggregate_verdict(bundle.provider_reports)

        provider_statuses = [
            status
            for key, status in bundle.evidence_status.items()
            if key.startswith("intel:") and status != ProviderStatus.UNCONFIGURED.value
        ]
        active_provider_statuses = [status for status in provider_statuses if status != "UNCONFIGURED"]
        complete_url_evidence = (
            bundle.lexical_feature_count == 32
            and bundle.evidence_status.get("url_ml") == "INFERRED"
            and threat_intel_verdict == IntelVerdict.CLEAN
            and len(active_provider_statuses) >= 2
            and all(status in {"AVAILABLE_CLEAN", "AVAILABLE_FLAGGED"} for status in active_provider_statuses)
        )
        if target_type == TargetType.MESSAGE:
            if not bundle.has_extracted_urls:
                complete_evidence = bundle.has_complete_local_analysis
            else:
                operational_reports = [
                    report
                    for report in bundle.provider_reports
                    if report.status != ProviderStatus.UNCONFIGURED
                ]
                if not bundle.provider_reports:
                    inspected_intel_complete = True
                else:
                    inspected_intel_complete = (
                        threat_intel_verdict == IntelVerdict.CLEAN
                        and len(operational_reports) >= 2
                        and all(
                            report.status
                            in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                            for report in operational_reports
                        )
                    )
                complete_evidence = (
                    bundle.has_complete_local_analysis
                    and not bundle.has_url_pipeline_failures
                    and bundle.url_lexical_complete
                    and bundle.url_ml_complete
                    and (bool(operational_reports) or bundle.ssrf_blocked)
                    and inspected_intel_complete
                )
        else:
            complete_evidence = complete_url_evidence

        if candidate_scores:
            score = min(100, max(candidate_scores))
        elif complete_evidence:
            score = 0
        else:
            score = None

        risk_band = cls.classify_risk_band(score)
        if score is None:
            verdict = Verdict.UNVERIFIED
        elif score >= 75:
            verdict = Verdict.MALICIOUS
        elif score >= 50:
            verdict = Verdict.SUSPICIOUS
        elif score >= 25:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.NO_KNOWN_THREAT

        failures = any(
            status in cls.FAILURE_STATUSES
            for key, status in bundle.evidence_status.items()
            if not (key.startswith("intel:") and status == ProviderStatus.UNCONFIGURED.value)
        )
        if bundle.has_url_pipeline_failures:
            failures = True
        if threat_intel_verdict in {IntelVerdict.UNKNOWN, IntelVerdict.PROVIDER_UNAVAILABLE}:
            failures = True
        if not complete_evidence and score is not None and score < 25:
            score = None
            risk_band = None
            verdict = Verdict.UNVERIFIED
        if score is None or failures:
            confidence = ConfidenceLevel.PROVISIONAL
        elif len(bundle.evidence_status) > 1:
            confidence = ConfidenceLevel.HIGH
        else:
            confidence = ConfidenceLevel.MEDIUM

        participation_note = cls.describe_participation(bundle, target_type, threat_intel_verdict)
        summary = cls.summarize_findings(bundle.findings, score, participation_note=participation_note)

        return AnalyzeResponse(
            target_type=target_type,
            risk_score=score,
            risk_band=risk_band,
            verdict=verdict,
            confidence_level=confidence,
            threat_intel_verdict=threat_intel_verdict,
            findings=bundle.findings,
            provider_reports=bundle.provider_reports,
            evidence_status=bundle.evidence_status,
            reasoning_summary=summary,
        )
