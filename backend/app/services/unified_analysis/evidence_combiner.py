"""Convert existing Phase 4-7 outputs into shared, explainable evidence."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from app.schemas.enums import EvidenceCategory, FindingSeverity, IntelVerdict, ProviderStatus
from app.schemas.evidence import ThreatFinding
from app.schemas.message_analysis import MessageAnalysisResult
from app.schemas.ml_analysis import MessageMLAnalysis, URLMLAnalysis
from app.schemas.threat_intelligence import ProviderReport
from app.services.scanners.ssrf_guard import SSRFCheckResult
from app.services.scanners.url_extractor import URLFeatures


@dataclass
class EvidenceBundle:
    findings: List[ThreatFinding] = field(default_factory=list)
    provider_reports: List[ProviderReport] = field(default_factory=list)
    evidence_status: Dict[str, str] = field(default_factory=dict)
    lexical_feature_count: int = 0
    ml_probability: Optional[float] = None
    ml_is_informational_only: bool = False
    message_ml_probability: Optional[float] = None
    message_ml_is_informational_only: bool = False
    message_score: Optional[int] = None
    has_complete_local_analysis: bool = False
    ssrf_blocked: bool = False
    has_extracted_urls: bool = False
    url_lexical_complete: bool = True
    url_ml_complete: bool = True
    has_url_pipeline_failures: bool = False


class EvidenceCombiner:
    """Normalize verified signals without inventing evidence for missing providers."""

    @staticmethod
    def combine(
        *,
        url_features: Optional[URLFeatures] = None,
        ssrf_result: Optional[SSRFCheckResult] = None,
        ml_analysis: Optional[URLMLAnalysis] = None,
        provider_reports: Optional[Sequence[ProviderReport]] = None,
        message_analysis: Optional[MessageAnalysisResult] = None,
        message_ml_analysis: Optional[MessageMLAnalysis] = None,
        additional_findings: Optional[Sequence[ThreatFinding]] = None,
        has_extracted_urls: bool = False,
        url_lexical_complete: bool = True,
        url_ml_complete: bool = True,
        has_url_pipeline_failures: bool = False,
        extracted_urls_status: Optional[str] = None,
        ssrf_blocked_override: bool = False,
    ) -> EvidenceBundle:
        bundle = EvidenceBundle()

        if ssrf_result is not None:
            bundle.evidence_status["ssrf"] = "BLOCKED" if not ssrf_result.is_safe else "AVAILABLE"
            if not ssrf_result.is_safe:
                bundle.ssrf_blocked = True
                bundle.findings.append(ThreatFinding(
                    category=EvidenceCategory.HEURISTIC,
                    rule_name=ssrf_result.matched_rule or "SSRF_REJECTED",
                    severity=FindingSeverity.CRITICAL,
                    title="URL target rejected by static SSRF guard",
                    description=ssrf_result.blocked_reason or "Static target validation rejected this URL.",
                    source="Static SSRF Guard",
                    confidence="HIGH",
                    is_confirmed=True,
                ))

        if url_features is not None:
            static_flags = (
                ("has_ip_address", bool(url_features.has_ip_address), FindingSeverity.HIGH, "IP address used as URL hostname"),
                ("is_punycode", bool(url_features.is_punycode), FindingSeverity.MEDIUM, "Internationalized or punycode hostname"),
                ("has_non_standard_port", bool(url_features.has_non_standard_port), FindingSeverity.MEDIUM, "Non-standard URL port"),
            )
            for rule_name, matched, severity, title in static_flags:
                if matched:
                    bundle.findings.append(ThreatFinding(
                        category=EvidenceCategory.HEURISTIC,
                        rule_name=rule_name.upper(),
                        severity=severity,
                        title=title,
                        description=f"The static URL feature extractor identified {title.lower()}.",
                        source="Static URL Feature Extractor",
                        confidence="MEDIUM",
                        raw_evidence={rule_name: True},
                    ))
            if url_features.suspicious_token_count:
                token_severity = (
                    FindingSeverity.HIGH
                    if url_features.suspicious_token_count >= 4
                    else (
                        FindingSeverity.MEDIUM
                        if url_features.suspicious_token_count >= 2
                        else FindingSeverity.LOW
                    )
                )
                bundle.findings.append(ThreatFinding(
                    category=EvidenceCategory.HEURISTIC,
                    rule_name="SUSPICIOUS_URL_TOKENS",
                    severity=token_severity,
                    title="Suspicious URL keyword patterns",
                    description="Static lexical analysis found suspicious keyword patterns in the URL.",
                    source="Static URL Feature Extractor",
                    confidence="MEDIUM" if url_features.suspicious_token_count >= 2 else "LOW",
                    raw_evidence={"suspicious_token_count": url_features.suspicious_token_count},
                ))
            bundle.lexical_feature_count = len(url_features.to_dict())
            bundle.evidence_status["url_features"] = "AVAILABLE"

        if ml_analysis is not None:
            metadata = ml_analysis.evaluation_metadata or {}
            status = str(metadata.get("status", "AVAILABLE" if ml_analysis.threat_probability is not None else "UNAVAILABLE"))
            is_untrained_baseline = (
                metadata.get("training_status") == "BLOCKED_PENDING_VERIFIED_DATASET"
                or metadata.get("provenance") == "HEURISTIC_BASELINE"
                or metadata.get("model_type") == "HEURISTIC_BASELINE"
            )
            bundle.evidence_status["url_ml"] = status
            bundle.ml_probability = ml_analysis.threat_probability
            bundle.ml_is_informational_only = is_untrained_baseline
            prediction = (ml_analysis.prediction or "").upper()
            if ml_analysis.threat_probability is not None and prediction not in {"", "BENIGN", "CLEAN"}:
                if is_untrained_baseline:
                    bundle.findings.append(ThreatFinding(
                        category=EvidenceCategory.ML,
                        rule_name="URL_HEURISTIC_BASELINE_" + prediction,
                        severity=FindingSeverity.INFO,
                        title="Informational heuristic baseline pattern note",
                        description=(
                            "The untrained heuristic URL baseline flagged lexical similarity; this signal is preserved "
                            "as informational evidence only and cannot establish a SUSPICIOUS or MALICIOUS verdict alone."
                        ),
                        source=ml_analysis.model_id or "URL heuristic baseline",
                        confidence="LOW",
                        raw_evidence={
                            "prediction": prediction,
                            "threat_probability": ml_analysis.threat_probability,
                            "provenance": metadata.get("provenance", "HEURISTIC_BASELINE"),
                            "training_status": metadata.get("training_status", "BLOCKED_PENDING_VERIFIED_DATASET"),
                        },
                    ))
                else:
                    bundle.findings.append(ThreatFinding(
                        category=EvidenceCategory.ML,
                        rule_name="URL_ML_" + prediction,
                        severity=FindingSeverity.HIGH if ml_analysis.threat_probability >= 0.85 else FindingSeverity.MEDIUM,
                        title="URL classifier flagged a risk pattern",
                        description="The URL lexical classifier produced a non-benign prediction; this is heuristic evidence, not a probability of fraud.",
                        source=ml_analysis.model_id or "URL lexical classifier",
                        confidence="MEDIUM",
                        raw_evidence={"prediction": prediction, "threat_probability": ml_analysis.threat_probability},
                    ))

        bundle.provider_reports = list(provider_reports or [])
        if provider_reports is not None:
            for report in bundle.provider_reports:
                bundle.evidence_status[f"intel:{report.provider_name}"] = report.status.value
                if report.status == ProviderStatus.AVAILABLE_FLAGGED:
                    is_suspicious_only = report.source_verdict == IntelVerdict.SUSPICIOUS
                    bundle.findings.append(ThreatFinding(
                        category=EvidenceCategory.INTEL,
                        rule_name="INTEL_" + "_".join(report.provider_name.upper().split()),
                        severity=FindingSeverity.HIGH if is_suspicious_only else FindingSeverity.CRITICAL,
                        title=(
                            "Threat intelligence provider reported suspicious indicators"
                            if is_suspicious_only
                            else "Threat intelligence provider reported a match"
                        ),
                        description=report.threat_details or "A configured threat intelligence provider reported a match.",
                        source=report.provider_name,
                        confidence="MEDIUM" if is_suspicious_only else "HIGH",
                        is_confirmed=not is_suspicious_only,
                        raw_evidence=report.raw_evidence,
                    ))

        if message_analysis is not None:
            bundle.evidence_status["message_nlp"] = message_analysis.status
            bundle.has_complete_local_analysis = message_analysis.status in {"ANALYZED", "NO_KNOWN_INDICATORS"}
            bundle.message_score = message_analysis.threat_score_estimate
            for indicator in message_analysis.indicators:
                bundle.findings.append(ThreatFinding(
                    category=EvidenceCategory.LINGUISTIC,
                    rule_name=indicator.rule_name,
                    severity=indicator.severity,
                    title=indicator.title,
                    description=indicator.description,
                    source="Multilingual Message NLP",
                    confidence="MEDIUM",
                    raw_evidence={"matched_phrases": indicator.matched_phrases},
                ))

        if message_ml_analysis is not None:
            msg_meta = message_ml_analysis.evaluation_metadata or {}
            msg_ml_status = str(
                msg_meta.get(
                    "status",
                    "INFERRED" if message_ml_analysis.threat_probability is not None else "UNAVAILABLE",
                )
            )
            msg_is_baseline = (
                msg_meta.get("training_status") == "BLOCKED_PENDING_VERIFIED_DATASET"
                or msg_meta.get("provenance") == "HEURISTIC_BASELINE"
                or msg_meta.get("model_type") == "HEURISTIC_BASELINE"
            )
            bundle.evidence_status["message_ml"] = msg_ml_status
            bundle.message_ml_probability = message_ml_analysis.threat_probability
            bundle.message_ml_is_informational_only = msg_is_baseline
            msg_pred = (message_ml_analysis.prediction or "").upper()
            if (
                message_ml_analysis.threat_probability is not None
                and msg_pred in {"SCAM", "SUSPICIOUS", "MALICIOUS", "PHISHING"}
                and not msg_is_baseline
            ):
                top_ngrams = list(message_ml_analysis.top_contributing_ngrams or [])
                bundle.findings.append(
                    ThreatFinding(
                        category=EvidenceCategory.ML,
                        rule_name="MESSAGE_ML_" + msg_pred,
                        severity=(
                            FindingSeverity.HIGH
                            if message_ml_analysis.threat_probability >= 0.70
                            else FindingSeverity.MEDIUM
                        ),
                        title="Message ML classifier flagged a scam pattern",
                        description=(
                            "Trained multilingual TF-IDF + LogisticRegression classifier detected "
                            "high-risk scam language indicators."
                        ),
                        source=message_ml_analysis.model_id or "Message ML classifier",
                        confidence="HIGH" if message_ml_analysis.threat_probability >= 0.85 else "MEDIUM",
                        raw_evidence={
                            "prediction": msg_pred,
                            "threat_probability": message_ml_analysis.threat_probability,
                            "top_ngrams": top_ngrams[:6],
                        },
                    )
                )

        if additional_findings:
            bundle.findings.extend(additional_findings)

        bundle.has_extracted_urls = bool(has_extracted_urls)
        bundle.url_lexical_complete = bool(url_lexical_complete)
        bundle.url_ml_complete = bool(url_ml_complete)
        bundle.has_url_pipeline_failures = bool(has_url_pipeline_failures)
        if ssrf_blocked_override:
            bundle.ssrf_blocked = True
        if extracted_urls_status is not None:
            bundle.evidence_status["extracted_urls"] = extracted_urls_status

        return bundle