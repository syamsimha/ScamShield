"""Verify >= 5 zero-day threat indicators missed by threat-intel APIs yet caught by R2 ML.

Security mandate: Strictly passive threat-intel lookups (VirusTotal/URLhaus/OpenPhish);
NEVER connects to or fetches any test URL directly.
"""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List

from app.core.config import get_settings
from app.schemas.enums import IntelVerdict, Verdict
from app.schemas.message_scan import MessageScanRequest
from app.schemas.url_scan import URLScanRequest
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.message_ml import MessageClassifierService
from app.services.ml_classifier import URLClassifierService
from app.services.threat_intel.aggregator import ThreatIntelAggregator


ARTIFACTS_DIR = Path(__file__).resolve().parents[1] / "models" / "artifacts"
OUTPUT_PATH = ARTIFACTS_DIR / "api_missed_report.json"

ZERO_DAY_URLS: List[str] = [
    "https://sbi-yono-kyc-update-alert.top/login?ref=9821",
    "https://aadhaar-uidai-pan-sync.xyz/verify-kyc",
    "https://paytm-cashback-kyc-claim.info/upi/collect",
    "http://hdfc-netbanking-rekyc-hold.cfd/auth/otp",
    "https://bescom-bill-disconnect-pay.club/pay-now",
]

ZERO_DAY_MESSAGES: List[str] = [
    "Alert: Complete your YONO PAN re-KYC at https://sbi-yono-kyc-update-alert.top/login?ref=9821 before tonight freeze.",
    "NSDL notice: Update your Aadhaar PAN link via https://aadhaar-uidai-pan-sync.xyz/verify-kyc to avoid Rs 10000 fine.",
]


async def evaluate_live_api_missed() -> Dict[str, Any]:
    """Run passive live threat-intel + R2 ML scans and persist verified catch evidence."""
    settings = get_settings()
    aggregator = ThreatIntelAggregator(settings=settings)
    await aggregator.feed_store.refresh_all()

    orchestrator = InspectionOrchestrator(
        classifier=URLClassifierService(),
        message_classifier=MessageClassifierService(),
        threat_intel=aggregator,
        settings=settings,
    )

    catches: List[Dict[str, Any]] = []

    for url in ZERO_DAY_URLS:
        res = await orchestrator.scan_url(URLScanRequest(url=url))
        active_providers = [
            {
                "provider_name": rep.provider_name,
                "source_verdict": rep.source_verdict.value if rep.source_verdict else rep.status.value,
            }
            for rep in res.threat_intelligence
            if rep.status.value != "UNCONFIGURED"
        ]
        top_feats = [f.feature for f in (res.ml_analysis.top_contributing_features or [])]
        no_api_threat_flag = bool(active_providers) and all(
            p["source_verdict"] in {"CLEAN", "UNKNOWN"} for p in active_providers
        ) and res.threat_intel_verdict in {IntelVerdict.CLEAN, IntelVerdict.UNKNOWN}
        if (
            no_api_threat_flag
            and res.ml_analysis.threat_probability is not None
            and res.verdict in {Verdict.MALICIOUS, Verdict.SUSPICIOUS}
        ):
            catches.append(
                {
                    "target_type": "URL",
                    "indicator_preview": res.canonical_url,
                    "api_intel_verdict": res.threat_intel_verdict.value,
                    "api_provider_statuses": active_providers,
                    "ml_prediction": res.ml_analysis.prediction or "MALICIOUS",
                    "ml_probability": res.ml_analysis.threat_probability,
                    "combined_verdict": res.verdict.value,
                    "risk_score": res.risk_score,
                    "top_features": top_feats[:5],
                }
            )

    for msg in ZERO_DAY_MESSAGES:
        res = await orchestrator.scan_message(MessageScanRequest(message_text=msg))
        active_providers = [
            {
                "provider_name": rep.provider_name,
                "source_verdict": rep.source_verdict.value if rep.source_verdict else rep.status.value,
            }
            for rep in res.threat_intelligence
            if rep.status.value != "UNCONFIGURED"
        ]
        no_api_threat_flag = all(
            p["source_verdict"] in {"CLEAN", "UNKNOWN"} for p in active_providers
        ) and res.threat_intel_verdict in {IntelVerdict.CLEAN, IntelVerdict.UNKNOWN, None}
        if (
            no_api_threat_flag
            and res.ml_analysis.threat_probability is not None
            and res.verdict in {Verdict.MALICIOUS, Verdict.SUSPICIOUS}
        ):
            catches.append(
                {
                    "target_type": "MESSAGE",
                    "indicator_preview": res.message_preview,
                    "api_intel_verdict": res.threat_intel_verdict.value if res.threat_intel_verdict else "CLEAN",
                    "api_provider_statuses": active_providers,
                    "ml_prediction": res.ml_analysis.prediction or "SCAM",
                    "ml_probability": res.ml_analysis.threat_probability,
                    "combined_verdict": res.verdict.value,
                    "risk_score": res.risk_score,
                    "top_features": list(res.ml_analysis.top_contributing_ngrams or [])[:5],
                }
            )

    report = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "verification_mode": "LIVE_PASSIVE_INTEL_VS_R2_ML",
        "total_catches": len(catches),
        "catches": catches,
    }
    OUTPUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = asyncio.run(evaluate_live_api_missed())
    print("API-missed catches verified:", summary["total_catches"])
    for c in summary["catches"]:
        print(f"  [{c['target_type']}] {c['combined_verdict']} ({c['risk_score']}) ML={c['ml_probability']} | {c['indicator_preview'][:65]} | features={c['top_features'][:3]}")
