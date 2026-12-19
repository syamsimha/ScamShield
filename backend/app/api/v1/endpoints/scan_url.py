"""Authenticated passive URL inspection endpoint."""

import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from app.core.audit import record_security_audit
from app.core.dependencies import require_permission_or_demo, resolve_storage_owner_id
from app.core.errors import InternalInspectionException, InvalidInputException, ScamShieldException
from app.core.scan_rate_limit import require_scan_rate_limit
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import AuditEventType, Permission, TargetType
from app.schemas.url_scan import (
    URLBatchScanRequest,
    URLBatchScanResponse,
    URLScanRequest,
    URLScanResponse,
)
from app.services.inspection_orchestrator import InspectionOrchestrator
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.unified_analysis.risk_engine import RiskEngine
from app.services.url_normalizer import URLNormalizationError
from app.db.repository import ScanRepository

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/scan", tags=["Inspection"])


async def _persist_url_scan_and_audit(
    database,
    *,
    response: URLScanResponse,
    owner_user_id: str,
    risk_band: Optional[str],
    reasoning_summary: str,
    ml_status: object,
    evidence_status: dict,
    actor_user_id: Optional[str],
    audit_details: dict,
    ip_address: Optional[str],
) -> None:
    try:
        await ScanRepository(database).save_completed_scan(
            scan_id=response.scan_id,
            owner_user_id=owner_user_id,
            target_type=TargetType.URL,
            target_preview=response.canonical_url,
            canonical_target=response.canonical_url,
            verdict=response.verdict,
            risk_score=response.risk_score,
            risk_band=risk_band,
            confidence_level=response.confidence_level.value,
            detected_language=None,
            execution_time_ms=response.execution_time_ms,
            findings=response.findings,
            provider_reports=response.threat_intelligence,
            url_analysis={
                "canonical_url": response.canonical_url,
                "target_domain": response.target_domain,
                "ml_status": ml_status,
                "ml_prediction": response.ml_analysis.prediction,
                "ml_threat_probability": response.ml_analysis.threat_probability,
                "feature_count": 32,
            },
            reasoning_summary=reasoning_summary,
            evidence_status=evidence_status,
        )
    except Exception as exc:
        logger.warning("URL scan persistence failed: %s", type(exc).__name__)
    try:
        await ScanRepository(database).record_audit_event(
            owner_user_id=actor_user_id,
            event_type=AuditEventType.SCAN_EXECUTED.value,
            action="scan_url_completed",
            details=audit_details,
            ip_address=ip_address,
        )
    except Exception as exc:
        logger.warning("URL audit persistence failed: %s", type(exc).__name__)


@router.post("/url", response_model=URLScanResponse)
async def scan_url(
    payload: URLScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    principal: Optional[AuthenticatedPrincipal] = Depends(require_permission_or_demo(Permission.SCAN_EXECUTE)),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> URLScanResponse:
    """Passively inspect a URL without contacting the submitted target."""
    database = getattr(request.app.state, "database", None)
    app_settings = getattr(request.app.state, "settings", None)
    try:
        orchestrator = InspectionOrchestrator()
        if app_settings is not None and hasattr(orchestrator, "settings"):
            orchestrator.settings = app_settings
        shared_intel = getattr(request.app.state, "threat_intel", None)
        if shared_intel is not None and type(orchestrator.threat_intel) is ThreatIntelAggregator:
            if database is not None and hasattr(database, "pool") and hasattr(shared_intel, "set_repository"):
                shared_intel.set_repository(ScanRepository(database))
            orchestrator.threat_intel = shared_intel
        elif (
            database is not None
            and hasattr(database, "pool")
            and hasattr(orchestrator.threat_intel, "set_repository")
        ):
            orchestrator.threat_intel.set_repository(ScanRepository(database))
        response = await orchestrator.scan_url(payload)
    except URLNormalizationError:
        raise InvalidInputException("URL could not be normalized.") from None
    except ScamShieldException:
        raise
    except Exception as exc:
        logger.error("URL scan failed: %s", type(exc).__name__)
        raise InternalInspectionException() from None

    owner_user_id = resolve_storage_owner_id(principal)
    risk_band_enum = RiskEngine.classify_risk_band(response.risk_score)
    risk_band = risk_band_enum.value if risk_band_enum is not None else None
    reasoning_summary = response.reasoning_summary or RiskEngine.summarize_findings(
        response.findings, response.risk_score
    )
    ml_status = (response.ml_analysis.evaluation_metadata or {}).get("status")
    evidence_status = response.evidence_status or {
        "url_features": "AVAILABLE",
        "url_ml": str(ml_status or ("INFERRED" if response.ml_analysis.threat_probability is not None else "UNAVAILABLE")),
        **{f"intel:{report.provider_name}": report.status.value for report in response.threat_intelligence},
    }

    audit_details = {
        "scan_id": response.scan_id,
        "target_type": "URL",
        "verdict": response.verdict.value,
        "execution_time_ms": response.execution_time_ms,
    }
    record_security_audit(
        event_type=AuditEventType.SCAN_EXECUTED,
        action="scan_url_completed",
        actor_user_id=principal.user_id if principal else None,
        actor_role=principal.role if principal else None,
        details=audit_details,
        ip_address=request.client.host if request.client else None,
    )
    if database is not None:
        background_tasks.add_task(
            _persist_url_scan_and_audit,
            database,
            response=response,
            owner_user_id=owner_user_id,
            risk_band=risk_band,
            reasoning_summary=reasoning_summary,
            ml_status=ml_status,
            evidence_status=evidence_status,
            actor_user_id=principal.user_id if principal else None,
            audit_details=audit_details,
            ip_address=request.client.host if request.client else None,
        )
    return response


@router.post("/url/batch", response_model=URLBatchScanResponse)
async def scan_url_batch(
    payload: URLBatchScanRequest,
    request: Request,
    principal: Optional[AuthenticatedPrincipal] = Depends(require_permission_or_demo(Permission.SCAN_EXECUTE)),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> URLBatchScanResponse:
    """Passively inspect up to 20 unique links extracted from the active browser page."""
    database = getattr(request.app.state, "database", None)
    app_settings = getattr(request.app.state, "settings", None)
    try:
        orchestrator = InspectionOrchestrator()
        if app_settings is not None and hasattr(orchestrator, "settings"):
            orchestrator.settings = app_settings
        shared_intel = getattr(request.app.state, "threat_intel", None)
        if shared_intel is not None and type(orchestrator.threat_intel) is ThreatIntelAggregator:
            if database is not None and hasattr(database, "pool") and hasattr(shared_intel, "set_repository"):
                shared_intel.set_repository(ScanRepository(database))
            orchestrator.threat_intel = shared_intel
        elif (
            database is not None
            and hasattr(database, "pool")
            and hasattr(orchestrator.threat_intel, "set_repository")
        ):
            orchestrator.threat_intel.set_repository(ScanRepository(database))
        response = await orchestrator.scan_url_batch(payload)
    except ScamShieldException:
        raise
    except Exception as exc:
        logger.error("Batch URL scan failed: %s", type(exc).__name__)
        raise InternalInspectionException() from None

    record_security_audit(
        event_type=AuditEventType.SCAN_EXECUTED,
        action="scan_url_batch_completed",
        actor_user_id=principal.user_id if principal else None,
        actor_role=principal.role if principal else None,
        details={
            "scan_id": response.scan_id,
            "total_links": response.total_links,
            "malicious_count": response.malicious_count,
            "execution_time_ms": response.execution_time_ms,
        },
        ip_address=request.client.host if request.client else None,
    )
    return response