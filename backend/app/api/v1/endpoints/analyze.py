"""Authenticated unified passive analysis endpoint."""

import inspect
import logging

from fastapi import APIRouter, Depends, Request

from app.core.dependencies import require_authenticated_user
from app.core.errors import InternalInspectionException, InvalidInputException, ScamShieldException
from app.core.scan_rate_limit import require_scan_rate_limit
from app.db.repository import ScanRepository
from app.schemas.analyze import AnalyzeRequest, AnalyzeResponse
from app.schemas.auth import AuthenticatedPrincipal
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.unified_analysis.orchestrator import UnifiedAnalysisOrchestrator
from app.services.url_normalizer import URLNormalizationError

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/analyze", tags=["Unified Analysis"])


@router.post("", response_model=AnalyzeResponse)
async def analyze(
    payload: AnalyzeRequest,
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    _rate_limit: None = Depends(require_scan_rate_limit),
) -> AnalyzeResponse:
    """Analyze a URL or message without logging or returning submitted raw content."""
    database = getattr(request.app.state, "database", None)
    try:
        sig = inspect.signature(UnifiedAnalysisOrchestrator)
        if "raise_on_ssrf" in sig.parameters:
            orchestrator = UnifiedAnalysisOrchestrator(raise_on_ssrf=True)
        else:
            orchestrator = UnifiedAnalysisOrchestrator()

        shared_intel = getattr(request.app.state, "threat_intel", None)
        if shared_intel is not None and type(getattr(orchestrator, "threat_intel", None)) is ThreatIntelAggregator:
            if database is not None and hasattr(database, "pool") and hasattr(shared_intel, "set_repository"):
                shared_intel.set_repository(ScanRepository(database))
            orchestrator.threat_intel = shared_intel
        elif (
            database is not None
            and hasattr(database, "pool")
            and hasattr(getattr(orchestrator, "threat_intel", None), "set_repository")
        ):
            orchestrator.threat_intel.set_repository(ScanRepository(database))

        return await orchestrator.analyze(payload)
    except URLNormalizationError:
        raise InvalidInputException("URL could not be normalized.") from None
    except ScamShieldException:
        raise
    except Exception as exc:
        logger.error("Unified analysis request failed: %s", type(exc).__name__)
        raise InternalInspectionException() from None