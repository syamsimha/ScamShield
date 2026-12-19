"""Health evaluation and system operational telemetry endpoint."""

from datetime import datetime, timezone
from typing import Dict
from fastapi import APIRouter, Depends, Request, status
from app.core.config import Settings, get_settings
from app.schemas.health import ComponentHealth, HealthResponse
from app.schemas.threat_intelligence import ThreatIntelHealthResponse
from app.services.ml_classifier import get_url_classifier
from app.services.threat_intel.aggregator import ThreatIntelAggregator
from app.services.threat_intel.base import is_valid_credential_value

router = APIRouter(tags=["Health & Telemetry"])


def _is_valid_credential(value: str | None) -> bool:
    """Check if a credential string is present and not a dummy placeholder."""
    return is_valid_credential_value(value)


def _resolve_provider_telemetry(request: Request, settings: Settings):
    shared_intel = getattr(request.app.state, "threat_intel", None)
    if isinstance(shared_intel, ThreatIntelAggregator):
        return shared_intel.get_provider_health()
    return ThreatIntelAggregator(settings=settings).get_provider_health()


def _summarize_provider_status(
    operational_status: str, configured: bool, auth_mode: str = "UNCONFIGURED"
) -> str:
    if not configured or operational_status == "UNCONFIGURED":
        return "UNCONFIGURED"
    if operational_status in {"COOLDOWN", "HEALTHY", "DEGRADED"}:
        return operational_status
    if auth_mode == "UNAUTHENTICATED":
        return "UNAUTHENTICATED"
    return "CONFIGURED_NOT_VERIFIED"


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Operational Health & Telemetry",
    description="Exposes authentic backend operational status. Does not report dependencies as available unless verified.",
)
async def check_health(request: Request, settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Evaluate operational status of API gateway and dependencies without assumptions."""

    # 1. Supabase Database Status (Strictly checked, never assumed)
    database = getattr(request.app.state, "database", None)
    db_status = "NOT_CONFIGURED"
    if database is not None:
        if database.is_configured:
            db_status = await database.check_connection()
        elif _is_valid_credential(settings.SUPABASE_URL) and _is_valid_credential(settings.SUPABASE_SERVICE_ROLE_KEY):
            db_status = "NOT_CONNECTED"
    elif _is_valid_credential(settings.SUPABASE_URL) and _is_valid_credential(settings.SUPABASE_SERVICE_ROLE_KEY):
        db_status = "NOT_CONNECTED"

    # 2. Machine Learning Artifact Status
    try:
        ml_loaded = get_url_classifier().is_available
    except Exception:
        ml_loaded = False

    # 3. Threat intelligence telemetry, including optional credentialed providers and local feeds.
    telemetry = _resolve_provider_telemetry(request, settings)
    providers: Dict[str, str] = {
        item.provider_slug: _summarize_provider_status(
            item.operational_status, item.configured, item.auth_mode
        )
        for item in telemetry
    }

    components = ComponentHealth(
        api_gateway="HEALTHY",
        supabase_connection=db_status,
        ml_models_loaded=ml_loaded,
    )

    return HealthResponse(
        status="OPERATIONAL",
        version=settings.VERSION,
        environment=settings.ENVIRONMENT,
        components=components,
        providers=providers,
        provider_telemetry=telemetry,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get(
    "/health/providers",
    response_model=ThreatIntelHealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Threat Intelligence Provider Health Telemetry",
    description="Exposes non-secret per-provider configuration, operational status, latency, cooldown, and cache hit/miss telemetry.",
)
async def check_provider_health(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ThreatIntelHealthResponse:
    """Return non-secret runtime health telemetry for active threat intelligence providers."""
    telemetry = _resolve_provider_telemetry(request, settings)
    configured_count = sum(1 for item in telemetry if item.configured)
    return ThreatIntelHealthResponse(
        configured_count=configured_count,
        total_count=len(telemetry),
        providers=telemetry,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
