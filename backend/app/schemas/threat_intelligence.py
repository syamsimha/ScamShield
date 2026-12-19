"""Schemas for external threat intelligence provider reports and operational telemetry."""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field
from app.schemas.enums import IntelVerdict, ProviderStatus


class ProviderReport(BaseModel):
    """Operational lookup result from an individual threat intelligence feed."""

    provider_name: str = Field(
        ...,
        description="Name of the external reputation service (e.g. VirusTotal, Google Web Risk, URLhaus, PhishTank)",
        examples=["VirusTotal", "Google Web Risk", "URLhaus", "PhishTank"],
    )
    status: ProviderStatus = Field(
        ...,
        description="Operational status of the query",
        examples=[ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED, ProviderStatus.TIMEOUT],
    )
    source_verdict: Optional[IntelVerdict] = Field(
        default=None,
        description="Normalized 5-state source classification (MALICIOUS, SUSPICIOUS, CLEAN, UNKNOWN, PROVIDER_UNAVAILABLE)",
    )
    response_time_ms: int = Field(
        default=0,
        ge=0,
        description="Time elapsed in milliseconds for the upstream request",
        examples=[142],
    )
    threat_details: Optional[str] = Field(
        default=None,
        description="Detailed threat indicator or malware classification if flagged, otherwise null",
        examples=["Known active malware distribution endpoint"],
    )
    check_timestamp: Optional[str] = Field(
        default=None,
        description="ISO-8601 UTC timestamp of provider check execution",
    )
    error_category: Optional[str] = Field(
        default=None,
        description="Categorical failure reason if status is TIMEOUT or ERROR",
        examples=["UPSTREAM_HTTP_503", "CONNECTION_TIMEOUT"],
    )
    from_cache: bool = Field(
        default=False,
        description="True when served from in-memory or database TTL cache",
    )
    cache_expires_at: Optional[str] = Field(
        default=None,
        description="ISO-8601 UTC timestamp when cached intelligence expires",
    )
    sanitized_lookup: bool = Field(
        default=False,
        description="True when userinfo or sensitive query parameters were redacted before external lookup",
    )
    raw_evidence: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Safe metadata returned by the upstream provider",
    )


class ProviderHealthTelemetry(BaseModel):
    """Non-secret runtime health and cache telemetry for a threat intelligence provider."""

    provider_name: str
    provider_slug: str
    configured: bool
    auth_mode: Literal["AUTHENTICATED", "UNAUTHENTICATED", "UNCONFIGURED"] = Field(
        default="UNCONFIGURED",
        description="Non-secret authentication mode (AUTHENTICATED, UNAUTHENTICATED, or UNCONFIGURED)",
    )
    operational_status: str = Field(
        description="Operational summary (UNCONFIGURED, READY, HEALTHY, DEGRADED, COOLDOWN, UNAVAILABLE)"
    )
    last_status: Optional[ProviderStatus] = None
    last_source_verdict: Optional[IntelVerdict] = None
    last_successful_lookup: Optional[str] = None
    last_error_category: Optional[str] = None
    last_response_time_ms: Optional[int] = Field(default=None, ge=0)
    cooldown_active: bool = False
    cooldown_remaining_seconds: float = Field(default=0.0, ge=0.0)
    cache_hits: int = Field(default=0, ge=0)
    cache_misses: int = Field(default=0, ge=0)
    last_cache_result: Optional[Literal["L1_HIT", "L2_HIT", "MISS"]] = None


class ThreatIntelHealthResponse(BaseModel):
    """Aggregated provider health telemetry snapshot."""

    configured_count: int = Field(..., ge=0)
    total_count: int = Field(..., ge=0)
    providers: List[ProviderHealthTelemetry] = Field(default_factory=list)
    timestamp: str
