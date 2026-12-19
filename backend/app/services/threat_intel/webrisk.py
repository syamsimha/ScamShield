"""Phase B.3 Google Cloud Web Risk Lookup API v1 Threat Intelligence Adapter.

Security & Architectural Mandates:
- Strictly passive lookup via supported v1 endpoint:
  GET https://webrisk.googleapis.com/v1/uris:search
- Does NOT use deprecated Google Safe Browsing v4 endpoints.
- Supports MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE, and SOCIAL_ENGINEERING_EXTENDED_COVERAGE.
- Parses and propagates threat.expireTime so callers respect Web Risk cache lifetimes.
- Returns CLEAN strictly on a valid empty/no-threat HTTP 200 response.
- Never logs or leaks the API key in reports or exceptions.
"""

from datetime import datetime, timezone
import re
from typing import Any, Dict, Iterable, Optional, Tuple
import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult

DEFAULT_WEB_RISK_THREAT_TYPES: Tuple[str, ...] = (
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "SOCIAL_ENGINEERING_EXTENDED_COVERAGE",
)

_HIGH_CONFIDENCE_THREAT_TYPES = frozenset(
    {"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"}
)

_RFC3339_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def parse_rfc3339_utc(value: Any) -> Optional[str]:
    """Parse an RFC 3339 timestamp (supporting up to 9 fractional digits) into UTC ISO-8601."""
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    match = _RFC3339_PATTERN.match(trimmed)
    if not match:
        return None

    base, frac, tz = match.groups()
    micro = f".{frac[:6].ljust(6, '0')}" if frac else ""
    tz_norm = "+00:00" if tz == "Z" else tz
    try:
        dt = datetime.fromisoformat(f"{base}{micro}{tz_norm}")
    except ValueError:
        return None
    return dt.astimezone(timezone.utc).isoformat()


class GoogleWebRiskClient(BaseThreatIntelProvider):
    """Asynchronous client for Google Cloud Web Risk Lookup API v1 (uris:search)."""

    ENDPOINT_URL = "https://webrisk.googleapis.com/v1/uris:search"
    PROVIDER_NAME = "Google Web Risk"

    def __init__(
        self,
        api_key: Optional[str] = None,
        threat_types: Optional[Iterable[str]] = None,
        **kwargs: Any,
    ):
        super().__init__(provider_name=self.PROVIDER_NAME, api_key=api_key, **kwargs)
        configured = tuple(threat_types) if threat_types is not None else DEFAULT_WEB_RISK_THREAT_TYPES
        self.threat_types: Tuple[str, ...] = configured or DEFAULT_WEB_RISK_THREAT_TYPES

    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> ProviderQueryResult:
        """Query Google Cloud Web Risk v1 uris:search for active threat list matches."""
        params = [
            ("uri", canonical_url),
            *[("threatTypes", threat_type) for threat_type in self.threat_types],
            ("key", self.api_key or ""),
        ]
        response = await self._execute_request(
            client,
            "GET",
            self.ENDPOINT_URL,
            params=params,
            headers={"Accept": "application/json"},
        )

        if response.status_code >= 400:
            return self._classify_http_failure(response)

        try:
            payload = response.json()
        except ValueError:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_RESPONSE_JSON",
            )

        if not isinstance(payload, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_RESPONSE_JSON",
            )

        if "error" in payload:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="PROVIDER_PAYLOAD_ERROR",
            )

        threat = payload.get("threat")
        if threat is None:
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                threat_details=None,
                raw_evidence={"matched": False, "threat_types": []},
            )

        if not isinstance(threat, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_THREAT_OBJECT",
            )

        raw_types = threat.get("threatTypes")
        if (
            not isinstance(raw_types, list)
            or not raw_types
            or not all(isinstance(t, str) and bool(t.strip()) for t in raw_types)
        ):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_THREAT_TYPES",
            )

        matched_types = sorted({t.strip() for t in raw_types})
        raw_expire_time = threat.get("expireTime")
        parsed_expire_time: Optional[str] = None
        if raw_expire_time is not None:
            parsed_expire_time = parse_rfc3339_utc(raw_expire_time)
            if parsed_expire_time is None:
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="INVALID_PROVIDER_EXPIRE_TIME",
                )

        if any(t in _HIGH_CONFIDENCE_THREAT_TYPES for t in matched_types):
            verdict = IntelVerdict.MALICIOUS
        else:
            verdict = IntelVerdict.SUSPICIOUS

        summary = f"Flagged by Google Web Risk ({', '.join(matched_types)})"
        raw_evidence: Dict[str, Any] = {
            "matched": True,
            "threat_types": matched_types,
            "expire_time": parsed_expire_time,
        }
        return ProviderQueryResult(
            status=ProviderStatus.AVAILABLE_FLAGGED,
            source_verdict=verdict,
            threat_details=summary,
            raw_evidence=raw_evidence,
            provider_expires_at=parsed_expire_time,
        )
