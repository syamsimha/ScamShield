"""Phase 5 / Phase B.3 URLhaus (abuse.ch) Threat Intelligence Adapter.

Security & Architectural Mandates:
- Strictly passive: queries abuse.ch URLhaus API v1 (POST https://urlhaus-api.abuse.ch/v1/url/).
- Authenticates via Auth-Key header and detects invalid_auth_key / HTTP 401/403 errors.
- Detects HTTP 429 and JSON rate-limit states with shared cooldown protection.
- Uses bounded retry/backoff+jitter via BaseThreatIntelProvider without leaking credentials.
"""

from typing import Any, Dict, Optional
import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult

_URLHAUS_AUTH_ERROR_STATUSES = frozenset(
    {"invalid_auth_key", "unauthorized", "auth_required", "missing_auth_key"}
)
_URLHAUS_RATE_LIMIT_STATUSES = frozenset({"rate_limited", "too_many_requests"})


class URLhausClient(BaseThreatIntelProvider):
    """Asynchronous client for abuse.ch URLhaus threat intelligence API v1."""

    ENDPOINT_URL = "https://urlhaus-api.abuse.ch/v1/url/"
    PROVIDER_NAME = "URLhaus"

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(provider_name=self.PROVIDER_NAME, api_key=api_key, **kwargs)

    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> ProviderQueryResult:
        """Query URLhaus API v1 for active malware hosting indicators."""
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Auth-Key"] = self.api_key

        response = await self._execute_request(
            client,
            "POST",
            self.ENDPOINT_URL,
            data={"url": canonical_url},
            headers=headers,
        )

        if response.status_code >= 400:
            return self._classify_http_failure(response)

        try:
            data = response.json()
        except ValueError:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_RESPONSE_JSON",
            )

        if not isinstance(data, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_RESPONSE_JSON",
            )

        raw_status = data.get("query_status")
        if not isinstance(raw_status, str) or not raw_status.strip():
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_QUERY_STATUS",
            )

        query_status = raw_status.strip().lower()

        if query_status == "ok":
            url_status = data.get("url_status", "active")
            threat = data.get("threat", "malware_download")
            tags = data.get("tags") or []
            if not isinstance(url_status, str) or not isinstance(threat, str):
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="INVALID_PROVIDER_STRING_FIELD",
                )
            if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="INVALID_PROVIDER_TAGS",
                )

            normalized_url_status = url_status.strip().lower()
            source_verdict = (
                IntelVerdict.SUSPICIOUS
                if normalized_url_status == "offline"
                else IntelVerdict.MALICIOUS
            )
            threat_summary = f"Flagged by URLhaus as active threat: {threat} (status: {url_status})"
            raw_evidence = {
                "query_status": "ok",
                "url_status": url_status,
                "threat": threat,
                "tags": tags,
                "urlhaus_reference": data.get("urlhaus_reference"),
                "date_added": data.get("date_added"),
            }
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=source_verdict,
                threat_details=threat_summary,
                raw_evidence=raw_evidence,
            )

        if query_status == "no_results":
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                threat_details=None,
                raw_evidence={"query_status": "no_results"},
            )

        if query_status in _URLHAUS_AUTH_ERROR_STATUSES:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_CREDENTIALS_URLHAUS",
                raw_evidence={"query_status": query_status},
            )

        if query_status in _URLHAUS_RATE_LIMIT_STATUSES:
            cooldown_seconds = self.activate_cooldown(
                self.parse_retry_after(response.headers),
                reason="URLHAUS_RATE_LIMIT",
            )
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="RATE_LIMITED_URLHAUS",
                raw_evidence={
                    "query_status": query_status,
                    "retry_after_seconds": round(cooldown_seconds, 2),
                    "cooldown_active": True,
                },
            )

        return ProviderQueryResult(
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            error_category="UNKNOWN_QUERY_STATUS",
            raw_evidence={"query_status": query_status},
        )
