"""Phase B.3 VirusTotal API v3 Threat Intelligence Adapter.

Security & Architectural Mandates:
- Strictly passive lookup via GET /api/v3/urls/{url_id} using URL-safe Base64 (no '=' padding).
- NEVER submits or uploads URLs or files (no POST /urls or POST /files).
- Authenticates via x-apikey header; never logs or exposes credentials.
- Maps HTTP 404 (unindexed URL) strictly to IntelVerdict.UNKNOWN, never CLEAN.
- Enforces HTTP 401/403 invalid-credential handling and HTTP 429 rate-limit cooldowns.
"""

import base64
from typing import Any, Dict, Optional
import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult


class VirusTotalClient(BaseThreatIntelProvider):
    """Asynchronous passive client for VirusTotal API v3 URL reputation lookups."""

    BASE_URL = "https://www.virustotal.com/api/v3/urls"
    PROVIDER_NAME = "VirusTotal"

    def __init__(self, api_key: Optional[str] = None, **kwargs: Any):
        super().__init__(provider_name=self.PROVIDER_NAME, api_key=api_key, **kwargs)

    @staticmethod
    def encode_url_id(canonical_url: str) -> str:
        """Encode canonical URL into VirusTotal v3 URL identifier (unpadded urlsafe base64)."""
        return base64.urlsafe_b64encode(canonical_url.encode("utf-8")).decode("ascii").rstrip("=")

    @staticmethod
    def _extract_non_negative_int(stats: Dict[str, Any], key: str) -> Optional[int]:
        value = stats.get(key, 0)
        if value is None:
            return 0
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value

    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> ProviderQueryResult:
        """Passively look up canonical URL reputation in VirusTotal API v3."""
        url_id = self.encode_url_id(canonical_url)
        endpoint = f"{self.BASE_URL}/{url_id}"
        headers = {
            "x-apikey": self.api_key or "",
            "Accept": "application/json",
        }

        response = await self._execute_request(client, "GET", endpoint, headers=headers)

        # HTTP 404 means VirusTotal has no prior passive analysis for this URL.
        # It MUST remain UNKNOWN and NEVER be interpreted as CLEAN.
        if response.status_code == 404:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.UNKNOWN,
                threat_details=None,
                error_category="URL_NOT_INDEXED",
                raw_evidence={
                    "http_status": 404,
                    "indexed": False,
                    "url_id": url_id,
                },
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

        data = payload.get("data")
        if not isinstance(data, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_DATA_OBJECT",
            )

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_ATTRIBUTES",
            )

        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="MISSING_ANALYSIS_STATS",
            )

        malicious = self._extract_non_negative_int(stats, "malicious")
        suspicious = self._extract_non_negative_int(stats, "suspicious")
        harmless = self._extract_non_negative_int(stats, "harmless")
        undetected = self._extract_non_negative_int(stats, "undetected")
        timeout_count = self._extract_non_negative_int(stats, "timeout")
        if None in (malicious, suspicious, harmless, undetected, timeout_count):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_STATS_FIELD",
            )

        assert malicious is not None and suspicious is not None
        assert harmless is not None and undetected is not None and timeout_count is not None

        raw_evidence: Dict[str, Any] = {
            "url_id": url_id,
            "indexed": True,
            "last_analysis_stats": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "timeout": timeout_count,
            },
            "last_analysis_date": attributes.get("last_analysis_date"),
            "reputation": attributes.get("reputation"),
            "times_submitted": attributes.get("times_submitted"),
        }
        categories = attributes.get("categories")
        if isinstance(categories, dict):
            raw_evidence["categories"] = categories

        if malicious > 0:
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=IntelVerdict.MALICIOUS,
                threat_details=(
                    f"Flagged by VirusTotal ({malicious} malicious, {suspicious} suspicious engines)"
                ),
                raw_evidence=raw_evidence,
            )

        if suspicious > 0:
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=IntelVerdict.SUSPICIOUS,
                threat_details=f"Flagged as suspicious by VirusTotal ({suspicious} suspicious engines)",
                raw_evidence=raw_evidence,
            )

        if (harmless + undetected) > 0:
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                threat_details=None,
                raw_evidence=raw_evidence,
            )

        # Zero completed engine evaluations cannot substantiate CLEAN.
        return ProviderQueryResult(
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.UNKNOWN,
            error_category="UNANALYZED_URL_STATS",
            raw_evidence=raw_evidence,
        )
