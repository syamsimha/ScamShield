"""Phase 5 / Phase B.3 PhishTank Threat Intelligence Adapter.

Security & Architectural Mandates:
- Strictly passive lookup via PhishTank CheckURL API (POST https://checkurl.phishtank.com/checkurl/).
- Does NOT assume anonymous PhishTank access is guaranteed (requires app_key by default unless
  explicitly configured via allow_unauthenticated=True).
- Handles PhishTank HTTP 509 and HTTP 429 rate-limit cooldowns (Retry-After / X-Request-Limit-Interval).
- Validates meta and results payloads strictly without ever exposing app_key in logs or reports.
"""

import logging
from typing import Any, Dict, Optional
import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.base import BaseThreatIntelProvider, ProviderQueryResult


def _parse_verified_flag(raw_verified: Any) -> Optional[bool]:
    if raw_verified is None:
        return None
    if isinstance(raw_verified, bool):
        return raw_verified
    if isinstance(raw_verified, str):
        lowered = raw_verified.strip().lower()
        if lowered in {"y", "yes", "true", "1"}:
            return True
        if lowered in {"n", "no", "false", "0"}:
            return False
    return None


class PhishTankClient(BaseThreatIntelProvider):
    """Asynchronous client for PhishTank CheckURL phishing verification API."""

    ENDPOINT_URL = "https://checkurl.phishtank.com/checkurl/"
    PROVIDER_NAME = "PhishTank"

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        allow_unauthenticated: bool = False,
        user_agent: str = "phishtank/scamshield-ai",
        **kwargs: Any,
    ):
        super().__init__(
            provider_name=self.PROVIDER_NAME,
            api_key=api_key,
            require_api_key=not allow_unauthenticated,
            **kwargs,
        )
        self.allow_unauthenticated = bool(allow_unauthenticated)
        cleaned_ua = (user_agent or "").strip()
        self.user_agent = cleaned_ua or "phishtank/scamshield-ai"

    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> ProviderQueryResult:
        """Query PhishTank CheckURL API for verified phishing records."""
        form_data = {
            "url": canonical_url,
            "format": "json",
        }
        if self.api_key is not None:
            if not self.has_valid_api_key:
                self._log_provider_issue(
                    logging.ERROR,
                    "invalid_credentials_configuration",
                    error_category="INVALID_CREDENTIALS_CONFIGURATION",
                )
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="INVALID_CREDENTIALS_CONFIGURATION",
                )
            form_data["app_key"] = self.api_key

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "application/json",
        }

        response = await self._execute_request(
            client,
            "POST",
            self.ENDPOINT_URL,
            data=form_data,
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

        meta = data.get("meta")
        if meta is not None:
            if not isinstance(meta, dict):
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="INVALID_PROVIDER_META",
                )
            meta_status = str(meta.get("status", "")).strip().lower()
            errortext = str(meta.get("errortext", "") or "").strip()
            if meta_status == "error" or errortext:
                lowered_err = errortext.lower()
                if any(marker in lowered_err for marker in ("app_key", "api key", "invalid key", "auth", "unauthorized")):
                    return ProviderQueryResult(
                        status=ProviderStatus.ERROR,
                        source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                        error_category="INVALID_CREDENTIALS_PHISHTANK",
                    )
                if any(marker in lowered_err for marker in ("limit", "throttle", "509", "exceeded")):
                    cooldown_seconds = self.activate_cooldown(
                        self.parse_retry_after(response.headers),
                        reason="PHISHTANK_META_RATE_LIMIT",
                    )
                    return ProviderQueryResult(
                        status=ProviderStatus.ERROR,
                        source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                        error_category="RATE_LIMITED_PHISHTANK",
                        raw_evidence={
                            "retry_after_seconds": round(cooldown_seconds, 2),
                            "cooldown_active": True,
                        },
                    )
                return ProviderQueryResult(
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    error_category="PROVIDER_META_ERROR",
                )

        results = data.get("results")
        if not isinstance(results, dict):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_RESULTS",
                raw_evidence={},
            )

        in_database = results.get("in_database", False)
        if not isinstance(in_database, bool):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_BOOLEAN_FIELD",
            )

        if not in_database:
            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_CLEAN,
                source_verdict=IntelVerdict.CLEAN,
                threat_details=None,
                raw_evidence={"in_database": False},
            )

        is_valid_phish = results.get("valid", False)
        if not isinstance(is_valid_phish, bool):
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category="INVALID_PROVIDER_BOOLEAN_FIELD",
            )

        verified_flag = _parse_verified_flag(results.get("verified"))

        if is_valid_phish:
            phish_id = results.get("phish_id")
            if verified_flag is False:
                return ProviderQueryResult(
                    status=ProviderStatus.AVAILABLE_FLAGGED,
                    source_verdict=IntelVerdict.SUSPICIOUS,
                    threat_details=f"Flagged by PhishTank as unverified phishing report (Phish ID: {phish_id})",
                    raw_evidence={
                        "in_database": True,
                        "verified_phish": False,
                        "phish_id": phish_id,
                        "phish_detail_page": results.get("phish_detail_page"),
                        "verification_time": results.get("verification_time") or results.get("verified_at"),
                    },
                )

            return ProviderQueryResult(
                status=ProviderStatus.AVAILABLE_FLAGGED,
                source_verdict=IntelVerdict.MALICIOUS,
                threat_details=f"Flagged by PhishTank as verified phishing target (Phish ID: {phish_id})",
                raw_evidence={
                    "in_database": True,
                    "verified_phish": True,
                    "phish_id": phish_id,
                    "phish_detail_page": results.get("phish_detail_page"),
                    "verification_time": results.get("verification_time") or results.get("verified_at"),
                },
            )

        # In PhishTank database historically, but currently marked valid=False (inactive/invalidated):
        # return UNKNOWN rather than asserting active phishing or definitive safety.
        return ProviderQueryResult(
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.UNKNOWN,
            error_category="PHISHTANK_INACTIVE_RECORD",
            raw_evidence={
                "in_database": True,
                "verified_phish": False,
                "valid": False,
                "phish_id": results.get("phish_id"),
            },
        )
