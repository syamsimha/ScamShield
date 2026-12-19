"""Phase 5 / Phase B.3 Base Threat Intelligence Provider Specification for ScamShield AI.

Security & Architectural Mandates:
- Abstract provider contract for external threat feeds.
- Measures response time in milliseconds with monotonic timing.
- Configurable connection/read timeouts, bounded single retry with exponential backoff + jitter
  for eligible transient errors (5xx/timeout/transport), never retrying 400/401/403/404/429/509.
- Tracks HTTP 429 and PhishTank HTTP 509 cooldown intervals (respecting Retry-After).
- Enforces strict isolation: provider failures, timeouts, and network exceptions
  are trapped and mapped to standardized ProviderStatus / IntelVerdict enums without crashing.
- Prevents credential exposure: API keys are never included in reports, exceptions, or logs.
- Fails closed/unconfigured gracefully: unconfigured providers do not attempt network connections.
"""

from abc import ABC, abstractmethod
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import random
import re
import time
from typing import Any, Dict, Literal, Optional, Tuple, Union
from urllib.parse import quote_plus
import httpx

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.schemas.threat_intelligence import ProviderReport

logger = logging.getLogger(__name__)

RETRYABLE_HTTP_STATUS_CODES = frozenset({408, 500, 502, 503, 504})
NON_RETRYABLE_HTTP_STATUS_CODES = frozenset({400, 401, 403, 404, 429, 509})
CREDENTIAL_FAILURE_STATUS_CODES = frozenset({401, 403})
RATE_LIMIT_STATUS_CODES = frozenset({429, 509})

_SECRET_PARAM_PATTERN = re.compile(
    r"((?:key|apikey|api_key|app_key|x-apikey|auth-key|token|secret)=)([^&\s'\"]+)",
    flags=re.IGNORECASE,
)


@dataclass(frozen=True)
class ProviderQueryResult:
    """Normalized internal query outcome returned by hardened Phase B.3 adapters."""

    status: ProviderStatus
    source_verdict: IntelVerdict
    threat_details: Optional[str] = None
    raw_evidence: Optional[Dict[str, Any]] = None
    error_category: Optional[str] = None
    provider_expires_at: Optional[str] = None


LegacyQueryTuple = Tuple[ProviderStatus, Optional[str], Optional[Dict[str, Any]], Optional[str]]


_EXACT_PLACEHOLDER_VALUES = frozenset(
    {
        "none",
        "null",
        "placeholder",
        "change_me",
        "changeme",
        "changeme_here",
        "test_key",
        "api_key",
        "your_api_key",
        "replace_me",
        "xxx",
    }
)


def is_valid_credential_value(value: Optional[str]) -> bool:
    """Return True if value is a non-empty credential without placeholder templates or spaces."""
    if not value or not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        return False
    lower = stripped.lower()
    if lower in _EXACT_PLACEHOLDER_VALUES:
        return False
    if lower.startswith("your_") or lower.endswith("_here"):
        return False
    if (lower.startswith("<") and lower.endswith(">")) or (
        lower.startswith("${") and lower.endswith("}")
    ):
        return False
    return True


def _infer_intel_verdict(status: ProviderStatus) -> IntelVerdict:
    if status == ProviderStatus.AVAILABLE_FLAGGED:
        return IntelVerdict.MALICIOUS
    if status == ProviderStatus.AVAILABLE_CLEAN:
        return IntelVerdict.CLEAN
    return IntelVerdict.PROVIDER_UNAVAILABLE


class BaseThreatIntelProvider(ABC):
    """Abstract base class for all asynchronous external threat intelligence adapters."""

    def __init__(
        self,
        provider_name: str,
        api_key: Optional[str] = None,
        *,
        connect_timeout_seconds: float = 1.5,
        read_timeout_seconds: float = 2.5,
        max_retries: int = 1,
        retry_base_delay_seconds: float = 0.25,
        retry_max_delay_seconds: float = 1.5,
        default_cooldown_seconds: float = 60.0,
        require_api_key: bool = True,
    ):
        self.provider_name = provider_name
        self.api_key = api_key.strip() if api_key and api_key.strip() else None
        self.connect_timeout_seconds = max(0.05, float(connect_timeout_seconds))
        self.read_timeout_seconds = max(0.05, float(read_timeout_seconds))
        # Bounded to at most 1 retry per Phase B.3 resilience rule.
        self.max_retries = max(0, min(1, int(max_retries)))
        self.retry_base_delay_seconds = max(0.0, float(retry_base_delay_seconds))
        self.retry_max_delay_seconds = max(0.0, float(retry_max_delay_seconds))
        self.default_cooldown_seconds = max(1.0, float(default_cooldown_seconds))
        self.require_api_key = bool(require_api_key)

        self._cooldown_until_monotonic: Optional[float] = None
        self._cooldown_reason: Optional[str] = None

    @property
    def has_valid_api_key(self) -> bool:
        """Verify whether an operational non-placeholder API key is configured."""
        return is_valid_credential_value(self.api_key)

    @property
    def auth_mode(self) -> Literal["AUTHENTICATED", "UNAUTHENTICATED", "UNCONFIGURED"]:
        """Return explicit non-secret authentication state for telemetry and guards."""
        if self.api_key is not None:
            return "AUTHENTICATED" if self.has_valid_api_key else "UNCONFIGURED"
        if not self.require_api_key:
            return "UNAUTHENTICATED"
        return "UNCONFIGURED"

    @property
    def is_configured(self) -> bool:
        """Verify whether the provider is ready to make external queries.

        A non-empty invalid or placeholder API key is always rejected even when
        unauthenticated fallback is permitted.
        """
        if self.api_key is not None:
            return self.has_valid_api_key
        if not self.require_api_key:
            return True
        return False

    @property
    def is_in_cooldown(self) -> bool:
        """Return True if an upstream 429/509 cooldown window is currently active."""
        if self._cooldown_until_monotonic is None:
            return False
        if time.monotonic() >= self._cooldown_until_monotonic:
            self._cooldown_until_monotonic = None
            self._cooldown_reason = None
            return False
        return True

    @property
    def cooldown_remaining_seconds(self) -> float:
        """Remaining cooldown duration in seconds (0.0 when inactive)."""
        if not self.is_in_cooldown or self._cooldown_until_monotonic is None:
            return 0.0
        return max(0.0, self._cooldown_until_monotonic - time.monotonic())

    def activate_cooldown(self, seconds: float, *, reason: str) -> float:
        """Enter rate-limit cooldown for the bounded duration in seconds."""
        clamped = max(1.0, min(3600.0, float(seconds)))
        self._cooldown_until_monotonic = time.monotonic() + clamped
        self._cooldown_reason = reason
        return clamped

    def clear_cooldown(self) -> None:
        """Clear any active rate-limit cooldown state."""
        self._cooldown_until_monotonic = None
        self._cooldown_reason = None

    def build_timeout(self) -> httpx.Timeout:
        """Build an httpx.Timeout enforcing configured connect and read budgets."""
        return httpx.Timeout(
            timeout=self.read_timeout_seconds,
            connect=self.connect_timeout_seconds,
        )

    def redact_secrets(self, text: Optional[str]) -> Optional[str]:
        """Scrub configured credentials and common API-key parameters from strings."""
        if text is None:
            return None
        redacted = text
        if self.api_key:
            redacted = redacted.replace(self.api_key, "[REDACTED_KEY]")
            encoded_key = quote_plus(self.api_key)
            if encoded_key != self.api_key:
                redacted = redacted.replace(encoded_key, "[REDACTED_KEY]")
        redacted = _SECRET_PARAM_PATTERN.sub(r"\1[REDACTED_KEY]", redacted)
        return redacted

    def _log_provider_issue(
        self,
        level: int,
        message: str,
        *,
        error_category: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> None:
        """Emit structured warning/error logs without ever leaking credentials or raw query strings."""
        safe_message = self.redact_secrets(message) or "provider_error"
        logger.log(
            level,
            "Threat intel provider=%s event=%s category=%s status_code=%s",
            self.provider_name,
            safe_message,
            error_category or "NONE",
            status_code if status_code is not None else "NONE",
        )

    def parse_retry_after(self, headers: httpx.Headers) -> float:
        """Parse Retry-After or X-Request-Limit-Interval headers, falling back to default cooldown."""
        raw_retry_after = headers.get("Retry-After") or headers.get("retry-after")
        if raw_retry_after:
            candidate = raw_retry_after.strip()
            try:
                seconds = float(candidate)
                return max(1.0, min(3600.0, seconds))
            except ValueError:
                pass
            try:
                dt = parsedate_to_datetime(candidate)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                delta = (dt - datetime.now(timezone.utc)).total_seconds()
                return max(1.0, min(3600.0, delta))
            except (TypeError, ValueError, OverflowError):
                pass

        limit_interval = headers.get("X-Request-Limit-Interval") or headers.get("x-request-limit-interval")
        if limit_interval:
            match = re.search(r"^\s*(\d+(?:\.\d+)?)(?:\s*([a-zA-Z]+))?\s*$", limit_interval)
            if match:
                value = float(match.group(1))
                unit = (match.group(2) or "seconds").lower()
                unit_multipliers = {
                    "s": 1.0,
                    "sec": 1.0,
                    "secs": 1.0,
                    "second": 1.0,
                    "seconds": 1.0,
                    "m": 60.0,
                    "min": 60.0,
                    "mins": 60.0,
                    "minute": 60.0,
                    "minutes": 60.0,
                    "h": 3600.0,
                    "hr": 3600.0,
                    "hrs": 3600.0,
                    "hour": 3600.0,
                    "hours": 3600.0,
                    "d": 86400.0,
                    "day": 86400.0,
                    "days": 86400.0,
                    "ms": 0.001,
                    "millisecond": 0.001,
                    "milliseconds": 0.001,
                }
                multiplier = unit_multipliers.get(unit)
                if multiplier is not None and value > 0:
                    return max(1.0, min(3600.0, value * multiplier))

        return self.default_cooldown_seconds

    def compute_backoff_delay(self, attempt: int) -> float:
        """Calculate exponential backoff delay with uniform jitter."""
        if self.retry_base_delay_seconds <= 0:
            return 0.0
        exp_delay = self.retry_base_delay_seconds * (2 ** max(0, attempt))
        jitter = random.uniform(0.0, 0.25 * self.retry_base_delay_seconds)
        return min(self.retry_max_delay_seconds, exp_delay + jitter)

    async def _execute_request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """Execute an HTTPX request with at most one bounded retry on eligible transient failures.

        Never retries 400, 401, 403, 404, 429, or 509 responses.
        """
        last_exc: Optional[BaseException] = None
        total_attempts = 1 + self.max_retries

        for attempt in range(total_attempts):
            try:
                response = await client.request(method, url, **kwargs)
            except (httpx.TimeoutException, TimeoutError, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    delay = self.compute_backoff_delay(attempt)
                    self._log_provider_issue(
                        logging.WARNING,
                        f"transient_{type(exc).__name__}_retrying",
                        error_category=f"RETRY_{type(exc).__name__.upper()}",
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue
                raise

            if (
                response.status_code in RETRYABLE_HTTP_STATUS_CODES
                and response.status_code not in NON_RETRYABLE_HTTP_STATUS_CODES
                and attempt < self.max_retries
            ):
                delay = self.compute_backoff_delay(attempt)
                self._log_provider_issue(
                    logging.WARNING,
                    "transient_http_status_retrying",
                    error_category=f"RETRY_HTTP_{response.status_code}",
                    status_code=response.status_code,
                )
                if delay > 0:
                    await asyncio.sleep(delay)
                continue

            return response

        assert last_exc is not None
        raise last_exc

    def _classify_http_failure(self, response: httpx.Response) -> ProviderQueryResult:
        """Map non-success HTTP status codes into normalized error categories and cooldowns."""
        status_code = response.status_code

        if status_code in CREDENTIAL_FAILURE_STATUS_CODES:
            category = f"INVALID_CREDENTIALS_HTTP_{status_code}"
            self._log_provider_issue(
                logging.ERROR,
                "invalid_credentials",
                error_category=category,
                status_code=status_code,
            )
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category=category,
                raw_evidence={"http_status": status_code},
            )

        if status_code == 400:
            category = "BAD_REQUEST_HTTP_400"
            self._log_provider_issue(
                logging.WARNING,
                "bad_request",
                error_category=category,
                status_code=400,
            )
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category=category,
                raw_evidence={"http_status": 400},
            )

        if status_code in RATE_LIMIT_STATUS_CODES:
            cooldown_seconds = self.parse_retry_after(response.headers)
            reason = f"HTTP_{status_code}"
            applied = self.activate_cooldown(cooldown_seconds, reason=reason)
            category = f"RATE_LIMITED_{reason}"
            self._log_provider_issue(
                logging.WARNING,
                "rate_limit_cooldown_activated",
                error_category=category,
                status_code=status_code,
            )
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                error_category=category,
                raw_evidence={
                    "http_status": status_code,
                    "retry_after_seconds": round(applied, 2),
                    "cooldown_active": True,
                },
            )

        if status_code == 404:
            return ProviderQueryResult(
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.UNKNOWN,
                error_category="UPSTREAM_HTTP_404",
                raw_evidence={"http_status": 404},
            )

        category = f"UPSTREAM_HTTP_{status_code}"
        self._log_provider_issue(
            logging.WARNING,
            "upstream_http_error",
            error_category=category,
            status_code=status_code,
        )
        return ProviderQueryResult(
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            error_category=category,
            raw_evidence={"http_status": status_code},
        )

    def create_unconfigured_report(self) -> ProviderReport:
        """Generate standardized report when provider lacks valid credentials."""
        return ProviderReport(
            provider_name=self.provider_name,
            status=ProviderStatus.UNCONFIGURED,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            response_time_ms=0,
            threat_details=None,
            check_timestamp=datetime.now(timezone.utc).isoformat(),
            error_category=None,
            raw_evidence=None,
        )

    def create_cooldown_report(self) -> ProviderReport:
        """Generate standardized report while provider rate-limit cooldown is active."""
        remaining = round(self.cooldown_remaining_seconds, 2)
        reason = self._cooldown_reason or "RATE_LIMITED"
        return ProviderReport(
            provider_name=self.provider_name,
            status=ProviderStatus.ERROR,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            response_time_ms=0,
            threat_details=None,
            check_timestamp=datetime.now(timezone.utc).isoformat(),
            error_category=f"COOLDOWN_ACTIVE_{reason}",
            raw_evidence={"cooldown_active": True, "retry_after_seconds": remaining},
        )

    def create_timeout_report(self, elapsed_ms: int) -> ProviderReport:
        """Generate standardized report when provider exceeds timeout budget."""
        return ProviderReport(
            provider_name=self.provider_name,
            status=ProviderStatus.TIMEOUT,
            source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
            response_time_ms=max(0, elapsed_ms),
            threat_details=None,
            check_timestamp=datetime.now(timezone.utc).isoformat(),
            error_category="UPSTREAM_TIMEOUT",
            raw_evidence=None,
        )

    def create_error_report(
        self,
        elapsed_ms: int,
        error_category: str,
        *,
        source_verdict: IntelVerdict = IntelVerdict.PROVIDER_UNAVAILABLE,
        raw_evidence: Optional[Dict[str, Any]] = None,
    ) -> ProviderReport:
        """Generate standardized report when provider encounters network or HTTP error."""
        return ProviderReport(
            provider_name=self.provider_name,
            status=ProviderStatus.ERROR,
            source_verdict=source_verdict,
            response_time_ms=max(0, elapsed_ms),
            threat_details=None,
            check_timestamp=datetime.now(timezone.utc).isoformat(),
            error_category=self.redact_secrets(error_category),
            raw_evidence=raw_evidence,
        )

    @abstractmethod
    async def query_feed(
        self, canonical_url: str, client: httpx.AsyncClient
    ) -> Union[ProviderQueryResult, LegacyQueryTuple]:
        """Execute upstream feed query and return normalized query outcome."""
        pass

    async def check_url(
        self, canonical_url: str, client: Optional[httpx.AsyncClient] = None
    ) -> ProviderReport:
        """Query threat intelligence provider for a target URL with timing and error isolation."""
        if not self.is_configured:
            return self.create_unconfigured_report()

        if self.is_in_cooldown:
            return self.create_cooldown_report()

        start_time = time.monotonic()
        timestamp = datetime.now(timezone.utc).isoformat()

        try:
            if client is not None:
                raw_result = await self.query_feed(canonical_url, client)
            else:
                async with httpx.AsyncClient(timeout=self.build_timeout()) as local_client:
                    raw_result = await self.query_feed(canonical_url, local_client)

            elapsed_ms = int((time.monotonic() - start_time) * 1000)

            if isinstance(raw_result, ProviderQueryResult):
                result = raw_result
            else:
                status, threat_details, raw_evidence, error_category = raw_result
                result = ProviderQueryResult(
                    status=status,
                    source_verdict=_infer_intel_verdict(status),
                    threat_details=threat_details,
                    raw_evidence=raw_evidence,
                    error_category=error_category,
                )

            return ProviderReport(
                provider_name=self.provider_name,
                status=result.status,
                source_verdict=result.source_verdict,
                response_time_ms=elapsed_ms,
                threat_details=self.redact_secrets(result.threat_details),
                check_timestamp=timestamp,
                error_category=self.redact_secrets(result.error_category),
                cache_expires_at=result.provider_expires_at,
                raw_evidence=result.raw_evidence,
            )

        except (httpx.TimeoutException, TimeoutError) as exc:
            elapsed_ms = int((time.monotonic() - start_time) * 1000)
            self._log_provider_issue(
                logging.WARNING,
                f"timeout_{type(exc).__name__}",
                error_category="UPSTREAM_TIMEOUT",
            )
            return self.create_timeout_report(elapsed_ms)

        except httpx.HTTPStatusError as exc:
            elapsed_ms = int((time.monotonic() - start_time) * 1000)
            classified = self._classify_http_failure(exc.response)
            return self.create_error_report(
                elapsed_ms,
                classified.error_category or f"UPSTREAM_HTTP_{exc.response.status_code}",
                source_verdict=classified.source_verdict,
                raw_evidence=classified.raw_evidence,
            )

        except (httpx.RequestError, Exception) as exc:
            elapsed_ms = int((time.monotonic() - start_time) * 1000)
            err_type = type(exc).__name__.upper()
            category = f"NETWORK_ERROR_{err_type}"
            self._log_provider_issue(
                logging.WARNING,
                f"request_exception_{type(exc).__name__}",
                error_category=category,
            )
            return self.create_error_report(elapsed_ms, category)
