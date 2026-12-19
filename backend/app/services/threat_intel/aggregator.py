"""Phase B.4 Multi-Source Threat Intelligence Aggregator for ScamShield AI.

Architecture & Security Mandates:
- Queries operational providers concurrently via asyncio.gather:
  1. VirusTotal API v3 when a key is configured (preserved; never invented)
  2. Google Web Risk Lookup API v1 when a key is configured (optional, not an R1 dependency)
  3. URLhaus: authenticated API when a key is configured, otherwise the public text feed
  4. PhishTank CheckURL when configured (optional, not an R1 dependency)
  5. OpenPhish public community feed (local snapshot)
- Google Web Risk and PhishTank credentials are not required for R1. When absent they
  report UNCONFIGURED and are excluded from the CLEAN quorum. They are never treated as SAFE.
- Local community-feed lookups are not cached in L1/L2 so a scheduled refresh takes effect
  on the next scan. API lookups keep L1 then L2 then upstream.
- Never caches TIMEOUT, ERROR, UNCONFIGURED, PROVIDER_UNAVAILABLE, INVALID_CREDENTIALS, or cooldown responses.
- A community feed that has not been ingested returns PROVIDER_UNAVAILABLE, never CLEAN.
"""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import threading
from typing import Any, Dict, List, Optional, Sequence
import httpx

from app.core.config import Settings, get_settings
from app.schemas.enums import IntelVerdict, ProviderStatus
from app.schemas.threat_intelligence import ProviderHealthTelemetry, ProviderReport
from app.services.threat_intel.base import (
    BaseThreatIntelProvider,
    is_valid_credential_value,
)
from app.services.threat_intel.cache import (
    ThreatIntelCache,
    get_threat_intel_cache,
    is_cacheable_report,
    is_inactive_unknown_record,
    parse_iso_utc,
)
from app.services.threat_intel.community import (
    LocalCommunityFeedProvider,
    build_openphish_provider,
    build_urlhaus_community_provider,
)
from app.services.threat_intel.local_feed_store import LocalThreatFeedStore
from app.services.threat_intel.phishtank import PhishTankClient
from app.services.threat_intel.urlhaus import URLhausClient
from app.services.threat_intel.virustotal import VirusTotalClient
from app.services.threat_intel.webrisk import GoogleWebRiskClient

logger = logging.getLogger(__name__)


def _initial_operational_status(provider: BaseThreatIntelProvider) -> str:
    if not provider.is_configured:
        return "UNCONFIGURED"
    if isinstance(provider, LocalCommunityFeedProvider) and not provider.feed_ready:
        return "DEGRADED"
    return "READY"


def _effective_source_verdict(report: ProviderReport) -> IntelVerdict:
    """Resolve effective 5-state IntelVerdict from explicit source_verdict or legacy status."""
    if report.source_verdict is not None:
        return report.source_verdict
    if report.status == ProviderStatus.AVAILABLE_FLAGGED:
        return IntelVerdict.MALICIOUS
    if report.status == ProviderStatus.AVAILABLE_CLEAN:
        return IntelVerdict.CLEAN
    return IntelVerdict.PROVIDER_UNAVAILABLE


def _initial_operational_status(provider: BaseThreatIntelProvider) -> str:
    if not provider.is_configured:
        return "UNCONFIGURED"
    if isinstance(provider, LocalCommunityFeedProvider):
        return "READY" if provider.feed_ready else "DEGRADED"
    return "READY"


class ThreatIntelAggregator:
    """Asynchronous orchestrator for multi-source threat intelligence, L1/L2 caching, and telemetry."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        cache: Optional[ThreatIntelCache] = None,
        repository: Optional[Any] = None,
        feed_store: Optional[LocalThreatFeedStore] = None,
    ):
        self.settings = settings or get_settings()
        self.cache = cache or get_threat_intel_cache(
            default_ttl_hours=self.settings.INTEL_CACHE_TTL_HOURS
        )
        self._repository = repository
        self.timeout_seconds = self.settings.INTEL_TIMEOUT_SECONDS
        self.feed_store = feed_store or LocalThreatFeedStore(self.settings)

        resilience_kwargs = {
            "connect_timeout_seconds": self.settings.INTEL_CONNECT_TIMEOUT_SECONDS,
            "read_timeout_seconds": self.settings.INTEL_TIMEOUT_SECONDS,
            "max_retries": self.settings.INTEL_MAX_RETRIES,
            "retry_base_delay_seconds": self.settings.INTEL_RETRY_BASE_DELAY_SECONDS,
            "default_cooldown_seconds": self.settings.INTEL_DEFAULT_COOLDOWN_SECONDS,
        }

        if is_valid_credential_value(self.settings.URLHAUS_API_KEY):
            urlhaus_provider: BaseThreatIntelProvider = URLhausClient(
                api_key=self.settings.URLHAUS_API_KEY,
                **resilience_kwargs,
            )
        else:
            urlhaus_provider = build_urlhaus_community_provider(self.feed_store, **resilience_kwargs)

        self.providers: List[BaseThreatIntelProvider] = [
            VirusTotalClient(
                api_key=self.settings.VIRUSTOTAL_API_KEY,
                **resilience_kwargs,
            ),
            GoogleWebRiskClient(
                api_key=(
                    self.settings.GOOGLE_WEB_RISK_API_KEY
                    if self.settings.GOOGLE_WEB_RISK_ENABLED
                    else None
                ),
                **resilience_kwargs,
            ),
            urlhaus_provider,
            PhishTankClient(
                api_key=(
                    self.settings.PHISHTANK_API_KEY
                    if self.settings.PHISHTANK_ENABLED
                    else None
                ),
                allow_unauthenticated=(
                    self.settings.PHISHTANK_ALLOW_UNAUTHENTICATED
                    if self.settings.PHISHTANK_ENABLED
                    else False
                ),
                user_agent=self.settings.PHISHTANK_USER_AGENT,
                **resilience_kwargs,
            ),
        ]
        if self.settings.OPENPHISH_ENABLED:
            self.providers.append(build_openphish_provider(self.feed_store, **resilience_kwargs))

        self._telemetry_lock = threading.Lock()
        self._telemetry: Dict[str, ProviderHealthTelemetry] = {
            provider.provider_name: ProviderHealthTelemetry(
                provider_name=provider.provider_name,
                provider_slug=ThreatIntelCache.generate_provider_slug(provider.provider_name),
                configured=provider.is_configured,
                auth_mode=provider.auth_mode,
                operational_status=_initial_operational_status(provider),
                cooldown_active=provider.is_in_cooldown,
                cooldown_remaining_seconds=round(provider.cooldown_remaining_seconds, 2),
            )
            for provider in self.providers
        }

    def set_repository(self, repository: Optional[Any]) -> None:
        """Bind or update the L2 Supabase repository at runtime."""
        self._repository = repository

    def _record_cache_hit(
        self,
        provider: BaseThreatIntelProvider,
        report: ProviderReport,
        cache_tier: str,
    ) -> None:
        effective = _effective_source_verdict(report)
        with self._telemetry_lock:
            current = self._telemetry[provider.provider_name]
            self._telemetry[provider.provider_name] = current.model_copy(
                update={
                    "configured": provider.is_configured,
                    "auth_mode": provider.auth_mode,
                    "operational_status": "COOLDOWN" if provider.is_in_cooldown else "HEALTHY",
                    "last_status": report.status,
                    "last_source_verdict": effective,
                    "last_successful_lookup": report.check_timestamp or current.last_successful_lookup,
                    "last_error_category": (
                        None
                        if report.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
                        else report.error_category
                    ),
                    "last_response_time_ms": report.response_time_ms,
                    "cooldown_active": provider.is_in_cooldown,
                    "cooldown_remaining_seconds": round(provider.cooldown_remaining_seconds, 2),
                    "cache_hits": current.cache_hits + 1,
                    "last_cache_result": cache_tier,
                }
            )

    def _record_upstream_outcome(
        self,
        provider: BaseThreatIntelProvider,
        report: ProviderReport,
        *,
        count_cache_miss: bool,
    ) -> None:
        effective = _effective_source_verdict(report)
        in_cooldown = provider.is_in_cooldown
        err_cat = report.error_category

        if not provider.is_configured or report.status == ProviderStatus.UNCONFIGURED:
            op_status = "UNCONFIGURED"
        elif in_cooldown or (err_cat and ("COOLDOWN" in err_cat or "RATE_LIMITED" in err_cat)):
            op_status = "COOLDOWN"
        elif report.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}:
            op_status = "HEALTHY"
        elif effective == IntelVerdict.UNKNOWN:
            op_status = "HEALTHY"
        else:
            op_status = "DEGRADED"

        is_success = (
            report.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED}
            or effective == IntelVerdict.UNKNOWN
        )

        with self._telemetry_lock:
            current = self._telemetry[provider.provider_name]
            self._telemetry[provider.provider_name] = current.model_copy(
                update={
                    "configured": provider.is_configured,
                    "auth_mode": provider.auth_mode,
                    "operational_status": op_status,
                    "last_status": report.status,
                    "last_source_verdict": effective,
                    "last_successful_lookup": (
                        report.check_timestamp if is_success else current.last_successful_lookup
                    ),
                    "last_error_category": None if report.status in {ProviderStatus.AVAILABLE_CLEAN, ProviderStatus.AVAILABLE_FLAGGED} else err_cat,
                    "last_response_time_ms": (
                        None
                        if (not provider.is_configured or report.status == ProviderStatus.UNCONFIGURED)
                        else report.response_time_ms
                    ),
                    "cooldown_active": in_cooldown,
                    "cooldown_remaining_seconds": round(provider.cooldown_remaining_seconds, 2),
                    "cache_misses": current.cache_misses + (1 if count_cache_miss else 0),
                    "last_cache_result": "MISS" if count_cache_miss else current.last_cache_result,
                }
            )

    def get_provider_health(self) -> List[ProviderHealthTelemetry]:
        """Return non-secret per-provider health, latency, cooldown, and cache telemetry."""
        snapshots: List[ProviderHealthTelemetry] = []
        with self._telemetry_lock:
            for provider in self.providers:
                entry = self._telemetry[provider.provider_name]
                in_cooldown = provider.is_in_cooldown
                remaining = round(provider.cooldown_remaining_seconds, 2)
                op_status = entry.operational_status
                if not provider.is_configured:
                    op_status = "UNCONFIGURED"
                elif in_cooldown:
                    op_status = "COOLDOWN"
                elif (
                    isinstance(provider, LocalCommunityFeedProvider)
                    and entry.last_status is None
                    and not in_cooldown
                ):
                    op_status = "READY" if provider.feed_ready else "DEGRADED"
                elif op_status == "COOLDOWN" and not in_cooldown:
                    op_status = "READY" if entry.last_status is None else "DEGRADED"

                updated = entry.model_copy(
                    update={
                        "configured": provider.is_configured,
                        "auth_mode": provider.auth_mode,
                        "operational_status": op_status,
                        "cooldown_active": in_cooldown,
                        "cooldown_remaining_seconds": remaining,
                    }
                )
                self._telemetry[provider.provider_name] = updated
                snapshots.append(updated)
        return snapshots

    async def _try_get_l2_cache(self, cache_key: str) -> Optional[ProviderReport]:
        """Read from L2 Supabase cache safely with a tight deadline to keep scans responsive."""
        if self._repository is None:
            return None
        try:
            return await asyncio.wait_for(
                self._repository.get_cached_intel(cache_key),
                timeout=0.6,
            )
        except Exception as exc:
            logger.warning("Threat intel L2 cache read failed cleanly: %s", type(exc).__name__)
            return None

    async def _try_store_l2_cache(
        self,
        *,
        cache_key: str,
        url_hash: str,
        report: ProviderReport,
        expires_at: datetime,
        provider_expires_at: Optional[datetime],
    ) -> None:
        """Persist cacheable report to L2 Supabase cache safely without breaking scans."""
        if self._repository is None:
            return
        try:
            await asyncio.wait_for(
                self._repository.upsert_cached_intel(
                    cache_key=cache_key,
                    canonical_url_hash=url_hash,
                    report=report,
                    expires_at=expires_at,
                    provider_expires_at=provider_expires_at,
                ),
                timeout=0.6,
            )
        except Exception as exc:
            logger.warning("Threat intel L2 cache write failed cleanly: %s", type(exc).__name__)

    async def _query_single_provider(
        self,
        provider: BaseThreatIntelProvider,
        canonical_url: str,
        client: httpx.AsyncClient,
        *,
        sanitized_lookup: bool = False,
        deadline_seconds: Optional[float] = None,
    ) -> ProviderReport:
        """Query an individual provider via L1 -> L2 -> External Provider with resilience."""
        # 1. Fail closed immediately when provider credentials are missing
        if not provider.is_configured:
            report = provider.create_unconfigured_report()
            self._record_upstream_outcome(provider, report, count_cache_miss=False)
            return report

        # Community snapshots are the cache. Skip L1/L2 so a refresh is visible on the next scan
        # and a missing snapshot cannot be stored as a clean API result.
        if isinstance(provider, LocalCommunityFeedProvider):
            try:
                raw_report = await provider.check_url(canonical_url, client=client)
                report = raw_report.model_copy(
                    update={
                        "sanitized_lookup": sanitized_lookup or raw_report.sanitized_lookup,
                        "source_verdict": _effective_source_verdict(raw_report),
                    }
                )
            except Exception as exc:
                report = ProviderReport(
                    provider_name=provider.provider_name,
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    response_time_ms=0,
                    threat_details=None,
                    check_timestamp=datetime.now(timezone.utc).isoformat(),
                    error_category=f"INTERNAL_TASK_ERROR_{type(exc).__name__.upper()}",
                    sanitized_lookup=sanitized_lookup,
                    raw_evidence=None,
                )
            self._record_upstream_outcome(provider, report, count_cache_miss=False)
            return report

        cache_key = ThreatIntelCache.generate_cache_key(canonical_url, provider.provider_name)
        url_hash = ThreatIntelCache.generate_url_hash(canonical_url)

        # 2. L1 In-Memory Cache lookup
        l1_cached = self.cache.get(canonical_url, provider.provider_name)
        if l1_cached is not None:
            hydrated = l1_cached.model_copy(
                update={
                    "from_cache": True,
                    "sanitized_lookup": sanitized_lookup or l1_cached.sanitized_lookup,
                    "source_verdict": _effective_source_verdict(l1_cached),
                }
            )
            self._record_cache_hit(provider, hydrated, "L1_HIT")
            return hydrated

        # 3. L2 Supabase PostgreSQL Cache lookup (falls back cleanly on outage)
        l2_cached = await self._try_get_l2_cache(cache_key)
        if l2_cached is not None and is_cacheable_report(l2_cached):
            self.cache.set(canonical_url, provider.provider_name, l2_cached)
            hydrated = l2_cached.model_copy(
                update={
                    "from_cache": True,
                    "sanitized_lookup": sanitized_lookup or l2_cached.sanitized_lookup,
                    "source_verdict": _effective_source_verdict(l2_cached),
                }
            )
            self._record_cache_hit(provider, hydrated, "L2_HIT")
            return hydrated

        # 4. Respect active provider cooldown without touching upstream or caches
        if provider.is_in_cooldown:
            cooldown_report = provider.create_cooldown_report().model_copy(
                update={"sanitized_lookup": sanitized_lookup}
            )
            self._record_upstream_outcome(provider, cooldown_report, count_cache_miss=False)
            return cooldown_report

        # 5. Query external feed under isolated timeout budget (allowing bounded single retry)
        default_deadline = min(
            8.0,
            self.timeout_seconds * (1 + max(0, int(self.settings.INTEL_MAX_RETRIES))) + 0.05,
        )
        provider_deadline = (
            max(0.05, min(default_deadline, float(deadline_seconds)))
            if deadline_seconds is not None
            else default_deadline
        )
        try:
            raw_report = await asyncio.wait_for(
                provider.check_url(canonical_url, client=client),
                timeout=provider_deadline,
            )
            report = raw_report.model_copy(
                update={
                    "sanitized_lookup": sanitized_lookup,
                    "source_verdict": _effective_source_verdict(raw_report),
                }
            )

            self._record_upstream_outcome(provider, report, count_cache_miss=True)

            if is_cacheable_report(report):
                now = datetime.now(timezone.utc)
                ttl_expires_at = now + timedelta(hours=self.settings.INTEL_CACHE_TTL_HOURS)
                provider_expires_at = parse_iso_utc(report.cache_expires_at)
                effective_expires_at = (
                    min(ttl_expires_at, provider_expires_at)
                    if provider_expires_at is not None
                    else ttl_expires_at
                )
                if effective_expires_at > now:
                    report = report.model_copy(
                        update={"cache_expires_at": effective_expires_at.isoformat()}
                    )
                    self.cache.set(canonical_url, provider.provider_name, report)
                    await self._try_store_l2_cache(
                        cache_key=cache_key,
                        url_hash=url_hash,
                        report=report,
                        expires_at=ttl_expires_at,
                        provider_expires_at=provider_expires_at,
                    )
            elif is_inactive_unknown_record(report):
                # Store inactive historical PhishTank records briefly in L1 only (never L2 or CLEAN)
                self.cache.set_inactive_record(
                    canonical_url,
                    provider.provider_name,
                    report,
                    ttl_seconds=self.settings.PHISHTANK_INACTIVE_CACHE_TTL_SECONDS,
                )

            return report

        except (asyncio.TimeoutError, TimeoutError):
            timeout_ms = int(self.timeout_seconds * 1000)
            timeout_report = provider.create_timeout_report(timeout_ms).model_copy(
                update={"sanitized_lookup": sanitized_lookup}
            )
            self._record_upstream_outcome(provider, timeout_report, count_cache_miss=True)
            return timeout_report

        except Exception as exc:
            error_report = ProviderReport(
                provider_name=provider.provider_name,
                status=ProviderStatus.ERROR,
                source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                response_time_ms=0,
                threat_details=None,
                check_timestamp=datetime.now(timezone.utc).isoformat(),
                error_category=f"INTERNAL_TASK_ERROR_{type(exc).__name__.upper()}",
                sanitized_lookup=sanitized_lookup,
                raw_evidence=None,
            )
            self._record_upstream_outcome(provider, error_report, count_cache_miss=True)
            return error_report

    async def inspect_url(
        self,
        canonical_url: str,
        client: Optional[httpx.AsyncClient] = None,
        *,
        sanitized_lookup: bool = False,
        deadline_seconds: Optional[float] = None,
    ) -> List[ProviderReport]:
        """Concurrently query operational threat intelligence providers for a sanitized URL."""
        async def _execute_with_optional_deadline(http_client: httpx.AsyncClient) -> List[Any]:
            tasks = [
                asyncio.create_task(
                    self._query_single_provider(
                        provider,
                        canonical_url,
                        http_client,
                        sanitized_lookup=sanitized_lookup,
                        deadline_seconds=deadline_seconds,
                    )
                )
                for provider in self.providers
            ]
            if deadline_seconds is None or not tasks:
                return await asyncio.gather(*tasks, return_exceptions=True)

            done, pending = await asyncio.wait(tasks, timeout=max(0.05, float(deadline_seconds)))
            for pending_task in pending:
                pending_task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

            ordered_results: List[Any] = []
            for idx, task in enumerate(tasks):
                if task in pending:
                    timeout_ms = int(round(max(0.05, float(deadline_seconds)) * 1000))
                    timeout_report = self.providers[idx].create_timeout_report(timeout_ms).model_copy(
                        update={"sanitized_lookup": sanitized_lookup}
                    )
                    self._record_upstream_outcome(self.providers[idx], timeout_report, count_cache_miss=True)
                    ordered_results.append(timeout_report)
                elif task in done:
                    try:
                        ordered_results.append(task.result())
                    except Exception as exc:
                        ordered_results.append(exc)
            return ordered_results

        if client is not None:
            results = await _execute_with_optional_deadline(client)
        else:
            default_budget = min(
                8.5,
                self.timeout_seconds * (1 + max(0, int(self.settings.INTEL_MAX_RETRIES))) + 1.0,
            )
            client_budget = (
                min(default_budget, float(deadline_seconds) + 0.5)
                if deadline_seconds is not None
                else default_budget
            )
            async with httpx.AsyncClient(timeout=client_budget) as local_client:
                results = await _execute_with_optional_deadline(local_client)

        reports: List[ProviderReport] = []
        for i, res in enumerate(results):
            provider = self.providers[i]
            if isinstance(res, ProviderReport):
                reports.append(res)
            elif isinstance(res, Exception):
                err_report = ProviderReport(
                    provider_name=provider.provider_name,
                    status=ProviderStatus.ERROR,
                    source_verdict=IntelVerdict.PROVIDER_UNAVAILABLE,
                    response_time_ms=0,
                    threat_details=None,
                    check_timestamp=datetime.now(timezone.utc).isoformat(),
                    error_category=f"UNHANDLED_{type(res).__name__.upper()}",
                    sanitized_lookup=sanitized_lookup,
                    raw_evidence=None,
                )
                self._record_upstream_outcome(provider, err_report, count_cache_miss=True)
                reports.append(err_report)

        return reports

    @staticmethod
    def aggregate_verdict(reports: Sequence[ProviderReport]) -> IntelVerdict:
        """Aggregate provider outcomes into a 5-state IntelVerdict without optimistic assumptions.

        Rules enforced:
        - Any MALICIOUS report overrides clean reports -> MALICIOUS.
        - Else any SUSPICIOUS report -> SUSPICIOUS.
        - Else any UNKNOWN report -> UNKNOWN (never treated as CLEAN).
        - UNCONFIGURED providers are omitted from the CLEAN quorum. They are not CLEAN,
          and missing Google Web Risk or PhishTank credentials do not by themselves block R1.
        - ERROR and TIMEOUT stay in the quorum, so a failed provider cannot be ignored.
        - CLEAN only when at least 2 participating providers returned CLEAN and none of
          those participating providers returned anything else.
        - One CLEAN provider, or CLEAN mixed with ERROR/TIMEOUT, resolves to UNKNOWN.
        - No participating providers -> PROVIDER_UNAVAILABLE.
        """
        if not reports:
            return IntelVerdict.PROVIDER_UNAVAILABLE

        verdicts = [_effective_source_verdict(report) for report in reports]

        if IntelVerdict.MALICIOUS in verdicts:
            return IntelVerdict.MALICIOUS
        if IntelVerdict.SUSPICIOUS in verdicts:
            return IntelVerdict.SUSPICIOUS
        if IntelVerdict.UNKNOWN in verdicts:
            return IntelVerdict.UNKNOWN

        participating = [
            verdict
            for report, verdict in zip(reports, verdicts)
            if report.status != ProviderStatus.UNCONFIGURED
        ]
        if not participating:
            return IntelVerdict.PROVIDER_UNAVAILABLE
        if all(verdict == IntelVerdict.PROVIDER_UNAVAILABLE for verdict in participating):
            return IntelVerdict.PROVIDER_UNAVAILABLE
        if len(participating) >= 2 and all(verdict == IntelVerdict.CLEAN for verdict in participating):
            return IntelVerdict.CLEAN

        # Single clean provider or partial provider failure cannot prove safety.
        return IntelVerdict.UNKNOWN

    @staticmethod
    def is_flagged(reports: List[ProviderReport]) -> bool:
        """Return True if at least one threat feed confirmed target as active threat."""
        return any(r.status == ProviderStatus.AVAILABLE_FLAGGED for r in reports)

    @staticmethod
    def get_flagged_providers(reports: List[ProviderReport]) -> List[str]:
        """Return names of all providers that flagged the URL as malicious or suspicious."""
        return [r.provider_name for r in reports if r.status == ProviderStatus.AVAILABLE_FLAGGED]

    @staticmethod
    def get_threat_summaries(reports: List[ProviderReport]) -> List[str]:
        """Extract all human-readable threat descriptions from flagged reports."""
        return [
            r.threat_details
            for r in reports
            if r.status == ProviderStatus.AVAILABLE_FLAGGED and r.threat_details
        ]
