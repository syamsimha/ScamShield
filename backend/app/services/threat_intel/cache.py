"""Phase 5 / Phase B.4 L1 In-Memory Threat Intelligence TTL Cache for ScamShield AI.

Security & Architectural Mandates:
- Strictly local and in-memory (<1ms lookups).
- Keyed deterministically by SHA-256(canonical_url) + '_' + provider_slug.
- Enforces configurable TTL expiration and honors shorter upstream provider expiry
  (such as Google Web Risk expireTime).
- Hydrates cached hits with from_cache=True and cache_expires_at metadata.
- Never caches TIMEOUT, ERROR, UNCONFIGURED, INVALID_CREDENTIALS, or active cooldown responses.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import threading
from typing import Dict, Optional

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.schemas.threat_intelligence import ProviderReport

_CACHEABLE_STATUSES = frozenset(
    {
        ProviderStatus.AVAILABLE_CLEAN,
        ProviderStatus.AVAILABLE_FLAGGED,
    }
)


def parse_iso_utc(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 UTC timestamp string safely, returning None on invalid input."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_cacheable_report(report: ProviderReport) -> bool:
    """Return True strictly for definitive, non-error provider verdicts safe for TTL caching."""
    if report.status not in _CACHEABLE_STATUSES:
        return False
    if report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE:
        return False
    if report.source_verdict == IntelVerdict.UNKNOWN:
        return False
    if report.error_category:
        lowered = report.error_category.lower()
        if any(
            blocked in lowered
            for blocked in ("timeout", "error", "invalid_credentials", "cooldown", "rate_limited")
        ):
            return False
    return True


def is_inactive_unknown_record(report: ProviderReport) -> bool:
    """Return True strictly for PhishTank inactive historical records preserved as UNKNOWN in L1 only."""
    return (
        report.provider_name == "PhishTank"
        and report.status == ProviderStatus.ERROR
        and report.source_verdict == IntelVerdict.UNKNOWN
        and report.error_category == "PHISHTANK_INACTIVE_RECORD"
    )


@dataclass(frozen=True)
class CachedIntelEntry:
    """Internal cache entry wrapping a provider report with expiration metadata."""

    cache_key: str
    provider_name: str
    report: ProviderReport
    cached_at: datetime
    expires_at: datetime

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """Check if cached entry has exceeded its TTL window."""
        current_time = now or datetime.now(timezone.utc)
        return current_time >= self.expires_at


class ThreatIntelCache:
    """Thread-safe L1 in-memory TTL cache for threat intelligence provider lookups."""

    DEFAULT_TTL_HOURS: int = 2

    def __init__(self, default_ttl_hours: int = DEFAULT_TTL_HOURS):
        self.default_ttl_seconds = int(default_ttl_hours * 3600)
        self._cache: Dict[str, CachedIntelEntry] = {}
        self._lock = threading.Lock()

    @staticmethod
    def generate_url_hash(canonical_url: str) -> str:
        """Compute canonical SHA-256 hex digest for stable L1/L2 cache keying."""
        return hashlib.sha256(canonical_url.strip().encode("utf-8")).hexdigest()

    @staticmethod
    def generate_provider_slug(provider_name: str) -> str:
        """Compute stable lowercase underscore slug for a provider name."""
        return provider_name.strip().lower().replace(" ", "_")

    @classmethod
    def generate_cache_key(cls, canonical_url: str, provider_name: str) -> str:
        """Deterministically calculate cache key: SHA-256(canonical_url) + '_' + provider_slug."""
        url_hash = cls.generate_url_hash(canonical_url)
        provider_slug = cls.generate_provider_slug(provider_name)
        return f"{url_hash}_{provider_slug}"

    def get(self, canonical_url: str, provider_name: str) -> Optional[ProviderReport]:
        """Retrieve cached provider report hydrated with from_cache=True if non-expired."""
        key = self.generate_cache_key(canonical_url, provider_name)
        now = datetime.now(timezone.utc)

        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None

            if entry.is_expired(now):
                del self._cache[key]
                return None

            return entry.report.model_copy(
                update={
                    "from_cache": True,
                    "cache_expires_at": entry.expires_at.isoformat(),
                }
            )

    def set(
        self,
        canonical_url: str,
        provider_name: str,
        report: ProviderReport,
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """Store cacheable provider lookup result while respecting upstream expiry bounds."""
        if not is_cacheable_report(report):
            return

        key = self.generate_cache_key(canonical_url, provider_name)
        now = datetime.now(timezone.utc)
        duration = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        expires_at = now + timedelta(seconds=duration)

        provider_expires_at = parse_iso_utc(report.cache_expires_at)
        if provider_expires_at is not None:
            if provider_expires_at <= now:
                return
            expires_at = min(expires_at, provider_expires_at)

        stored_report = report.model_copy(
            update={
                "cache_expires_at": expires_at.isoformat(),
            }
        )

        entry = CachedIntelEntry(
            cache_key=key,
            provider_name=provider_name,
            report=stored_report,
            cached_at=now,
            expires_at=expires_at,
        )

        with self._lock:
            self._cache[key] = entry

    def set_inactive_record(
        self,
        canonical_url: str,
        provider_name: str,
        report: ProviderReport,
        ttl_seconds: int = 900,
    ) -> None:
        """Cache a PhishTank inactive historical record strictly in L1 while preserving UNKNOWN/ERROR."""
        if not is_inactive_unknown_record(report):
            return
        key = self.generate_cache_key(canonical_url, provider_name)
        now = datetime.now(timezone.utc)
        bounded_ttl = max(60, min(3600, int(ttl_seconds)))
        expires_at = now + timedelta(seconds=bounded_ttl)
        stored_report = report.model_copy(
            update={"cache_expires_at": expires_at.isoformat()}
        )
        entry = CachedIntelEntry(
            cache_key=key,
            provider_name=provider_name,
            report=stored_report,
            cached_at=now,
            expires_at=expires_at,
        )
        with self._lock:
            self._cache[key] = entry

    def cleanup_expired(self) -> int:
        """Evict all expired entries and return the count of removed items."""
        now = datetime.now(timezone.utc)
        evicted = 0

        with self._lock:
            keys_to_remove = [
                k for k, entry in self._cache.items() if entry.is_expired(now)
            ]
            for k in keys_to_remove:
                del self._cache[k]
                evicted += 1

        return evicted

    def clear(self) -> None:
        """Purge all entries from the cache."""
        with self._lock:
            self._cache.clear()

    def size(self) -> int:
        """Return total active entries in cache."""
        with self._lock:
            return len(self._cache)


_global_threat_intel_cache: Optional[ThreatIntelCache] = None


def get_threat_intel_cache(default_ttl_hours: int = 2) -> ThreatIntelCache:
    """Retrieve or initialize the global threat intelligence cache singleton."""
    global _global_threat_intel_cache
    if _global_threat_intel_cache is None:
        _global_threat_intel_cache = ThreatIntelCache(default_ttl_hours=default_ttl_hours)
    return _global_threat_intel_cache
