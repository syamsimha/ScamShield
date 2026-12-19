"""Local ingestion and persistent caching for public community threat feeds (OpenPhish and URLhaus).

Security & Accuracy Mandates:
- Downloads are restricted strictly to allowlisted HTTPS feed URLs (SSRF-safe).
- Bounded redirect following (max 2 hops) verifies every redirect Location against the allowlist.
- Enforces response byte limits and URL validation; rejects malformed entries cleanly.
- Persists last-known-good feed snapshots atomically to disk (outside test mode unless configured)
  so restarts or temporary upstream outages preserve cached intelligence while tracking age.
- Coalesces simultaneous refresh requests per feed to avoid duplicate network downloads.
- Never fabricates CLEAN when a feed is unloaded, stale, or unavailable (returns PROVIDER_UNAVAILABLE).
- Positive matches from older snapshots still flag malicious targets; stale snapshots cannot assert absence.
"""

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlsplit
import httpx

from app.core.config import Settings, get_settings
from app.services.threat_intel.base import is_valid_credential_value

logger = logging.getLogger(__name__)

FEED_URLHAUS = "urlhaus"
FEED_OPENPHISH = "openphish"

_MAX_FEED_BYTES = 25 * 1024 * 1024
_MAX_FEED_ENTRIES = 400_000


@dataclass(frozen=True)
class FeedSnapshot:
    """One successful community-feed download."""

    feed_id: str
    source_url: str
    fetched_at: datetime
    match_keys: frozenset[str]
    entry_count: int


@dataclass(frozen=True)
class FeedLookup:
    """Result of comparing one URL with a local snapshot."""

    state: str
    error_category: Optional[str] = None
    entry_count: int = 0
    fetched_at: Optional[str] = None
    source_url: Optional[str] = None
    cache_age_seconds: Optional[int] = None
    feed_availability: str = "UNAVAILABLE"
    last_refresh_error: Optional[str] = None


def feed_match_key(url: str) -> str:
    """Normalize a URL cleanly for exact community-feed membership checks without substring matching."""
    if not url or not isinstance(url, str):
        return ""
    candidate = url.strip()
    if not candidate or candidate.startswith("#"):
        return ""
    if any(ch.isspace() or ord(ch) < 32 for ch in candidate):
        return ""
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    if not host or "." not in host and host != "localhost":
        # Require dotted hostname or valid IP/host to reject broken feed fragments
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port and not (
        (parsed.scheme.lower() == "http" and port == 80)
        or (parsed.scheme.lower() == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    key = f"{parsed.scheme.lower()}://{host}{path}"
    if parsed.query:
        key = f"{key}?{parsed.query}"
    return key


def _is_allowed_feed_url(url: str) -> bool:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "/").rstrip("/") or "/"
    if host == "openphish.com" and path == "/feed.txt":
        return True
    if host == "raw.githubusercontent.com" and path.startswith("/openphish/public_feed/") and path.endswith("/feed.txt"):
        return True
    if host == "urlhaus.abuse.ch" and path in {"/downloads/text_online", "/downloads/text"}:
        return True
    if host == "urlhaus-api.abuse.ch" and path.startswith("/v1/urls/recent"):
        return True
    return False


def _parse_feed_lines(body: str) -> set[str]:
    """Parse OpenPhish/URLhaus text lines and URLhaus CSV/JSON URLs cleanly, skipping malformed lines."""
    keys: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        candidate = stripped
        if "," in stripped and not stripped.lower().startswith("http"):
            parts = [part.strip().strip('"') for part in stripped.split(",")]
            http_parts = [part for part in parts if part.lower().startswith("http")]
            if not http_parts:
                continue
            candidate = http_parts[0]
        key = feed_match_key(candidate)
        if not key:
            continue
        keys.add(key)
        if len(keys) >= _MAX_FEED_ENTRIES:
            break
    return keys


class LocalThreatFeedStore:
    """In-memory and optional disk-backed community feed snapshot store."""

    def __init__(self, settings: Optional[Settings] = None):
        self.settings = settings or get_settings()
        self._snapshots: Dict[str, FeedSnapshot] = {}
        self._errors: Dict[str, str] = {}
        self._lock = asyncio.Lock()
        self._feed_locks: Dict[str, asyncio.Lock] = {}
        self._cache_dir = self._resolve_cache_dir()
        if self._cache_dir is not None:
            self._load_persisted_snapshots()

    def _resolve_cache_dir(self) -> Optional[Path]:
        configured = (self.settings.THREAT_FEED_CACHE_DIR or "").strip()
        if configured:
            return Path(configured)
        if self.settings.is_testing or "PYTEST_CURRENT_TEST" in os.environ:
            return None
        backend_root = Path(__file__).resolve().parents[3]
        return backend_root / ".cache" / "threat_feeds"

    def _get_feed_lock(self, feed_id: str) -> asyncio.Lock:
        lock = self._feed_locks.get(feed_id)
        if lock is None:
            lock = asyncio.Lock()
            self._feed_locks[feed_id] = lock
        return lock

    def _persist_snapshot(self, snap: FeedSnapshot) -> None:
        if self._cache_dir is None:
            return
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            target = self._cache_dir / f"{snap.feed_id}.json"
            tmp = self._cache_dir / f"{snap.feed_id}.{os.getpid()}.tmp"
            payload = {
                "feed_id": snap.feed_id,
                "source_url": snap.source_url,
                "fetched_at": snap.fetched_at.isoformat(),
                "urls": sorted(snap.match_keys),
            }
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp, target)
        except Exception as exc:
            logger.warning("Failed to persist feed cache %s cleanly: %s", snap.feed_id, type(exc).__name__)

    def _load_persisted_snapshots(self) -> None:
        if self._cache_dir is None or not self._cache_dir.is_dir():
            return
        for feed_id in self.feed_specs():
            cache_file = self._cache_dir / f"{feed_id}.json"
            if not cache_file.is_file():
                continue
            try:
                data = json.loads(cache_file.read_text(encoding="utf-8"))
                urls = data.get("urls") or []
                fetched_raw = str(data.get("fetched_at") or "")
                source_url = str(data.get("source_url") or self.feed_specs()[feed_id])
                if not isinstance(urls, list) or not fetched_raw:
                    continue
                fetched_dt = datetime.fromisoformat(fetched_raw.replace("Z", "+00:00"))
                if fetched_dt.tzinfo is None:
                    fetched_dt = fetched_dt.replace(tzinfo=timezone.utc)
                keys = frozenset(k for k in (feed_match_key(str(u)) for u in urls) if k)
                if not keys:
                    continue
                self._snapshots[feed_id] = FeedSnapshot(
                    feed_id=feed_id,
                    source_url=source_url,
                    fetched_at=fetched_dt,
                    match_keys=keys,
                    entry_count=len(keys),
                )
            except Exception as exc:
                logger.warning("Ignoring corrupt cached feed %s: %s", feed_id, type(exc).__name__)

    def feed_specs(self) -> Dict[str, str]:
        urlhaus_target = (
            self.settings.URLHAUS_RECENT_API_URL
            if is_valid_credential_value(self.settings.URLHAUS_API_KEY)
            else self.settings.URLHAUS_FEED_URL
        )
        return {
            FEED_URLHAUS: urlhaus_target,
            FEED_OPENPHISH: self.settings.OPENPHISH_FEED_URL,
        }

    def snapshot(self, feed_id: str) -> Optional[FeedSnapshot]:
        return self._snapshots.get(feed_id)

    def last_error(self, feed_id: str) -> Optional[str]:
        return self._errors.get(feed_id)

    def can_assert_absence(self, feed_id: str, now: Optional[datetime] = None) -> bool:
        """True only when a non-empty snapshot is fresh enough to assert absence."""
        snap = self._snapshots.get(feed_id)
        if snap is None or snap.entry_count <= 0:
            return False
        current = now or datetime.now(timezone.utc)
        age = (current - snap.fetched_at).total_seconds()
        return age <= float(self.settings.THREAT_FEED_MAX_AGE_SECONDS)

    def get_feed_status(self, feed_id: str, now: Optional[datetime] = None) -> Dict[str, Any]:
        """Return safe non-secret operational metadata for a community threat feed."""
        snap = self._snapshots.get(feed_id)
        err = self._errors.get(feed_id)
        current = now or datetime.now(timezone.utc)
        if snap is None or snap.entry_count <= 0:
            return {
                "feed_id": feed_id,
                "initialized": False,
                "availability": "UNAVAILABLE" if err else "NOT_INITIALIZED",
                "entry_count": 0,
                "fetched_at": None,
                "cache_age_seconds": None,
                "fresh": False,
                "refresh_interval_seconds": int(self.settings.THREAT_FEED_REFRESH_SECONDS),
                "source_url": self.feed_specs().get(feed_id),
                "last_error": err,
            }
        age_seconds = max(0, int((current - snap.fetched_at).total_seconds()))
        fresh = age_seconds <= float(self.settings.THREAT_FEED_MAX_AGE_SECONDS)
        return {
            "feed_id": feed_id,
            "initialized": True,
            "availability": "AVAILABLE" if fresh else "STALE_CACHE",
            "entry_count": snap.entry_count,
            "fetched_at": snap.fetched_at.isoformat(),
            "cache_age_seconds": age_seconds,
            "fresh": fresh,
            "refresh_interval_seconds": int(self.settings.THREAT_FEED_REFRESH_SECONDS),
            "source_url": snap.source_url,
            "last_error": err,
        }

    def lookup(self, feed_id: str, url: str, now: Optional[datetime] = None) -> FeedLookup:
        snap = self._snapshots.get(feed_id)
        err = self._errors.get(feed_id)
        if snap is None or snap.entry_count <= 0:
            return FeedLookup(
                state="UNAVAILABLE",
                error_category=err or "FEED_NOT_LOADED",
                feed_availability="UNAVAILABLE" if err else "NOT_INITIALIZED",
                last_refresh_error=err,
            )

        current = now or datetime.now(timezone.utc)
        age_seconds = max(0, int((current - snap.fetched_at).total_seconds()))
        is_fresh = age_seconds <= float(self.settings.THREAT_FEED_MAX_AGE_SECONDS)
        fetched = snap.fetched_at.isoformat()

        key = feed_match_key(url)
        if key and key in snap.match_keys:
            return FeedLookup(
                state="MATCH",
                entry_count=snap.entry_count,
                fetched_at=fetched,
                source_url=snap.source_url,
                cache_age_seconds=age_seconds,
                feed_availability="AVAILABLE" if is_fresh else "MATCH_FROM_STALE_CACHE",
                last_refresh_error=err,
            )

        if not is_fresh:
            return FeedLookup(
                state="STALE",
                error_category="FEED_STALE",
                entry_count=snap.entry_count,
                fetched_at=fetched,
                source_url=snap.source_url,
                cache_age_seconds=age_seconds,
                feed_availability="STALE_CACHE",
                last_refresh_error=err,
            )

        return FeedLookup(
            state="ABSENT",
            entry_count=snap.entry_count,
            fetched_at=fetched,
            source_url=snap.source_url,
            cache_age_seconds=age_seconds,
            feed_availability="AVAILABLE",
            last_refresh_error=err,
        )

    def install_snapshot(
        self,
        feed_id: str,
        lines: str,
        *,
        source_url: str,
        fetched_at: Optional[datetime] = None,
    ) -> FeedSnapshot:
        """Install an already-downloaded feed body into memory & atomic disk cache."""
        keys = _parse_feed_lines(lines)
        if not keys:
            raise ValueError("FEED_EMPTY")
        snap = FeedSnapshot(
            feed_id=feed_id,
            source_url=source_url,
            fetched_at=fetched_at or datetime.now(timezone.utc),
            match_keys=frozenset(keys),
            entry_count=len(keys),
        )
        self._snapshots[feed_id] = snap
        self._errors.pop(feed_id, None)
        self._persist_snapshot(snap)
        return snap

    async def refresh(
        self,
        feed_id: str,
        client: Optional[httpx.AsyncClient] = None,
        *,
        force: bool = True,
    ) -> FeedSnapshot:
        """Safely download and validate a feed, coalescing simultaneous requests & preserving last good cache."""
        specs = self.feed_specs()
        if feed_id not in specs:
            raise ValueError(f"UNKNOWN_FEED_{feed_id}")
        source_url = specs[feed_id]
        if not _is_allowed_feed_url(source_url):
            self._errors[feed_id] = "FEED_URL_NOT_ALLOWLISTED"
            raise ValueError("FEED_URL_NOT_ALLOWLISTED")

        call_started_at = datetime.now(timezone.utc)
        lock = self._get_feed_lock(feed_id)
        async with lock:
            existing = self._snapshots.get(feed_id)
            if existing is not None:
                if existing.fetched_at >= call_started_at:
                    # Another concurrent coroutine finished downloading while we waited for the lock
                    return existing
                if not force:
                    age = (datetime.now(timezone.utc) - existing.fetched_at).total_seconds()
                    if age < float(self.settings.THREAT_FEED_REFRESH_SECONDS):
                        return existing

            owns_client = client is None
            http = client or httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.THREAT_FEED_HTTP_TIMEOUT_SECONDS),
                follow_redirects=False,
            )
            current_url = source_url
            response: Optional[httpx.Response] = None
            try:
                for _hop in range(3):
                    headers = {
                        "Accept": "application/json, text/plain",
                        "User-Agent": self.settings.THREAT_FEED_USER_AGENT,
                    }
                    parsed_current = urlsplit(current_url)
                    if (
                        feed_id == FEED_URLHAUS
                        and (parsed_current.hostname or "").lower() == "urlhaus-api.abuse.ch"
                        and is_valid_credential_value(self.settings.URLHAUS_API_KEY)
                        and self.settings.URLHAUS_API_KEY
                    ):
                        headers["Auth-Key"] = self.settings.URLHAUS_API_KEY.strip()

                    response = await http.get(
                        current_url,
                        headers=headers,
                        follow_redirects=False,
                    )
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location") or response.headers.get("Location")
                        if not location:
                            self._errors[feed_id] = f"FEED_HTTP_{response.status_code}"
                            raise ValueError(self._errors[feed_id])
                        next_url = urljoin(current_url, location.strip())
                        if not _is_allowed_feed_url(next_url):
                            self._errors[feed_id] = "FEED_REDIRECT_BLOCKED"
                            raise ValueError("FEED_REDIRECT_BLOCKED")
                        current_url = next_url
                        continue
                    break
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                self._errors[feed_id] = f"FEED_DOWNLOAD_{type(exc).__name__.upper()}"
                raise
            finally:
                if owns_client:
                    await http.aclose()

            if response is None or response.status_code != 200:
                code = response.status_code if response is not None else "NO_RESPONSE"
                self._errors[feed_id] = f"FEED_HTTP_{code}"
                raise ValueError(self._errors[feed_id])

            raw = response.content
            if len(raw) > _MAX_FEED_BYTES:
                self._errors[feed_id] = "FEED_TOO_LARGE"
                raise ValueError("FEED_TOO_LARGE")

            text = raw.decode("utf-8", errors="replace")
            if text.lstrip().startswith("{"):
                try:
                    payload = json.loads(text)
                except ValueError:
                    self._errors[feed_id] = "FEED_INVALID_JSON"
                    raise ValueError("FEED_INVALID_JSON") from None
                if isinstance(payload, dict) and isinstance(payload.get("urls"), list):
                    text = "\n".join(
                        str(item.get("url"))
                        for item in payload["urls"]
                        if isinstance(item, dict) and isinstance(item.get("url"), str)
                    )

            try:
                snap = self.install_snapshot(feed_id, text, source_url=source_url)
            except ValueError:
                self._errors[feed_id] = "FEED_EMPTY"
                raise
            logger.info(
                "Community feed ingested feed=%s entries=%s",
                feed_id,
                snap.entry_count,
            )
            return snap

    async def refresh_all(self, *, force: bool = True) -> Dict[str, str]:
        """Refresh every configured public feed cleanly without allowing one failure to cancel others."""
        outcomes: Dict[str, str] = {}
        async with self._lock:
            for feed_id in self.feed_specs():
                try:
                    snap = await self.refresh(feed_id, force=force)
                    outcomes[feed_id] = f"LOADED:{snap.entry_count}"
                except Exception as exc:
                    category = self._errors.get(feed_id) or type(exc).__name__
                    outcomes[feed_id] = f"FAILED:{category}"
                    logger.warning("Community feed refresh failed feed=%s category=%s", feed_id, category)
        return outcomes


class CommunityFeedScheduler:
    """Periodic background refresh loop disabled automatically during test runs."""

    def __init__(self, store: LocalThreatFeedStore, settings: Optional[Settings] = None):
        self.store = store
        self.settings = settings or store.settings
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._task = asyncio.create_task(self._run(), name="community-feed-refresh")

    async def stop(self) -> None:
        task = self._task
        self._task = None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _run(self) -> None:
        while True:
            try:
                await self.store.refresh_all(force=False)
            except Exception as exc:
                logger.warning("Community feed scheduler error: %s", type(exc).__name__)
            try:
                await asyncio.sleep(self.settings.THREAT_FEED_REFRESH_SECONDS)
            except asyncio.CancelledError:
                raise
