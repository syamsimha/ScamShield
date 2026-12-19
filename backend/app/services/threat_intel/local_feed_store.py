"""Local ingestion for public community threat feeds.

Downloads are limited to the fixed OpenPhish and URLhaus publication URLs.
A lookup never reports CLEAN unless that feed has a successful, in-date snapshot.
Positive matches from an older snapshot still flag; stale snapshots cannot clear a URL.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
from typing import Dict, Optional
from urllib.parse import urljoin, urlsplit
import asyncio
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


def feed_match_key(url: str) -> str:
    """Normalize a URL for exact community-feed membership tests."""
    if not url or not isinstance(url, str):
        return ""
    candidate = url.strip()
    if not candidate or candidate.startswith("#"):
        return ""
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port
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


class LocalThreatFeedStore:
    """In-memory community feed snapshots shared by local providers."""

    def __init__(self, settings: Optional[Settings] = None):
        self.settings = settings or get_settings()
        self._snapshots: Dict[str, FeedSnapshot] = {}
        self._errors: Dict[str, str] = {}
        self._lock = asyncio.Lock()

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
        """True only when a successful snapshot is young enough to support a negative result."""
        snap = self._snapshots.get(feed_id)
        if snap is None or snap.entry_count <= 0:
            return False
        current = now or datetime.now(timezone.utc)
        age = (current - snap.fetched_at).total_seconds()
        return age <= float(self.settings.THREAT_FEED_MAX_AGE_SECONDS)

    def lookup(self, feed_id: str, url: str, now: Optional[datetime] = None) -> FeedLookup:
        snap = self._snapshots.get(feed_id)
        if snap is None or snap.entry_count <= 0:
            return FeedLookup(state="UNAVAILABLE", error_category="FEED_NOT_LOADED")

        fetched = snap.fetched_at.isoformat()
        key = feed_match_key(url)
        if key and key in snap.match_keys:
            return FeedLookup(
                state="MATCH",
                entry_count=snap.entry_count,
                fetched_at=fetched,
                source_url=snap.source_url,
            )

        current = now or datetime.now(timezone.utc)
        age = (current - snap.fetched_at).total_seconds()
        if age > float(self.settings.THREAT_FEED_MAX_AGE_SECONDS):
            return FeedLookup(
                state="STALE",
                error_category="FEED_STALE",
                entry_count=snap.entry_count,
                fetched_at=fetched,
                source_url=snap.source_url,
            )
        return FeedLookup(
            state="ABSENT",
            entry_count=snap.entry_count,
            fetched_at=fetched,
            source_url=snap.source_url,
        )

    def install_snapshot(
        self,
        feed_id: str,
        lines: str,
        *,
        source_url: str,
        fetched_at: Optional[datetime] = None,
    ) -> FeedSnapshot:
        """Install an already-downloaded feed body. Used by tests and by refresh."""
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
        return snap

    async def refresh(self, feed_id: str, client: Optional[httpx.AsyncClient] = None) -> FeedSnapshot:
        specs = self.feed_specs()
        if feed_id not in specs:
            raise ValueError(f"UNKNOWN_FEED_{feed_id}")
        source_url = specs[feed_id]
        if not _is_allowed_feed_url(source_url):
            self._errors[feed_id] = "FEED_URL_NOT_ALLOWLISTED"
            raise ValueError("FEED_URL_NOT_ALLOWLISTED")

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

    async def refresh_all(self) -> Dict[str, str]:
        """Refresh every configured public feed. One failure does not cancel the others."""
        outcomes: Dict[str, str] = {}
        async with self._lock:
            for feed_id in self.feed_specs():
                try:
                    snap = await self.refresh(feed_id)
                    outcomes[feed_id] = f"LOADED:{snap.entry_count}"
                except Exception as exc:
                    category = self._errors.get(feed_id) or type(exc).__name__
                    outcomes[feed_id] = f"FAILED:{category}"
                    logger.warning("Community feed refresh failed feed=%s category=%s", feed_id, category)
        return outcomes


def _parse_feed_lines(body: str) -> set[str]:
    """Parse OpenPhish/URLhaus text lines and URLhaus CSV rows that contain a URL column."""
    keys: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        candidate = stripped
        if "," in stripped:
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


class CommunityFeedScheduler:
    """Background refresh loop. It does not run during test startup."""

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
                await self.store.refresh_all()
            except Exception as exc:
                logger.warning("Community feed scheduler error: %s", type(exc).__name__)
            try:
                await asyncio.sleep(self.settings.THREAT_FEED_REFRESH_SECONDS)
            except asyncio.CancelledError:
                raise
