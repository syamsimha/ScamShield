"""Comprehensive mocked verification suite for the official OpenPhish Community Feed integration."""

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import httpx
import pytest

from app.core.config import Settings
from app.core.dependencies import require_authenticated_user
from app.core.scan_rate_limit import scan_rate_limiter
from app.main import create_application
from app.schemas.auth import AuthenticatedPrincipal
from app.schemas.enums import AccountStatus, IntelVerdict, ProviderStatus, UserRole
from app.services.threat_intel.local_feed_store import (
    FEED_OPENPHISH,
    LocalThreatFeedStore,
    feed_match_key,
)


def _openphish_settings(tmp_path=None, **overrides) -> Settings:
    base = {
        "ENVIRONMENT": "test",
        "OPENPHISH_ENABLED": True,
        "OPENPHISH_FEED_URL": "https://openphish.com/feed.txt",
        "THREAT_FEED_REFRESH_SECONDS": 43200,
        "THREAT_FEED_MAX_AGE_SECONDS": 129600,
        "THREAT_FEED_CACHE_DIR": str(tmp_path) if tmp_path is not None else None,
        "GOOGLE_WEB_RISK_ENABLED": False,
        "PHISHTANK_ENABLED": False,
        "URLHAUS_API_KEY": None,
        "VIRUSTOTAL_API_KEY": None,
    }
    base.update(overrides)
    return Settings(**base)


def test_default_openphish_refresh_interval_is_12_hours():
    default_settings = Settings(ENVIRONMENT="test")
    assert default_settings.THREAT_FEED_REFRESH_SECONDS == 43200
    assert default_settings.OPENPHISH_FEED_URL == "https://openphish.com/feed.txt"
    assert default_settings.OPENPHISH_ENABLED is True


def test_exact_normalized_url_matching_avoids_substring_false_positives():
    # Normalizes default ports, trailing slash, lowercase host while keeping exact path case & query params
    assert feed_match_key("https://Evil-Phish.Example:443/Login/?a=1") == "https://evil-phish.example/Login?a=1"
    assert feed_match_key("https://evil-phish.example/Login?a=1") != feed_match_key("https://evil-phish.example/login?a=1")
    assert feed_match_key("https://evil-phish.example/Login?a=1") != feed_match_key("https://evil-phish.example/Login?a=2")
    # Rejects malformed URLs with whitespace, invalid scheme, or bare fragments
    assert feed_match_key("http://bad host.com/login") == ""
    assert feed_match_key("ftp://evil.com/phish") == ""
    assert feed_match_key("not-a-valid-entry") == ""


@pytest.mark.asyncio
async def test_openphish_download_malformed_filtering_disk_cache_and_matching(tmp_path):
    feed_body = "\n".join([
        "# Official OpenPhish Community Feed header",
        "",
        "ftp://ignored-scheme.example/login",
        "http://bad url with spaces.example/login",
        "not-a-url",
        "https://Evil-Login.Example:443/auth/",
        "http://credential-harvest.test/verify?id=42",
    ])

    async def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://openphish.com/feed.txt"
        return httpx.Response(200, text=feed_body)

    settings = _openphish_settings(tmp_path)
    store = LocalThreatFeedStore(settings)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        snap = await store.refresh(FEED_OPENPHISH, client=client)

    assert snap.entry_count == 2
    assert store.lookup(FEED_OPENPHISH, "https://evil-login.example/auth").state == "MATCH"
    assert store.lookup(FEED_OPENPHISH, "http://credential-harvest.test/verify?id=42").state == "MATCH"
    # Substring containment MUST NOT falsely match
    assert store.lookup(FEED_OPENPHISH, "https://legitimate.org/?next=http://credential-harvest.test/verify?id=42").state == "ABSENT"
    assert store.lookup(FEED_OPENPHISH, "https://evil-login.example/auth?extra=1").state == "ABSENT"
    assert store.lookup(FEED_OPENPHISH, "https://docs.python.org/").state == "ABSENT"

    # Restart simulation: a new LocalThreatFeedStore reloads the persisted snapshot from disk cleanly
    restarted_store = LocalThreatFeedStore(settings)
    status = restarted_store.get_feed_status(FEED_OPENPHISH)
    assert status["initialized"] is True
    assert status["entry_count"] == 2
    assert status["availability"] == "AVAILABLE"
    assert restarted_store.lookup(FEED_OPENPHISH, "https://evil-login.example/auth").state == "MATCH"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc_or_resp,expected_prefix",
    [
        (httpx.ReadTimeout("timed out"), "FEED_DOWNLOAD_READTIMEOUT"),
        (httpx.ConnectError("connection failed"), "FEED_DOWNLOAD_CONNECTERROR"),
        (httpx.Response(503, text="Service Unavailable"), "FEED_HTTP_503"),
        (httpx.Response(404, text="Not Found"), "FEED_HTTP_404"),
        (httpx.Response(200, text=""), "FEED_EMPTY"),
        (httpx.Response(200, text="# comments only\n\n"), "FEED_EMPTY"),
    ],
)
async def test_openphish_failure_modes_preserve_last_known_good_cache(tmp_path, exc_or_resp, expected_prefix):
    settings = _openphish_settings(tmp_path)
    store = LocalThreatFeedStore(settings)
    store.install_snapshot(
        FEED_OPENPHISH,
        "https://preserved-phish.example/steal\n",
        source_url="https://openphish.com/feed.txt",
    )

    async def failing_handler(request: httpx.Request) -> httpx.Response:
        if isinstance(exc_or_resp, Exception):
            raise exc_or_resp
        return exc_or_resp

    with pytest.raises(Exception):
        async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
            await store.refresh(FEED_OPENPHISH, client=client)

    assert store.last_error(FEED_OPENPHISH) == expected_prefix
    # Last-known-good snapshot MUST still be intact and detect known phishing URL
    assert store.lookup(FEED_OPENPHISH, "https://preserved-phish.example/steal").state == "MATCH"


@pytest.mark.asyncio
async def test_openphish_unloaded_never_claims_safe_and_stale_cache_behavior():
    settings = _openphish_settings()
    store = LocalThreatFeedStore(settings)

    # Uninitialized store fails closed
    uninit = store.lookup(FEED_OPENPHISH, "https://docs.python.org/")
    assert uninit.state == "UNAVAILABLE"
    assert uninit.error_category == "FEED_NOT_LOADED"
    assert store.get_feed_status(FEED_OPENPHISH)["availability"] == "NOT_INITIALIZED"

    # Stale cache (> THREAT_FEED_MAX_AGE_SECONDS): positive match STILL flags, absent reports STALE
    old_time = datetime.now(timezone.utc) - timedelta(hours=48)
    store.install_snapshot(
        FEED_OPENPHISH,
        "https://stale-phish.example/login\n",
        source_url="https://openphish.com/feed.txt",
        fetched_at=old_time,
    )
    match_stale = store.lookup(FEED_OPENPHISH, "https://stale-phish.example/login")
    absent_stale = store.lookup(FEED_OPENPHISH, "https://unlisted.example/")
    assert match_stale.state == "MATCH"
    assert match_stale.feed_availability == "MATCH_FROM_STALE_CACHE"
    assert absent_stale.state == "STALE"
    assert absent_stale.error_category == "FEED_STALE"
    assert absent_stale.feed_availability == "STALE_CACHE"


@pytest.mark.asyncio
async def test_openphish_simultaneous_refreshes_coalesce_to_single_download():
    download_calls = 0

    async def slow_once_handler(request: httpx.Request) -> httpx.Response:
        nonlocal download_calls
        download_calls += 1
        await asyncio.sleep(0.05)
        return httpx.Response(200, text="https://coalesced-phish.example/login\n")

    store = LocalThreatFeedStore(_openphish_settings())
    async with httpx.AsyncClient(transport=httpx.MockTransport(slow_once_handler)) as client:
        results = await asyncio.gather(
            store.refresh(FEED_OPENPHISH, client=client),
            store.refresh(FEED_OPENPHISH, client=client),
            store.refresh(FEED_OPENPHISH, client=client),
        )

    assert download_calls == 1
    assert all(snap.entry_count == 1 for snap in results)


def test_openphish_end_to_end_scanner_reporting_and_absent_not_safe_alone():
    scan_rate_limiter.reset()
    app = create_application(Settings(ENVIRONMENT="test", RATE_LIMIT_PER_MINUTE=100))
    app.dependency_overrides[require_authenticated_user] = lambda: AuthenticatedPrincipal(
        user_id="openphish-test-user",
        role=UserRole.ADMIN,
        account_status=AccountStatus.ACTIVE,
    )

    with TestClient(app) as client:
        app.state.threat_intel.feed_store.install_snapshot(
            FEED_OPENPHISH,
            "https://openphish-active-scam.com/login\n",
            source_url="https://openphish.com/feed.txt",
        )

        # 1. Phishing URL present in OpenPhish -> confirmed MALICIOUS verdict in scanner report
        flagged = client.post(
            "/api/v1/scan/url",
            json={"url": "https://openphish-active-scam.com/login"},
        )
        assert flagged.status_code == 200
        fp = flagged.json()
        assert fp["verdict"] == "MALICIOUS"
        assert fp["risk_score"] >= 95
        assert fp["threat_intel_verdict"] == "MALICIOUS"
        openphish_rep = next(
            r for r in fp["threat_intelligence"] if r["provider_name"] == "OpenPhish"
        )
        assert openphish_rep["status"] == "AVAILABLE_FLAGGED"
        assert "OpenPhish Community Feed" in openphish_rep["threat_details"]
        assert openphish_rep["raw_evidence"]["entry_count"] == 1
        assert openphish_rep["raw_evidence"]["feed_availability"] == "AVAILABLE"
        assert openphish_rep["raw_evidence"]["last_successful_update"] is not None

        # 2. Absent in OpenPhish when other providers unavailable -> NEVER returns NO_KNOWN_THREAT
        absent = client.post(
            "/api/v1/scan/url",
            json={"url": "https://not-in-openphish.org/about"},
        )
        assert absent.status_code == 200
        ap = absent.json()
        assert ap["verdict"] == "UNVERIFIED"
        assert ap["threat_intel_verdict"] != IntelVerdict.CLEAN.value
        absent_openphish = next(
            r for r in ap["threat_intelligence"] if r["provider_name"] == "OpenPhish"
        )
        assert absent_openphish["status"] == ProviderStatus.AVAILABLE_CLEAN.value

        # 3. Feed status endpoint returns non-secret OpenPhish telemetry
        feed_health = client.get("/api/v1/health/feeds")
        assert feed_health.status_code == 200
        op_status = feed_health.json()["feeds"]["openphish"]
        assert op_status["initialized"] is True
        assert op_status["availability"] == "AVAILABLE"
        assert op_status["entry_count"] == 1
        assert op_status["refresh_interval_seconds"] == 43200
