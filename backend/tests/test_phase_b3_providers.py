"""Phase B.3 unit tests for VirusTotal v3, Google Web Risk v1, URLhaus, PhishTank, and shared resilience.

All HTTP interactions use exclusively httpx.MockTransport (zero live network or API quota usage).
"""

import asyncio
import logging
import httpx
import pytest

from app.schemas.enums import IntelVerdict, ProviderStatus
from app.services.threat_intel.phishtank import PhishTankClient
from app.services.threat_intel.urlhaus import URLhausClient
from app.services.threat_intel.virustotal import VirusTotalClient
from app.services.threat_intel.webrisk import GoogleWebRiskClient


# ==============================================================================
# 1. VirusTotal v3 Adapter Tests (Mocked)
# ==============================================================================


class TestVirusTotalClient:
    def test_encode_url_id_strips_base64_padding(self):
        # "https://example.com/a" base64 length triggers '=' padding without stripping
        url_id = VirusTotalClient.encode_url_id("https://example.com/a")
        assert "=" not in url_id
        assert url_id == "aHR0cHM6Ly9leGFtcGxlLmNvbS9h"

    @pytest.mark.asyncio
    async def test_malicious_suspicious_clean_and_404_unknown_normalization(self):
        seen_requests = []

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            seen_requests.append((request.method, str(request.url), dict(request.headers)))
            url_str = str(request.url)
            if url_str.endswith(VirusTotalClient.encode_url_id("https://evil.example/drop")):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 6,
                                    "suspicious": 2,
                                    "harmless": 55,
                                    "undetected": 12,
                                    "timeout": 0,
                                },
                                "reputation": -42,
                            }
                        }
                    },
                )
            if url_str.endswith(VirusTotalClient.encode_url_id("https://iffy.example/login")):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 0,
                                    "suspicious": 3,
                                    "harmless": 60,
                                    "undetected": 10,
                                    "timeout": 0,
                                }
                            }
                        }
                    },
                )
            if url_str.endswith(VirusTotalClient.encode_url_id("https://clean.example/home")):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 0,
                                    "suspicious": 0,
                                    "harmless": 74,
                                    "undetected": 14,
                                    "timeout": 0,
                                }
                            }
                        }
                    },
                )
            if url_str.endswith(VirusTotalClient.encode_url_id("https://queued.example/new")):
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 0,
                                    "suspicious": 0,
                                    "harmless": 0,
                                    "undetected": 0,
                                    "timeout": 0,
                                }
                            }
                        }
                    },
                )
            return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

        vt = VirusTotalClient(api_key="vt_test_secret_123", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            mal = await vt.check_url("https://evil.example/drop", client=client)
            sus = await vt.check_url("https://iffy.example/login", client=client)
            clean = await vt.check_url("https://clean.example/home", client=client)
            queued = await vt.check_url("https://queued.example/new", client=client)
            unindexed = await vt.check_url("https://unseen.example/fresh", client=client)

        assert all(method == "GET" for method, _, _ in seen_requests)
        assert all(headers.get("x-apikey") == "vt_test_secret_123" for _, _, headers in seen_requests)

        assert mal.status == ProviderStatus.AVAILABLE_FLAGGED
        assert mal.source_verdict == IntelVerdict.MALICIOUS
        assert "6 malicious" in (mal.threat_details or "")

        assert sus.status == ProviderStatus.AVAILABLE_FLAGGED
        assert sus.source_verdict == IntelVerdict.SUSPICIOUS

        assert clean.status == ProviderStatus.AVAILABLE_CLEAN
        assert clean.source_verdict == IntelVerdict.CLEAN

        # Zero completed engine evaluations -> UNKNOWN (never CLEAN)
        assert queued.status == ProviderStatus.ERROR
        assert queued.source_verdict == IntelVerdict.UNKNOWN
        assert queued.error_category == "UNANALYZED_URL_STATS"

        # HTTP 404 -> strictly UNKNOWN (never CLEAN, zero retries)
        assert unindexed.status == ProviderStatus.ERROR
        assert unindexed.source_verdict == IntelVerdict.UNKNOWN
        assert unindexed.error_category == "URL_NOT_INDEXED"
        assert unindexed.raw_evidence["indexed"] is False
        assert len(seen_requests) == 5


# ==============================================================================
# 2. Google Web Risk Lookup v1 Adapter Tests (Mocked)
# ==============================================================================


class TestGoogleWebRiskClient:
    @pytest.mark.asyncio
    async def test_threat_match_expire_time_extended_coverage_and_clean(self):
        seen_urls = []

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            uri_param = request.url.params.get("uri")
            if uri_param == "https://phish.example/sbi":
                return httpx.Response(
                    200,
                    json={
                        "threat": {
                            "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"],
                            "expireTime": "2026-12-18T18:30:05.123456789Z",
                        }
                    },
                )
            if uri_param == "https://extended.example/offer":
                return httpx.Response(
                    200,
                    json={
                        "threat": {
                            "threatTypes": ["SOCIAL_ENGINEERING_EXTENDED_COVERAGE"],
                            "expireTime": "2026-12-18T19:00:00Z",
                        }
                    },
                )
            return httpx.Response(200, json={})

        wr = GoogleWebRiskClient(api_key="wr_secret_key_999", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            matched = await wr.check_url("https://phish.example/sbi", client=client)
            extended = await wr.check_url("https://extended.example/offer", client=client)
            clean = await wr.check_url("https://clean.example/", client=client)

        assert all("webrisk.googleapis.com/v1/uris:search" in u for u in seen_urls)
        assert matched.status == ProviderStatus.AVAILABLE_FLAGGED
        assert matched.source_verdict == IntelVerdict.MALICIOUS
        assert matched.cache_expires_at == "2026-12-18T18:30:05.123456+00:00"
        assert "MALWARE" in (matched.threat_details or "")

        assert extended.status == ProviderStatus.AVAILABLE_FLAGGED
        assert extended.source_verdict == IntelVerdict.SUSPICIOUS

        assert clean.status == ProviderStatus.AVAILABLE_CLEAN
        assert clean.source_verdict == IntelVerdict.CLEAN

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "threat_type,expected_verdict",
        [
            ("MALWARE", IntelVerdict.MALICIOUS),
            ("SOCIAL_ENGINEERING", IntelVerdict.MALICIOUS),
            ("UNWANTED_SOFTWARE", IntelVerdict.MALICIOUS),
            ("SOCIAL_ENGINEERING_EXTENDED_COVERAGE", IntelVerdict.SUSPICIOUS),
        ],
    )
    async def test_individual_threat_types_and_query_params(
        self, threat_type: str, expected_verdict: IntelVerdict
    ):
        captured_threat_params = []

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            captured_threat_params.extend(request.url.params.get_list("threatTypes"))
            return httpx.Response(
                200,
                json={
                    "threat": {
                        "threatTypes": [threat_type],
                        "expireTime": "2026-12-19T00:00:00Z",
                    }
                },
            )

        wr = GoogleWebRiskClient(api_key="wr_secret_key", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            report = await wr.check_url("https://mock-threat.example/", client=client)

        assert set(captured_threat_params) == {
            "MALWARE",
            "SOCIAL_ENGINEERING",
            "UNWANTED_SOFTWARE",
            "SOCIAL_ENGINEERING_EXTENDED_COVERAGE",
        }
        assert report.status == ProviderStatus.AVAILABLE_FLAGGED
        assert report.source_verdict == expected_verdict
        assert threat_type in (report.threat_details or "")
        assert report.cache_expires_at == "2026-12-19T00:00:00+00:00"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "response_obj,expected_category",
        [
            (httpx.Response(200, content=b"not-json"), "INVALID_PROVIDER_RESPONSE_JSON"),
            (httpx.Response(200, json=["unexpected-list"]), "INVALID_PROVIDER_RESPONSE_JSON"),
            (httpx.Response(200, json={"error": {"code": 403}}), "PROVIDER_PAYLOAD_ERROR"),
            (httpx.Response(200, json={"threat": "not-a-dict"}), "INVALID_PROVIDER_THREAT_OBJECT"),
            (httpx.Response(200, json={"threat": {"threatTypes": []}}), "INVALID_PROVIDER_THREAT_TYPES"),
            (
                httpx.Response(
                    200,
                    json={"threat": {"threatTypes": ["MALWARE"], "expireTime": "invalid-date"}},
                ),
                "INVALID_PROVIDER_EXPIRE_TIME",
            ),
            (httpx.Response(401), "INVALID_CREDENTIALS_HTTP_401"),
            (httpx.Response(403), "INVALID_CREDENTIALS_HTTP_403"),
            (httpx.Response(429, headers={"Retry-After": "30"}), "RATE_LIMITED_HTTP_429"),
            (httpx.Response(500), "UPSTREAM_HTTP_500"),
        ],
    )
    async def test_webrisk_error_and_malformed_payloads_never_return_clean(
        self, response_obj: httpx.Response, expected_category: str
    ):
        async def mock_handler(request: httpx.Request) -> httpx.Response:
            return response_obj

        wr = GoogleWebRiskClient(
            api_key="wr_secret_key",
            max_retries=1,
            retry_base_delay_seconds=0.0,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            report = await wr.check_url("https://malformed.example/", client=client)

        assert report.status == ProviderStatus.ERROR
        assert report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert report.error_category == expected_category

    @pytest.mark.asyncio
    async def test_webrisk_timeout_and_network_failure(self):
        async def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout", request=request)

        async def network_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("network down", request=request)

        wr_t = GoogleWebRiskClient(api_key="wr_secret_key", max_retries=1, retry_base_delay_seconds=0.0)
        wr_n = GoogleWebRiskClient(api_key="wr_secret_key", max_retries=1, retry_base_delay_seconds=0.0)

        async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as c1:
            t_rep = await wr_t.check_url("https://timeout.example/", client=c1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(network_handler)) as c2:
            n_rep = await wr_n.check_url("https://offline.example/", client=c2)

        assert t_rep.status == ProviderStatus.TIMEOUT
        assert t_rep.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert n_rep.status == ProviderStatus.ERROR
        assert n_rep.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert n_rep.error_category == "NETWORK_ERROR_CONNECTERROR"


# ==============================================================================
# 3. Resilience: Retries, Backoff/Jitter, 400/401/403/429/509 Cooldowns, Timeouts
# ==============================================================================


class TestProviderResilienceAndCooldown:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [400, 401, 403, 404, 429])
    async def test_non_retryable_statuses_make_exactly_one_attempt(self, status_code: int):
        calls = 0

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(status_code, headers={"Retry-After": "45"})

        vt = VirusTotalClient(
            api_key="vt_key_abc",
            max_retries=1,
            retry_base_delay_seconds=0.0,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            report = await vt.check_url("https://example.com/check", client=client)

        assert calls == 1
        assert report.status == ProviderStatus.ERROR
        if status_code in (401, 403):
            assert report.error_category == f"INVALID_CREDENTIALS_HTTP_{status_code}"
            assert report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        elif status_code == 400:
            assert report.error_category == "BAD_REQUEST_HTTP_400"
            assert report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        elif status_code == 404:
            assert report.source_verdict == IntelVerdict.UNKNOWN
        elif status_code == 429:
            assert report.error_category == "RATE_LIMITED_HTTP_429"
            assert report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
            assert vt.is_in_cooldown is True

    @pytest.mark.asyncio
    async def test_phishtank_http_509_triggers_cooldown_without_retry(self):
        calls = 0

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                509,
                headers={"X-Request-Limit-Interval": "120 Seconds"},
            )

        pt = PhishTankClient(
            api_key="pt_key_123",
            max_retries=1,
            retry_base_delay_seconds=0.0,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            first = await pt.check_url("https://example.com/1", client=client)
            second = await pt.check_url("https://example.com/2", client=client)

        assert calls == 1  # No retry on 509, and second call blocked by cooldown!
        assert first.status == ProviderStatus.ERROR
        assert first.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert first.error_category == "RATE_LIMITED_HTTP_509"
        assert first.raw_evidence["retry_after_seconds"] == 120.0

        assert second.status == ProviderStatus.ERROR
        assert second.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert second.error_category == "COOLDOWN_ACTIVE_HTTP_509"
        assert second.raw_evidence["cooldown_active"] is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [500, 502, 503, 504])
    async def test_5xx_retries_once_then_fails_honestly(self, status_code: int):
        calls = 0

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(status_code)

        wr = GoogleWebRiskClient(
            api_key="wr_key_123",
            max_retries=1,
            retry_base_delay_seconds=0.001,
            retry_max_delay_seconds=0.01,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            report = await wr.check_url("https://example.com/5xx", client=client)

        assert calls == 2  # Initial attempt + strictly 1 bounded retry
        assert report.status == ProviderStatus.ERROR
        assert report.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert report.error_category == f"UPSTREAM_HTTP_{status_code}"

    @pytest.mark.asyncio
    async def test_connect_error_retries_once_and_recovers_if_second_succeeds(self):
        calls = 0

        async def mock_handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise httpx.ConnectError("connection reset", request=request)
            return httpx.Response(200, json={"query_status": "no_results"})

        uh = URLhausClient(
            api_key="uh_key_123",
            max_retries=1,
            retry_base_delay_seconds=0.001,
            retry_max_delay_seconds=0.01,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_handler)) as client:
            report = await uh.check_url("https://recover.example/", client=client)

        assert calls == 2
        assert report.status == ProviderStatus.AVAILABLE_CLEAN
        assert report.source_verdict == IntelVerdict.CLEAN

    @pytest.mark.asyncio
    async def test_persistent_timeout_and_connect_error_map_cleanly(self):
        timeout_calls = 0
        connect_calls = 0

        async def timeout_handler(request: httpx.Request) -> httpx.Response:
            nonlocal timeout_calls
            timeout_calls += 1
            raise httpx.ReadTimeout("timed out", request=request)

        async def connect_handler(request: httpx.Request) -> httpx.Response:
            nonlocal connect_calls
            connect_calls += 1
            raise httpx.ConnectError("refused", request=request)

        vt = VirusTotalClient(api_key="vt_key", max_retries=1, retry_base_delay_seconds=0.0)
        uh = URLhausClient(api_key="uh_key", max_retries=1, retry_base_delay_seconds=0.0)

        async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as c1:
            t_rep = await vt.check_url("https://slow.example/", client=c1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(connect_handler)) as c2:
            c_rep = await uh.check_url("https://down.example/", client=c2)

        assert timeout_calls == 2
        assert t_rep.status == ProviderStatus.TIMEOUT
        assert t_rep.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert t_rep.error_category == "UPSTREAM_TIMEOUT"

        assert connect_calls == 2
        assert c_rep.status == ProviderStatus.ERROR
        assert c_rep.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert c_rep.error_category == "NETWORK_ERROR_CONNECTERROR"

    def test_backoff_and_retry_after_http_date_and_max_retry_clamp(self):
        # max_retries > 1 is clamped strictly to 1
        vt = VirusTotalClient(
            api_key="vt_key",
            max_retries=5,
            retry_base_delay_seconds=0.2,
            retry_max_delay_seconds=0.5,
        )
        assert vt.max_retries == 1
        delays = [vt.compute_backoff_delay(0) for _ in range(10)]
        assert all(0.2 <= d <= 0.25 for d in delays)

        # Retry-After numeric seconds & clamped max
        assert vt.parse_retry_after(httpx.Headers({"Retry-After": "90"})) == 90.0
        assert vt.parse_retry_after(httpx.Headers({"Retry-After": "invalid"})) == vt.default_cooldown_seconds

    @pytest.mark.asyncio
    async def test_urlhaus_and_phishtank_hardened_json_errors(self):
        async def uh_auth_err(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"query_status": "invalid_auth_key"})

        async def pt_meta_auth_err(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"meta": {"status": "error", "errortext": "Invalid app_key"}})

        async def pt_inactive(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"results": {"in_database": True, "valid": False, "phish_id": "4455"}},
            )

        uh = URLhausClient(api_key="bad_uh_key", retry_base_delay_seconds=0.0)
        pt = PhishTankClient(api_key="bad_pt_key", retry_base_delay_seconds=0.0)

        async with httpx.AsyncClient(transport=httpx.MockTransport(uh_auth_err)) as c1:
            r1 = await uh.check_url("https://example.com", client=c1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(pt_meta_auth_err)) as c2:
            r2 = await pt.check_url("https://example.com", client=c2)
        async with httpx.AsyncClient(transport=httpx.MockTransport(pt_inactive)) as c3:
            r3 = await pt.check_url("https://example.com", client=c3)

        assert r1.error_category == "INVALID_CREDENTIALS_URLHAUS"
        assert r1.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r2.error_category == "INVALID_CREDENTIALS_PHISHTANK"
        assert r2.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r3.error_category == "PHISHTANK_INACTIVE_RECORD"
        assert r3.source_verdict == IntelVerdict.UNKNOWN

    @pytest.mark.asyncio
    async def test_urlhaus_auth_key_header_offline_status_json_rate_limit_and_malformed(self):
        captured_headers: list[dict[str, str]] = []

        async def offline_handler(request: httpx.Request) -> httpx.Response:
            captured_headers.append(dict(request.headers))
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "url_status": "offline",
                    "threat": "malware_download",
                    "tags": ["emotet"],
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/999/",
                },
            )

        uh_offline = URLhausClient(api_key="uh_real_format_key_123", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(offline_handler)) as c_off:
            r_off = await uh_offline.check_url("https://offline-malware.example/payload", client=c_off)

        assert captured_headers[0].get("auth-key") == "uh_real_format_key_123"
        assert r_off.status == ProviderStatus.AVAILABLE_FLAGGED
        assert r_off.source_verdict == IntelVerdict.SUSPICIOUS

        rate_limit_calls = 0

        async def json_rate_limit_handler(request: httpx.Request) -> httpx.Response:
            nonlocal rate_limit_calls
            rate_limit_calls += 1
            return httpx.Response(
                200,
                headers={"Retry-After": "12"},
                json={"query_status": "rate_limited"},
            )

        uh_rl = URLhausClient(api_key="uh_real_format_key_123", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(json_rate_limit_handler)) as c_rl:
            r_rl1 = await uh_rl.check_url("https://a.example/", client=c_rl)
            r_rl2 = await uh_rl.check_url("https://b.example/", client=c_rl)

        assert rate_limit_calls == 1
        assert r_rl1.status == ProviderStatus.ERROR
        assert r_rl1.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_rl1.error_category == "RATE_LIMITED_URLHAUS"
        assert r_rl2.status == ProviderStatus.ERROR
        assert r_rl2.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_rl2.error_category == "COOLDOWN_ACTIVE_URLHAUS_RATE_LIMIT"

        async def bad_json_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"not-valid-json")

        async def missing_status_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"unexpected": "field"})

        uh_bad = URLhausClient(api_key="uh_real_format_key_123", retry_base_delay_seconds=0.0)
        async with httpx.AsyncClient(transport=httpx.MockTransport(bad_json_handler)) as c_bad:
            r_bad = await uh_bad.check_url("https://bad-json.example/", client=c_bad)
        async with httpx.AsyncClient(transport=httpx.MockTransport(missing_status_handler)) as c_miss:
            r_miss = await uh_bad.check_url("https://missing-status.example/", client=c_miss)

        assert r_bad.status == ProviderStatus.ERROR
        assert r_bad.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_bad.error_category == "INVALID_PROVIDER_RESPONSE_JSON"
        assert r_miss.status == ProviderStatus.ERROR
        assert r_miss.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_miss.error_category == "INVALID_PROVIDER_QUERY_STATUS"

    @pytest.mark.asyncio
    async def test_phishtank_unauthenticated_headers_string_flags_rate_limit_and_failures(self):
        from urllib.parse import parse_qs

        captured_unauth: list[tuple[dict[str, str], dict[str, list[str]]]] = []

        async def unauth_handler(request: httpx.Request) -> httpx.Response:
            body_params = parse_qs(request.content.decode("utf-8"))
            captured_unauth.append((dict(request.headers), body_params))
            return httpx.Response(
                200,
                json={
                    "meta": {"status": "success"},
                    "results": {
                        "in_database": True,
                        "valid": True,
                        "verified": "n",
                        "phish_id": 912345,
                    },
                },
            )

        pt_unauth = PhishTankClient(
            api_key=None,
            allow_unauthenticated=True,
            user_agent="   ",
            retry_base_delay_seconds=0.0,
        )
        assert pt_unauth.is_configured is True
        assert pt_unauth.user_agent == "phishtank/scamshield-ai"

        async with httpx.AsyncClient(transport=httpx.MockTransport(unauth_handler)) as c_unauth:
            r_unauth = await pt_unauth.check_url("https://unverified-phish.example/login", client=c_unauth)

        req_headers, req_form = captured_unauth[0]
        assert req_headers.get("user-agent") == "phishtank/scamshield-ai"
        assert req_headers.get("accept") == "application/json"
        assert "app_key" not in req_form
        assert req_form.get("format") == ["json"]
        assert req_form.get("url") == ["https://unverified-phish.example/login"]
        assert r_unauth.status == ProviderStatus.AVAILABLE_FLAGGED
        assert r_unauth.source_verdict == IntelVerdict.SUSPICIOUS

        captured_auth: list[dict[str, list[str]]] = []

        async def auth_clean_handler(request: httpx.Request) -> httpx.Response:
            captured_auth.append(parse_qs(request.content.decode("utf-8")))
            return httpx.Response(
                200,
                json={"meta": {"status": "success"}, "results": {"in_database": False}},
            )

        pt_auth = PhishTankClient(
            api_key="pt_app_secret_987",
            user_agent="phishtank/scamshield-test",
            retry_base_delay_seconds=0.0,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(auth_clean_handler)) as c_auth:
            r_auth = await pt_auth.check_url("https://clean-site.example/", client=c_auth)

        assert captured_auth[0].get("app_key") == ["pt_app_secret_987"]
        assert r_auth.status == ProviderStatus.AVAILABLE_CLEAN
        assert r_auth.source_verdict == IntelVerdict.CLEAN

        # JSON meta rate limit triggers cooldown blocking subsequent calls
        meta_rl_calls = 0

        async def meta_rate_limit_handler(request: httpx.Request) -> httpx.Response:
            nonlocal meta_rl_calls
            meta_rl_calls += 1
            return httpx.Response(
                200,
                headers={"X-Request-Limit-Interval": "300 Seconds"},
                json={"meta": {"status": "error", "errortext": "Request limit exceeded"}},
            )

        pt_rl = PhishTankClient(
            allow_unauthenticated=True,
            retry_base_delay_seconds=0.0,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(meta_rate_limit_handler)) as c_rl:
            r_rl1 = await pt_rl.check_url("https://rl1.example/", client=c_rl)
            r_rl2 = await pt_rl.check_url("https://rl2.example/", client=c_rl)

        assert meta_rl_calls == 1
        assert r_rl1.status == ProviderStatus.ERROR
        assert r_rl1.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_rl1.error_category == "RATE_LIMITED_PHISHTANK"
        assert r_rl2.status == ProviderStatus.ERROR
        assert r_rl2.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_rl2.error_category == "COOLDOWN_ACTIVE_PHISHTANK_META_RATE_LIMIT"

        # Failure payloads & timeouts never become CLEAN
        pt_err = PhishTankClient(allow_unauthenticated=True, max_retries=1, retry_base_delay_seconds=0.0)
        for bad_resp, expected_status, expected_cat in [
            (httpx.Response(200, content=b"<html>bad</html>"), ProviderStatus.ERROR, "INVALID_PROVIDER_RESPONSE_JSON"),
            (httpx.Response(200, json={"meta": "invalid"}), ProviderStatus.ERROR, "INVALID_PROVIDER_META"),
            (httpx.Response(200, json={"meta": {"status": "success"}}), ProviderStatus.ERROR, "INVALID_PROVIDER_RESULTS"),
            (httpx.Response(200, json={"results": {"in_database": "maybe"}}), ProviderStatus.ERROR, "INVALID_PROVIDER_BOOLEAN_FIELD"),
            (httpx.Response(401), ProviderStatus.ERROR, "INVALID_CREDENTIALS_HTTP_401"),
            (httpx.Response(500), ProviderStatus.ERROR, "UPSTREAM_HTTP_500"),
        ]:
            async def err_handler(request: httpx.Request, resp=bad_resp) -> httpx.Response:
                return resp

            async with httpx.AsyncClient(transport=httpx.MockTransport(err_handler)) as c_err:
                r_err = await pt_err.check_url("https://err.example/", client=c_err)
            assert r_err.status == expected_status
            assert r_err.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
            assert r_err.error_category == expected_cat

        async def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("upstream timeout", request=request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as c_to:
            r_to = await pt_err.check_url("https://timeout.example/", client=c_to)
        assert r_to.status == ProviderStatus.TIMEOUT
        assert r_to.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
        assert r_to.error_category == "UPSTREAM_TIMEOUT"

    @pytest.mark.asyncio
    async def test_phishtank_auth_modes_invalid_key_rejection_and_no_anonymous_retry(self):
        from urllib.parse import parse_qs

        # 1. Valid key containing 'none'/'null' substrings must not be rejected as placeholder
        captured_legit_forms: list[dict[str, list[str]]] = []

        async def clean_handler(request: httpx.Request) -> httpx.Response:
            captured_legit_forms.append(parse_qs(request.content.decode("utf-8")))
            return httpx.Response(200, json={"meta": {"status": "success"}, "results": {"in_database": False}})

        pt_legit = PhishTankClient(
            api_key="pt_live_none_null_token_987",
            allow_unauthenticated=True,
            retry_base_delay_seconds=0.0,
        )
        assert pt_legit.has_valid_api_key is True
        assert pt_legit.is_configured is True
        assert pt_legit.auth_mode == "AUTHENTICATED"

        async with httpx.AsyncClient(transport=httpx.MockTransport(clean_handler)) as c_legit:
            res_legit = await pt_legit.check_url("https://legit.example/", client=c_legit)
        assert captured_legit_forms[0].get("app_key") == ["pt_live_none_null_token_987"]
        assert res_legit.status == ProviderStatus.AVAILABLE_CLEAN

        # 2. Absent key + allow_unauthenticated=True -> intentional UNAUTHENTICATED mode
        for missing_val in (None, "", "   "):
            pt_anon = PhishTankClient(
                api_key=missing_val,
                allow_unauthenticated=True,
                retry_base_delay_seconds=0.0,
            )
            assert pt_anon.is_configured is True
            assert pt_anon.auth_mode == "UNAUTHENTICATED"

        # 3. Absent key + allow_unauthenticated=False -> UNCONFIGURED (zero HTTP requests)
        calls_unconf = 0

        async def fail_if_called(request: httpx.Request) -> httpx.Response:
            nonlocal calls_unconf
            calls_unconf += 1
            return httpx.Response(200, json={"results": {"in_database": False}})

        pt_disabled = PhishTankClient(api_key=None, allow_unauthenticated=False)
        assert pt_disabled.is_configured is False
        assert pt_disabled.auth_mode == "UNCONFIGURED"
        async with httpx.AsyncClient(transport=httpx.MockTransport(fail_if_called)) as c_unconf:
            res_disabled = await pt_disabled.check_url("https://example.com/", client=c_unconf)
        assert calls_unconf == 0
        assert res_disabled.status == ProviderStatus.UNCONFIGURED

        # 4. Invalid / placeholder non-empty keys NEVER fall back to anonymous mode
        calls_invalid = 0

        async def fail_if_invalid_falls_back(request: httpx.Request) -> httpx.Response:
            nonlocal calls_invalid
            calls_invalid += 1
            return httpx.Response(200, json={"results": {"in_database": False}})

        for bad_key in ("your_phishtank_api_key_here", "placeholder", "null", "bad key spaces"):
            pt_bad = PhishTankClient(
                api_key=bad_key,
                allow_unauthenticated=True,
                retry_base_delay_seconds=0.0,
            )
            assert pt_bad.has_valid_api_key is False
            assert pt_bad.is_configured is False
            assert pt_bad.auth_mode == "UNCONFIGURED"

            async with httpx.AsyncClient(
                transport=httpx.MockTransport(fail_if_invalid_falls_back)
            ) as c_bad:
                r_check = await pt_bad.check_url("https://example.com/", client=c_bad)
                r_direct = await pt_bad.query_feed("https://example.com/", client=c_bad)
            assert r_check.status == ProviderStatus.UNCONFIGURED
            assert r_direct.status == ProviderStatus.ERROR
            assert r_direct.error_category == "INVALID_CREDENTIALS_CONFIGURATION"
            assert r_direct.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE

        assert calls_invalid == 0

        # 5. Rejected authenticated credentials NEVER trigger anonymous retry
        for reject_resp, expected_cat in [
            (httpx.Response(401), "INVALID_CREDENTIALS_HTTP_401"),
            (httpx.Response(403), "INVALID_CREDENTIALS_HTTP_403"),
            (
                httpx.Response(200, json={"meta": {"status": "error", "errortext": "Invalid app_key"}}),
                "INVALID_CREDENTIALS_PHISHTANK",
            ),
        ]:
            sent_forms: list[dict[str, list[str]]] = []

            async def reject_handler(request: httpx.Request, resp=reject_resp) -> httpx.Response:
                sent_forms.append(parse_qs(request.content.decode("utf-8")))
                return resp

            pt_rej = PhishTankClient(
                api_key="pt_real_looking_rejected_key_555",
                allow_unauthenticated=True,
                max_retries=1,
                retry_base_delay_seconds=0.0,
            )
            async with httpx.AsyncClient(transport=httpx.MockTransport(reject_handler)) as c_rej:
                r_rej = await pt_rej.check_url("https://reject.example/", client=c_rej)

            assert len(sent_forms) == 1
            assert sent_forms[0].get("app_key") == ["pt_real_looking_rejected_key_555"]
            assert r_rej.status == ProviderStatus.ERROR
            assert r_rej.source_verdict == IntelVerdict.PROVIDER_UNAVAILABLE
            assert r_rej.error_category == expected_cat

    def test_x_request_limit_interval_unit_parsing(self):
        pt = PhishTankClient(allow_unauthenticated=True, default_cooldown_seconds=60.0)
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "300 Seconds"})) == 300.0
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "5 Minutes"})) == 300.0
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "2 Hours"})) == 3600.0
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "500ms"})) == 1.0
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "120"})) == 120.0
        assert pt.parse_retry_after(httpx.Headers({"X-Request-Limit-Interval": "100 bogus_unit"})) == 60.0


# ==============================================================================
# 4. Provider Isolation & Secret Redaction Tests
# ==============================================================================


class TestProviderIsolationAndSecretSafety:
    @pytest.mark.asyncio
    async def test_secret_never_leaks_in_reports_or_logs_on_error(self, caplog):
        secret = "SUPER_SECRET_WEBRISK_KEY_XYZ789"

        async def failing_handler(request: httpx.Request) -> httpx.Response:
            # httpx puts ?key=SECRET into request.url; ensure adapter never leaks it
            raise httpx.ConnectError(f"failed calling {request.url}", request=request)

        wr = GoogleWebRiskClient(
            api_key=secret,
            max_retries=1,
            retry_base_delay_seconds=0.0,
        )
        with caplog.at_level(logging.WARNING):
            async with httpx.AsyncClient(transport=httpx.MockTransport(failing_handler)) as client:
                report = await wr.check_url("https://example.com/probe", client=client)

        assert report.status == ProviderStatus.ERROR
        assert secret not in str(report.model_dump())
        assert all(secret not in rec.getMessage() for rec in caplog.records)

    @pytest.mark.asyncio
    async def test_four_providers_fail_independently_in_concurrent_execution(self):
        async def mixed_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            if host == "www.virustotal.com":
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 4,
                                    "suspicious": 0,
                                    "harmless": 70,
                                    "undetected": 5,
                                }
                            }
                        }
                    },
                )
            if host == "webrisk.googleapis.com":
                return httpx.Response(429, headers={"Retry-After": "30"})
            if host == "urlhaus-api.abuse.ch":
                return httpx.Response(401)
            if host == "checkurl.phishtank.com":
                return httpx.Response(509, headers={"Retry-After": "60"})
            return httpx.Response(500)

        vt = VirusTotalClient(api_key="vt_k", retry_base_delay_seconds=0.0)
        wr = GoogleWebRiskClient(api_key="wr_k", retry_base_delay_seconds=0.0)
        uh = URLhausClient(api_key="uh_k", retry_base_delay_seconds=0.0)
        pt = PhishTankClient(api_key="pt_k", retry_base_delay_seconds=0.0)

        async with httpx.AsyncClient(transport=httpx.MockTransport(mixed_handler)) as client:
            reports = await asyncio.gather(
                vt.check_url("https://malicious.example/", client=client),
                wr.check_url("https://malicious.example/", client=client),
                uh.check_url("https://malicious.example/", client=client),
                pt.check_url("https://malicious.example/", client=client),
            )

        by_name = {r.provider_name: r for r in reports}
        assert by_name["VirusTotal"].source_verdict == IntelVerdict.MALICIOUS
        assert by_name["Google Web Risk"].error_category == "RATE_LIMITED_HTTP_429"
        assert by_name["URLhaus"].error_category == "INVALID_CREDENTIALS_HTTP_401"
        assert by_name["PhishTank"].error_category == "RATE_LIMITED_HTTP_509"
