"""Tests for Phase 4.2 Static SSRF Guard and Target Validator."""

import pytest
from app.core.errors import SSRFRejectedException
from app.services.scanners.ssrf_guard import SSRFCheckResult, SSRFGuard
from app.services.url_normalizer import normalize_url


class TestSSRFGuardLoopback:
    """Tests for loopback IPv4, IPv6, and localhost hostname detection."""

    @pytest.mark.parametrize(
        "target",
        [
            "http://127.0.0.1",
            "http://127.0.0.1:8080/admin",
            "http://127.0.0.2",
            "https://127.255.255.254",
            "http://localhost",
            "http://localhost:3000",
            "http://localhost.localdomain",
            "http://ip6-localhost",
            "http://ip6-loopback",
            "http://app.localhost",
            "http://[::1]",
            "http://[::1]:8000/metrics",
            "http://[0:0:0:0:0:0:0:1]",
            "http://2130706433",  # Decimal representation of 127.0.0.1
            "http://0x7f000001",  # Hex representation of 127.0.0.1
        ],
    )
    def test_loopback_rejected(self, target: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule in {
            "LOOPBACK_IPV4",
            "LOOPBACK_IPV6",
            "LOOPBACK_HOSTNAME",
            "INTERNAL_DOMAIN_SUFFIX",
        }

        with pytest.raises(SSRFRejectedException) as exc_info:
            SSRFGuard.validate_target(target, raise_on_error=True)
        assert exc_info.value.status_code == 400


class TestSSRFGuardPrivateIPv4:
    """Tests for RFC 1918 Private IPv4 address spaces."""

    @pytest.mark.parametrize(
        "target,expected_rule",
        [
            ("http://10.0.0.1", "PRIVATE_RFC1918_10"),
            ("http://10.254.1.1/login", "PRIVATE_RFC1918_10"),
            ("https://10.255.255.254:443", "PRIVATE_RFC1918_10"),
            ("http://172.16.0.1", "PRIVATE_RFC1918_172"),
            ("http://172.24.10.20", "PRIVATE_RFC1918_172"),
            ("http://172.31.255.254", "PRIVATE_RFC1918_172"),
            ("http://192.168.0.1", "PRIVATE_RFC1918_192"),
            ("http://192.168.1.1/status", "PRIVATE_RFC1918_192"),
            ("https://192.168.254.254:8443", "PRIVATE_RFC1918_192"),
        ],
    )
    def test_rfc1918_rejected(self, target: str, expected_rule: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule == expected_rule

        with pytest.raises(SSRFRejectedException) as exc_info:
            SSRFGuard.validate_target(target, raise_on_error=True)
        assert exc_info.value.status_code == 400


class TestSSRFGuardCloudMetadataAndLinkLocal:
    """Tests for cloud metadata (169.254.169.254) and link-local ranges."""

    @pytest.mark.parametrize(
        "target",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254:80",
            "http://169.254.1.1",
            "http://169.254.255.254",
            "http://[fe80::1]",
            "http://[fe80::a00:27ff:fe8e:ba81]",
        ],
    )
    def test_link_local_and_metadata_rejected(self, target: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule in {"LINK_LOCAL_METADATA", "LINK_LOCAL_IPV6"}

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(target, raise_on_error=True)


class TestSSRFGuardSpecialNetworks:
    """Tests for CGNAT, Broadcast, Multicast, and Unspecified network boundaries."""

    @pytest.mark.parametrize(
        "target,expected_rule",
        [
            ("http://100.64.0.1", "CARRIER_GRADE_NAT"),
            ("http://100.127.255.254", "CARRIER_GRADE_NAT"),
            ("http://0.0.0.0", "THIS_HOST_NETWORK"),
            ("http://0.0.0.1", "THIS_HOST_NETWORK"),
            ("http://255.255.255.255", "BROADCAST_IPV4"),
            ("http://224.0.0.1", "MULTICAST_IPV4"),
            ("http://239.255.255.250", "MULTICAST_IPV4"),
            ("http://[::]", "UNSPECIFIED_IPV6"),
            ("http://[ff02::1]", "MULTICAST_IPV6"),
            ("http://[fc00::1]", "UNIQUE_LOCAL_IPV6"),
            ("http://[fd12:3456:789a::1]", "UNIQUE_LOCAL_IPV6"),
        ],
    )
    def test_special_networks_rejected(self, target: str, expected_rule: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule == expected_rule

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(target)


class TestSSRFGuardIPv4MappedIPv6:
    """Tests for IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)."""

    @pytest.mark.parametrize(
        "target",
        [
            "http://[::ffff:127.0.0.1]",
            "http://[::ffff:10.0.0.1]",
            "http://[::ffff:192.168.1.1]",
            "http://[::ffff:169.254.169.254]",
        ],
    )
    def test_ipv4_mapped_prohibited(self, target: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule is not None
        assert result.matched_rule.startswith("IPV4_MAPPED_")

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(target)


class TestSSRFGuardInternalHostnames:
    """Tests for non-routable / internal hostname suffixes."""

    @pytest.mark.parametrize(
        "target",
        [
            "http://router.local",
            "http://printer.lan",
            "http://k8s-service.internal",
            "http://nas.home",
            "http://auth.corp",
            "http://api.test",
        ],
    )
    def test_internal_suffixes_rejected(self, target: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule == "INTERNAL_DOMAIN_SUFFIX"

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(target)


class TestSSRFGuardProhibitedSchemes:
    """Tests for non-HTTP/HTTPS schemes."""

    @pytest.mark.parametrize(
        "target",
        [
            "ftp://example.com/file",
            "file:///etc/passwd",
            "gopher://example.com",
            "dict://example.com",
            "ldap://127.0.0.1",
        ],
    )
    def test_non_http_schemes_rejected(self, target: str):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is False
        assert result.matched_rule == "PROHIBITED_SCHEME"


class TestSSRFGuardPublicSafeTargets:
    """Tests that legitimate public domains and public routable IPs are permitted."""

    @pytest.mark.parametrize(
        "target,is_ip",
        [
            ("https://google.com", False),
            ("https://api.github.com/users", False),
            ("http://example.org/path?q=1", False),
            ("https://sbi.co.in", False),
            ("http://8.8.8.8", True),
            ("http://1.1.1.1/dns-query", True),
            ("https://93.184.216.34", True),
            ("https://[2606:4700:4700::1111]", True),
        ],
    )
    def test_public_targets_accepted(self, target: str, is_ip: bool):
        result = SSRFGuard.check_target(target)
        assert result.is_safe is True
        assert result.is_ip == is_ip
        assert result.blocked_reason is None

        # validate_target should return the result cleanly without raising
        validated = SSRFGuard.validate_target(target, raise_on_error=True)
        assert validated.is_safe is True
        assert isinstance(validated, SSRFCheckResult)


class TestSSRFGuardIntegrationWithNormalizer:
    """Tests seamless interoperability with Phase 4.1 URLNormalizer."""

    def test_normalized_components_ssrf_integration(self):
        # 1. Private target through normalizer
        norm_result = normalize_url("http://192.168.1.1:8080/dashboard")
        assert norm_result.is_valid is True
        assert norm_result.components is not None

        result = SSRFGuard.check_target(norm_result.components)
        assert result.is_safe is False
        assert result.matched_rule == "PRIVATE_RFC1918_192"

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(norm_result)

        # 2. Public target through normalizer
        norm_public = normalize_url("https://subdomain.example.com/login?token=abc")
        assert norm_public.is_valid is True
        assert norm_public.components is not None

        result_public = SSRFGuard.check_target(norm_public.components)
        assert result_public.is_safe is True
        assert result_public.host == "subdomain.example.com"

        validated = SSRFGuard.validate_target(norm_public)
        assert validated.is_safe is True


class TestSSRFBypassHardening:
    """Comprehensive Phase R1 SSRF hardening tests for obfuscated IPv4, IPv6 transitions, and endpoints."""

    @pytest.mark.parametrize(
        "target",
        [
            "http://0177.0.0.1",
            "http://0177.0.0.1:8080/admin",
            "http://0x7f.0.0.1",
            "http://127.1",
            "http://127.0.1",
            "http://2130706433",
            "http://0x7f000001",
            "http://017700000001",
            "http://0177.1",
            "http://0x7f.1",
            "http://169.254.43518/latest/meta-data/",
            "http://10.1/internal",
            "http://192.168.1/router",
            "http://0177.0x0.0.1",
        ],
    )
    def test_alternative_ipv4_bypasses_normalized_and_rejected(self, target: str):
        # 1. URLNormalizer canonicalizes obfuscated IPv4 forms to IP literals before classification
        norm = normalize_url(target)
        assert norm.is_valid is True
        assert norm.components is not None
        assert norm.components.is_ip_literal is True
        assert norm.components.ip_version == 4

        # 2. SSRFGuard rejects both raw and normalized forms
        raw_check = SSRFGuard.check_target(target)
        norm_check = SSRFGuard.check_target(norm)
        assert raw_check.is_safe is False
        assert norm_check.is_safe is False
        assert norm_check.matched_rule in {
            "LOOPBACK_IPV4",
            "LINK_LOCAL_METADATA",
            "PRIVATE_RFC1918_10",
            "PRIVATE_RFC1918_192",
        }

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(norm)

    @pytest.mark.parametrize(
        "target,expected_prefix",
        [
            ("http://[64:ff9b::127.0.0.1]", "NAT64_EMBEDDED_"),
            ("http://[64:ff9b::169.254.169.254]", "NAT64_EMBEDDED_"),
            ("http://[64:ff9b:1::127.0.0.1]", "NAT64_EMBEDDED_"),
            ("http://[64:ff9b:1::8.8.8.8]", "NAT64_LOCAL_PREFIX_IPV6"),
            ("http://[2001::127.0.0.1]", "TEREDO_EMBEDDED_"),
            ("http://[2001::169.254.169.254]", "TEREDO_EMBEDDED_"),
            ("http://[2001:0:4136:e378:8000:63bf:80ff:fffe]", "TEREDO_EMBEDDED_"),  # ~127.0.0.1
            ("http://[2001:0:7f00:1::8.8.8.8]", "TEREDO_SERVER_"),
            ("http://[::127.0.0.1]", "IPV4_COMPATIBLE_"),
            ("http://[::169.254.169.254]", "IPV4_COMPATIBLE_"),
            ("http://[::ffff:169.254.169.254]", "IPV4_MAPPED_"),
            ("http://[::ffff:0:127.0.0.1]", "IPV4_TRANSLATED_"),
            ("http://[2002:7f00:1::1]", "6TO4_EMBEDDED_"),
            ("http://[2002:a9fe:a9fe::1]", "6TO4_EMBEDDED_"),
            ("http://[200::5efe:10.0.0.1]", "ISATAP_EMBEDDED_"),
            ("http://[fec0::1]", "SITE_LOCAL_IPV6"),
        ],
    )
    def test_ipv6_transition_and_embedded_ipv4_bypasses_rejected(self, target: str, expected_prefix: str):
        norm = normalize_url(target)
        assert norm.is_valid is True
        assert norm.components is not None
        assert norm.components.is_ip_literal is True
        assert norm.components.ip_version == 6

        raw_check = SSRFGuard.check_target(target)
        norm_check = SSRFGuard.check_target(norm)
        assert raw_check.is_safe is False
        assert norm_check.is_safe is False
        assert (norm_check.matched_rule or "").startswith(expected_prefix)

        with pytest.raises(SSRFRejectedException):
            SSRFGuard.validate_target(norm)

    @pytest.mark.parametrize(
        "target",
        [
            "http://08.0.0.1/admin",
            "http://256.256.256.256/admin",
            "http://0177.0.0.999/",
            "http://4294967296/",
        ],
    )
    def test_malformed_encoded_ip_representations_rejected(self, target: str):
        norm = normalize_url(target)
        assert norm.is_valid is False
        assert norm.error_code == "INVALID_IP_LITERAL"

        direct = SSRFGuard.check_target(target)
        assert direct.is_safe is False
        assert direct.matched_rule == "MALFORMED_IP_LITERAL"

    @pytest.mark.parametrize(
        "target,expected_host,expected_is_ip",
        [
            ("http://0x08080808/dns", "8.8.8.8", True),
            ("http://134744072/dns", "8.8.8.8", True),
            ("https://[2606:4700:4700::1111]/dns-query", "2606:4700:4700::1111", True),
            ("https://[2001:4860:4860::8888]/", "2001:4860:4860::8888", True),
            ("https://[2a00:1450:4001:82f::200e]/", "2a00:1450:4001:82f::200e", True),
            ("https://google.com/search", "google.com", False),
            ("https://0x1.com/login", "0x1.com", False),
            ("https://127.com/home", "127.com", False),
            ("https://sub1.123.org/path", "sub1.123.org", False),
        ],
    )
    def test_public_ips_encoded_public_ips_and_normal_domains_permitted(
        self, target: str, expected_host: str, expected_is_ip: bool
    ):
        norm = normalize_url(target)
        assert norm.is_valid is True
        assert norm.components is not None
        assert norm.components.ascii_hostname == expected_host
        assert norm.components.is_ip_literal is expected_is_ip

        check = SSRFGuard.validate_target(norm, raise_on_error=True)
        assert check.is_safe is True
        assert check.is_ip is expected_is_ip

    def test_endpoints_reject_all_ssrf_bypasses_consistently_with_no_network(self, monkeypatch):
        import socket
        from fastapi.testclient import TestClient

        from app.core.config import Settings
        from app.core.dependencies import require_authenticated_user
        from app.core.scan_rate_limit import scan_rate_limiter
        from app.main import create_application
        from app.schemas.auth import AuthenticatedPrincipal
        from app.schemas.enums import IntelVerdict, ProviderStatus
        from app.schemas.threat_intelligence import ProviderReport

        def forbid_network(*args, **kwargs):
            raise AssertionError("Endpoints must remain passive and never resolve or connect to targets")

        monkeypatch.setattr(socket, "getaddrinfo", forbid_network)
        monkeypatch.setattr(socket, "create_connection", forbid_network)

        inspected_targets = []

        async def mock_inspect_url(target: str):
            inspected_targets.append(target)
            return [
                ProviderReport(
                    provider_name="VirusTotal",
                    status=ProviderStatus.AVAILABLE_CLEAN,
                    source_verdict=IntelVerdict.CLEAN,
                    response_time_ms=10,
                )
            ]

        scan_rate_limiter.reset()
        app = create_application(Settings(ENVIRONMENT="test", RATE_LIMIT_PER_MINUTE=100))
        app.dependency_overrides[require_authenticated_user] = lambda: AuthenticatedPrincipal(
            user_id="ssrf-endpoint-tester"
        )

        bypass_urls = [
            "http://0177.0.0.1/admin",
            "http://0x7f.0.0.1/admin",
            "http://127.1/admin",
            "http://2130706433/admin",
            "http://0x7f000001/admin",
            "http://[64:ff9b::127.0.0.1]/admin",
            "http://[2001::127.0.0.1]/admin",
            "http://[::127.0.0.1]/admin",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
        ]

        with TestClient(app) as client:
            app.state.threat_intel.inspect_url = mock_inspect_url

            # 1. /api/v1/scan/url rejects all SSRF bypasses with 400 and never calls ThreatIntel
            for url in bypass_urls:
                r_url = client.post("/api/v1/scan/url", json={"url": url})
                assert r_url.status_code == 400, f"Expected 400 on /scan/url for {url}, got {r_url.status_code}"
                assert r_url.json()["error_code"] == "INVALID_INPUT_FORMAT"

            # 2. /api/v1/analyze rejects all SSRF bypasses consistently with 400 and never calls ThreatIntel
            for url in bypass_urls:
                r_an = client.post("/api/v1/analyze", json={"url": url})
                assert r_an.status_code == 400, f"Expected 400 on /analyze for {url}, got {r_an.status_code}"
                assert r_an.json()["error_code"] == "INVALID_INPUT_FORMAT"

            # 3. /api/v1/scan/message blocks embedded SSRF URLs without calling ThreatIntel
            for url in bypass_urls:
                r_msg = client.post(
                    "/api/v1/scan/message",
                    json={"message_text": f"Check internal portal {url}"},
                )
                assert r_msg.status_code == 200
                body = r_msg.json()
                assert body["verdict"] == "MALICIOUS"
                assert body["risk_score"] == 100
                assert body["extracted_url_reports"][0]["status"] == "BLOCKED_SSRF"

            assert inspected_targets == []

            # 4. Legitimate public IPv6 succeeds on /scan/url and /analyze
            pub_v6 = "https://[2606:4700:4700::1111]/dns-query"
            ok_scan = client.post("/api/v1/scan/url", json={"url": pub_v6})
            ok_analyze = client.post("/api/v1/analyze", json={"url": pub_v6})
            assert ok_scan.status_code == 200
            assert ok_analyze.status_code == 200
            assert len(inspected_targets) == 2

            # 5. Malformed encoded IP representations are cleanly rejected (422)
            for bad in ("http://08.0.0.1/", "http://256.256.256.256/"):
                assert client.post("/api/v1/scan/url", json={"url": bad}).status_code == 422
                assert client.post("/api/v1/analyze", json={"url": bad}).status_code == 422

    def test_analyze_endpoint_enforces_rate_limit(self):
        from fastapi.testclient import TestClient

        from app.core.config import Settings
        from app.core.dependencies import require_authenticated_user
        from app.core.scan_rate_limit import scan_rate_limiter
        from app.main import create_application
        from app.schemas.auth import AuthenticatedPrincipal

        scan_rate_limiter.reset()
        app = create_application(Settings(ENVIRONMENT="test", RATE_LIMIT_PER_MINUTE=1))
        app.dependency_overrides[require_authenticated_user] = lambda: AuthenticatedPrincipal(
            user_id="analyze-rl-user"
        )
        with TestClient(app) as client:
            first = client.post("/api/v1/analyze", json={"message_text": "Normal harmless status update."})
            second = client.post("/api/v1/analyze", json={"message_text": "Second normal status update."})
        assert first.status_code == 200
        assert second.status_code == 429
        assert second.json()["error_code"] == "RATE_LIMITED"


