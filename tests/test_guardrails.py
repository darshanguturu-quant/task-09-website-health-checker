"""Unit tests for SSRF guardrails, IP filtering, and secret sanitization."""

import pytest
from src.guardrails.sanitizer import sanitize_headers, sanitize_url
from src.guardrails.ssrf import SSRFGuardrail, SSRFSecurityException


class TestSSRFGuardrail:
    """Test suite for URL parsing, forbidden IP verification, and redirect protection."""

    def test_valid_schemes(self):
        guard = SSRFGuardrail(allow_local=True)
        scheme, host, port = guard.parse_and_validate_url("http://localhost:8080/test")
        assert scheme == "http"
        assert host == "localhost"
        assert port == 8080

        scheme, host, port = guard.parse_and_validate_url("https://example.com/api")
        assert scheme == "https"
        assert host == "example.com"
        assert port == 443

    def test_invalid_schemes_rejected(self):
        guard = SSRFGuardrail()
        with pytest.raises(SSRFSecurityException, match="Forbidden protocol scheme"):
            guard.parse_and_validate_url("file:///etc/passwd")

        with pytest.raises(SSRFSecurityException, match="Forbidden protocol scheme"):
            guard.parse_and_validate_url("gopher://127.0.0.1:70")

        with pytest.raises(SSRFSecurityException, match="Forbidden protocol scheme"):
            guard.parse_and_validate_url("ftp://ftp.example.com")

        with pytest.raises(SSRFSecurityException, match="cannot be empty"):
            guard.parse_and_validate_url("")

    def test_forbidden_ipv4_ranges(self):
        guard = SSRFGuardrail(allow_local=False)

        forbidden_ips = [
            "127.0.0.1",        # Loopback
            "127.1.2.3",        # Entire 127/8
            "10.0.0.1",         # RFC 1918 Class A
            "10.254.1.1",
            "172.16.0.1",       # RFC 1918 Class B
            "172.31.255.254",
            "192.168.1.1",      # RFC 1918 Class C
            "169.254.169.254",  # AWS/GCP Metadata
            "169.254.1.1",      # Link-local
            "0.0.0.0",          # Current network
            "100.64.0.1",       # CGNAT
            "224.0.0.1",        # Multicast
        ]

        for ip in forbidden_ips:
            with pytest.raises(SSRFSecurityException, match="SSRF Policy Violation"):
                guard.validate_ip(ip)

    def test_forbidden_ipv6_ranges(self):
        guard = SSRFGuardrail(allow_local=False)

        forbidden_ipv6 = [
            "::1",          # Loopback
            "fe80::1",      # Link-local
            "fc00::1",      # Unique Local Address (ULA)
            "ff02::1",      # Multicast
            "::ffff:127.0.0.1",       # IPv4-mapped loopback
            "::ffff:169.254.169.254", # IPv4-mapped metadata
        ]

        for ip in forbidden_ipv6:
            with pytest.raises(SSRFSecurityException, match="SSRF Policy Violation"):
                guard.validate_ip(ip)

    def test_allow_local_override_behavior(self):
        # With allow_local=True, loopback is allowed for local test fixtures
        local_guard = SSRFGuardrail(allow_local=True)
        validated = local_guard.validate_ip("127.0.0.1")
        assert str(validated) == "127.0.0.1"

        # BUT cloud metadata MUST STILL BE BLOCKED even in allow_local mode
        with pytest.raises(SSRFSecurityException, match="Cloud Instance Metadata Service"):
            local_guard.validate_ip("169.254.169.254")

    def test_redirect_validation(self):
        guard = SSRFGuardrail(allow_local=False)

        # Valid relative redirect
        target_url, _ = guard.validate_redirect_target("https://example.com/login", "/dashboard")
        assert target_url == "https://example.com/dashboard"

        # Forbidden open redirect to metadata
        with pytest.raises(SSRFSecurityException, match="SSRF Policy Violation"):
            guard.validate_redirect_target(
                "https://example.com/redirect",
                "http://169.254.169.254/latest/meta-data/"
            )

        # Forbidden open redirect to internal LAN
        with pytest.raises(SSRFSecurityException, match="SSRF Policy Violation"):
            guard.validate_redirect_target(
                "https://example.com/redirect",
                "http://192.168.1.1/admin"
            )

    def test_direct_ip_hostname(self):
        guard = SSRFGuardrail(allow_local=True)
        ips = guard.resolve_and_validate_hostname("127.0.0.1", 80)
        assert ips == ["127.0.0.1"]

    def test_dns_resolution_failure(self):
        guard = SSRFGuardrail()
        with pytest.raises(SSRFSecurityException, match="Failed to resolve hostname"):
            guard.resolve_and_validate_hostname("this-domain-does-not-exist-at-all-xyz123987.org", 80)

    def test_validate_url_and_pin_ip(self):
        guard = SSRFGuardrail(allow_local=True)
        url, ips = guard.validate_url_and_pin_ip("http://127.0.0.1:8000/health")
        assert url == "http://127.0.0.1:8000/health"
        assert ips == ["127.0.0.1"]


class TestSanitizer:
    """Test suite for credential, cookie, and token sanitization."""

    def test_header_sanitization(self):
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer super-secret-jwt-token",
            "Cookie": "session_id=abcdef123456",
            "X-Api-Key": "secret-api-key",
            "User-Agent": "AIntropy-HealthChecker",
            "X-Custom-Secret": "sensitive-data",
        }

        sanitized = sanitize_headers(headers)
        assert sanitized["Content-Type"] == "application/json"
        assert sanitized["User-Agent"] == "AIntropy-HealthChecker"
        assert sanitized["Authorization"] == "[REDACTED]"
        assert sanitized["Cookie"] == "[REDACTED]"
        assert sanitized["X-Api-Key"] == "[REDACTED]"
        assert sanitized["X-Custom-Secret"] == "[REDACTED]"

    def test_url_sanitization(self):
        # Strip basic auth credentials
        url_with_auth = "https://admin:supersecret@example.com/dashboard"
        assert sanitize_url(url_with_auth) == "https://example.com/dashboard"

        # Mask sensitive query params
        url_with_tokens = "https://example.com/api?user=john&token=secret123&api_key=xyz&page=2"
        sanitized = sanitize_url(url_with_tokens)
        assert "user=john" in sanitized
        assert "page=2" in sanitized
        assert "token=%5BREDACTED%5D" in sanitized
        assert "api_key=%5BREDACTED%5D" in sanitized
