"""Comprehensive test suite for Tier 1 Fast Deterministic Probers."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import dns.exception
import dns.resolver

from src.config import Settings
from src.models.probes import ProbeStatus
from src.probers.base import BaseProber
from src.probers.dns_probe import DNSProber
from src.probers.http_probe import HTTPProber
from src.probers.ssl_probe import SSLProber
from tests.mock_server import run_mock_server


# --- Test Helpers for Certificate Generation ---

def generate_test_cert_der(days_valid: int = 40, common_name: str = "example.com", is_expired: bool = False) -> bytes:
    """Generate an in-memory DER-encoded x509 certificate for offline testing."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Security CA"),
    ])
    now = datetime.now(timezone.utc)
    if is_expired:
        not_before = now - timedelta(days=60)
        not_after = now - timedelta(days=10)
    else:
        not_before = now - timedelta(days=1)
        not_after = now + timedelta(days=days_valid)

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(common_name), x509.DNSName(f"api.{common_name}")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


# --- BaseProber Tests ---

class DummyProber(BaseProber[str]):
    @property
    def name(self) -> str:
        return "DummyProber"

    async def probe(self, target: str, **kwargs: object) -> str:
        if target == "timeout":
            await asyncio.sleep(0.5)
            return "too_late"
        if target == "error":
            raise ValueError("Intentional dummy error")
        return f"healthy-{target}"

    def _handle_timeout(self, target: str, elapsed_ms: float) -> str:
        return f"timeout-fallback-{target}"

    def _handle_error(self, target: str, exc: Exception, elapsed_ms: float) -> str:
        return f"error-fallback-{str(exc)}"


@pytest.mark.asyncio
async def test_base_prober_lifecycle():
    prober = DummyProber()
    assert prober.name == "DummyProber"

    res_ok = await prober.execute("sample.com")
    assert res_ok == "healthy-sample.com"

    res_timeout = await prober.execute("timeout", timeout=0.05)
    assert res_timeout == "timeout-fallback-timeout"

    res_error = await prober.execute("error")
    assert res_error == "error-fallback-Intentional dummy error"


# --- DNSProber Tests ---

class TestDNSProber:
    def test_extract_domain(self):
        assert DNSProber.extract_domain("https://example.com/api/v1") == "example.com"
        assert DNSProber.extract_domain("http://sub.domain.org:8080/path") == "sub.domain.org"
        assert DNSProber.extract_domain("example.com:443") == "example.com"
        assert DNSProber.extract_domain("test.io") == "test.io"
        assert DNSProber.extract_domain("[2001:db8::1]") == "2001:db8::1"

    @pytest.mark.asyncio
    async def test_raw_ip_input(self):
        prober = DNSProber()
        result = await prober.execute("1.1.1.1")
        assert result.status == ProbeStatus.PASS
        assert result.resolved_ips == ["1.1.1.1"]
        assert result.domain == "1.1.1.1"

    @pytest.mark.asyncio
    async def test_empty_domain(self):
        prober = DNSProber()
        result = await prober.execute("")
        assert result.status == ProbeStatus.FAIL
        assert "Empty or invalid" in (result.error or "")

    @pytest.mark.asyncio
    async def test_successful_resolution_mock(self):
        mock_resolver = MagicMock()
        mock_a = MagicMock()
        mock_a.to_text.return_value = "93.184.216.34"
        cname_obj = MagicMock()
        cname_obj.to_text.return_value = "example.com."
        mock_a_answers = [mock_a]
        mock_a_answers_obj = MagicMock()
        mock_a_answers_obj.__iter__.return_value = mock_a_answers
        mock_a_answers_obj.canonical_name = cname_obj

        mock_resolver.resolve = AsyncMock(return_value=mock_a_answers_obj)
        prober = DNSProber(resolver=mock_resolver)

        result = await prober.execute("example.com")
        assert result.status == ProbeStatus.PASS
        assert "93.184.216.34" in result.resolved_ips
        assert result.latency_ms >= 0.0

    @pytest.mark.asyncio
    async def test_nxdomain_handling(self):
        mock_resolver = MagicMock()
        mock_resolver.resolve = AsyncMock(side_effect=dns.resolver.NXDOMAIN())
        prober = DNSProber(resolver=mock_resolver)

        result = await prober.execute("nonexistent.invalid")
        assert result.status == ProbeStatus.FAIL
        assert "NXDOMAIN" in (result.error or "")

    @pytest.mark.asyncio
    async def test_dns_timeout_handling(self):
        mock_resolver = MagicMock()
        mock_resolver.resolve = AsyncMock(side_effect=dns.exception.Timeout())
        prober = DNSProber(resolver=mock_resolver)

        result = await prober.execute("timeout.example.com")
        assert result.status == ProbeStatus.FAIL
        assert "timed out" in (result.error or "")


# --- SSLProber Tests ---

class TestSSLProber:
    def test_parse_host_and_port(self):
        assert SSLProber.parse_host_and_port("https://example.com") == ("example.com", 443, False)
        assert SSLProber.parse_host_and_port("http://example.com") == ("example.com", 80, True)
        assert SSLProber.parse_host_and_port("https://example.com:8443/test") == ("example.com", 8443, False)
        assert SSLProber.parse_host_and_port("example.com:443") == ("example.com", 443, False)

    @pytest.mark.asyncio
    async def test_http_plain_skipped(self):
        prober = SSLProber()
        result = await prober.execute("http://example.com")
        assert result.status == ProbeStatus.SKIPPED
        assert "plaintext HTTP" in (result.error or "")

    def test_certificate_parsing_valid(self):
        der_bytes = generate_test_cert_der(days_valid=45, common_name="secure.example.com")
        prober = SSLProber()
        data = prober._parse_certificate(der_bytes)

        assert data["subject"] == "secure.example.com"
        assert data["issuer"] == "Test Security CA"
        assert "secure.example.com" in data["sans"]
        assert "api.secure.example.com" in data["sans"]
        assert data["days_until_expiration"] >= 43

    def test_certificate_parsing_expired(self):
        der_bytes = generate_test_cert_der(is_expired=True, common_name="expired.example.com")
        prober = SSLProber()
        data = prober._parse_certificate(der_bytes)

        assert data["days_until_expiration"] < 0

    @pytest.mark.asyncio
    async def test_probe_valid_mock(self):
        der_bytes = generate_test_cert_der(days_valid=60, common_name="valid.mock")
        prober = SSLProber()

        with patch.object(prober, "_fetch_cert", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = (der_bytes, "TLS_AES_256_GCM_SHA384", "TLSv1.3", None)
            res = await prober.execute("https://valid.mock")

            assert res.status == ProbeStatus.PASS
            assert res.is_valid is True
            assert res.tls_version == "TLSv1.3"
            assert res.subject == "valid.mock"
            assert res.days_until_expiration >= 58

    @pytest.mark.asyncio
    async def test_probe_expiring_soon_warning(self):
        der_bytes = generate_test_cert_der(days_valid=15, common_name="expiring.mock")
        prober = SSLProber()

        with patch.object(prober, "_fetch_cert", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = (der_bytes, "TLS_AES_256_GCM_SHA384", "TLSv1.3", None)
            res = await prober.execute("https://expiring.mock")

            assert res.status == ProbeStatus.WARN
            assert res.is_valid is True
            assert "expires in" in (res.error or "").lower()

    @pytest.mark.asyncio
    async def test_probe_expired_fail(self):
        der_bytes = generate_test_cert_der(is_expired=True, common_name="expired.mock")
        prober = SSLProber()

        with patch.object(prober, "_fetch_cert", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = (der_bytes, "TLS_AES_256_GCM_SHA384", "TLSv1.3", None)
            res = await prober.execute("https://expired.mock")

            assert res.status == ProbeStatus.FAIL
            assert "expired" in (res.error or "").lower()

    @pytest.mark.asyncio
    async def test_probe_connection_refused(self):
        prober = SSLProber()
        with patch.object(prober, "_fetch_cert", new_callable=AsyncMock) as mock_fetch:
            mock_fetch.return_value = (None, None, None, ConnectionRefusedError("Connection refused"))
            res = await prober.execute("https://unreachable.mock")

            assert res.status == ProbeStatus.FAIL
            assert res.is_valid is False
            assert "connection refused" in (res.error or "").lower()


# --- HTTPProber Tests with Mock Server ---

@pytest.mark.asyncio
class TestHTTPProber:
    async def test_healthy_endpoint(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/healthy")

            assert result.status == ProbeStatus.PASS
            assert result.status_code == 200
            assert result.ttfb_ms > 0
            assert result.total_latency_ms >= result.ttfb_ms
            assert result.is_spa is False
            assert "strict-transport-security" in result.security_headers
            assert len(result.missing_security_headers) == 0

    async def test_spa_detection(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/spa")

            assert result.status == ProbeStatus.PASS
            assert result.is_spa is True
            assert len(result.spa_markers) >= 2
            assert any("root" in m for m in result.spa_markers)
            assert any("module" in m for m in result.spa_markers)

    async def test_missing_security_headers(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/missing-headers")

            assert result.status == ProbeStatus.PASS
            assert len(result.missing_security_headers) == 5
            assert "content-security-policy" in result.missing_security_headers

    async def test_server_error_500(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/error-500")

            assert result.status == ProbeStatus.FAIL
            assert result.status_code == 500
            assert "500" in (result.error or "")

    async def test_client_error_404(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/error-404")

            assert result.status == ProbeStatus.WARN
            assert result.status_code == 404
            assert "404" in (result.error or "")

    async def test_redirect_chain_following(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/redirect-chain")

            assert result.status == ProbeStatus.PASS
            assert result.status_code == 200
            assert len(result.redirect_chain) == 2
            assert result.redirect_chain[0].status_code == 302
            assert result.redirect_chain[1].status_code == 302
            assert result.final_url.endswith("/healthy")

    async def test_redirect_loop_detection(self):
        async with run_mock_server() as base_url:
            prober = HTTPProber()
            result = await prober.execute(f"{base_url}/redirect-loop")

            assert result.status == ProbeStatus.FAIL
            assert "loop" in (result.error or "").lower()

    async def test_connection_failure(self):
        prober = HTTPProber()
        # Connect to a random closed port
        result = await prober.execute("http://127.0.0.1:54321")
        assert result.status == ProbeStatus.FAIL
        assert "Connection error" in (result.error or "")
