"""Asynchronous SSL/TLS socket and certificate health prober."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import ssl
from typing import Optional, Tuple
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from src.config import Settings, default_settings
from src.models.probes import ProbeStatus, SSLResult
from src.probers.base import BaseProber


class SSLProber(BaseProber[SSLResult]):
    """Probes SSL/TLS certificate validity, issuer, SANs, expiration, and negotiated cipher."""

    def __init__(self, settings: Settings | None = None) -> None:
        super().__init__(settings)

    @property
    def name(self) -> str:
        return "SSLProber"

    @staticmethod
    def parse_host_and_port(target: str) -> Tuple[str, int, bool]:
        """Extract hostname, port, and plaintext http indicator from target."""
        target = target.strip()
        is_http_plain = False
        if target.startswith("http://"):
            parsed = urlparse(target)
            hostname = parsed.hostname or "localhost"
            port = parsed.port or 80
            is_http_plain = True
            return hostname, port, is_http_plain
        elif target.startswith("https://"):
            parsed = urlparse(target)
            hostname = parsed.hostname or "localhost"
            port = parsed.port or 443
            return hostname, port, is_http_plain

        # Handle host:port without scheme
        if ":" in target and not target.startswith("["):
            parts = target.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                return parts[0], int(parts[1]), False

        return target.strip("[]/"), 443, False

    def _parse_certificate(self, der_cert: bytes) -> dict:
        """Parse raw DER bytes into structured certificate attributes."""
        cert = x509.load_der_x509_certificate(der_cert)
        
        # Subject Common Name
        subject_cn = None
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            subject_cn = attr.value
            break

        # Issuer Organization or Common Name
        issuer = None
        for attr in cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME):
            issuer = attr.value
            break
        if not issuer:
            for attr in cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME):
                issuer = attr.value
                break

        # Subject Alternative Names (SANs)
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            san_ext = ext.value
            sans = [str(name) for name in san_ext.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            pass

        # Expiry calculation
        if hasattr(cert, "not_valid_before_utc"):
            valid_from_dt = cert.not_valid_before_utc
            valid_to_dt = cert.not_valid_after_utc
        else:
            valid_from_dt = cert.not_valid_before.replace(tzinfo=timezone.utc)
            valid_to_dt = cert.not_valid_after.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        days_until_expiration = (valid_to_dt - now).days

        return {
            "subject": subject_cn,
            "issuer": issuer,
            "sans": sans,
            "valid_from": valid_from_dt.isoformat(),
            "valid_to": valid_to_dt.isoformat(),
            "days_until_expiration": days_until_expiration,
        }

    async def _fetch_cert(
        self, hostname: str, port: int, verify: bool
    ) -> Tuple[bytes | None, str | None, str | None, Optional[Exception]]:
        """Connect to TLS endpoint and extract raw certificate, cipher, and tls version."""
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    hostname,
                    port,
                    ssl=ctx,
                    server_hostname=hostname if ctx.check_hostname else None,
                ),
                timeout=self.settings.timeouts.tls_timeout,
            )
            ssl_obj = writer.get_extra_info("ssl_object")
            der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
            cipher_info = writer.get_extra_info("cipher")
            cipher_name = cipher_info[0] if cipher_info else None
            tls_version = cipher_info[1] if cipher_info else None
            return der_cert, cipher_name, tls_version, None
        except Exception as exc:
            return None, None, None, exc
        finally:
            if writer:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def probe(self, target: str, **kwargs: object) -> SSLResult:
        hostname, port, is_http_plain = self.parse_host_and_port(target)

        if is_http_plain and port == 80:
            return SSLResult(
                hostname=hostname,
                is_valid=False,
                status=ProbeStatus.SKIPPED,
                error="Target is plaintext HTTP (port 80); SSL/TLS not configured",
            )

        # 1. Attempt verified SSL handshake
        der_cert, cipher, tls_version, verify_err = await self._fetch_cert(hostname, port, verify=True)

        if verify_err is None and der_cert is not None:
            # Verified successfully
            cert_data = self._parse_certificate(der_cert)
            days_left = cert_data["days_until_expiration"]

            # Assess status based on expiration and TLS version
            status = ProbeStatus.PASS
            error_note = None

            if days_left < 0:
                status = ProbeStatus.FAIL
                error_note = f"Certificate has expired ({days_left} days remaining)"
            elif days_left <= self.settings.thresholds.ssl_expiry_critical_days:
                status = ProbeStatus.WARN
                error_note = f"Critical: Certificate expires in {days_left} days"
            elif days_left <= self.settings.thresholds.ssl_expiry_warning_days:
                status = ProbeStatus.WARN
                error_note = f"Warning: Certificate expires in {days_left} days"
            elif tls_version in ("TLSv1", "TLSv1.1"):
                status = ProbeStatus.WARN
                error_note = f"Warning: Obsolete TLS version negotiated ({tls_version})"

            return SSLResult(
                hostname=hostname,
                is_valid=True,
                issuer=cert_data["issuer"],
                subject=cert_data["subject"],
                sans=cert_data["sans"],
                valid_from=cert_data["valid_from"],
                valid_to=cert_data["valid_to"],
                days_until_expiration=days_left,
                tls_version=tls_version,
                cipher=cipher,
                status=status,
                error=error_note,
            )

        # 2. Handshake failed verification: fetch unverified cert for rich diagnostics
        unverified_cert, unv_cipher, unv_tls, unv_err = await self._fetch_cert(hostname, port, verify=False)

        if unverified_cert is not None:
            try:
                cert_data = self._parse_certificate(unverified_cert)
                err_msg = str(verify_err) if verify_err else "SSL certificate verification failed"
                return SSLResult(
                    hostname=hostname,
                    is_valid=False,
                    issuer=cert_data["issuer"],
                    subject=cert_data["subject"],
                    sans=cert_data["sans"],
                    valid_from=cert_data["valid_from"],
                    valid_to=cert_data["valid_to"],
                    days_until_expiration=cert_data["days_until_expiration"],
                    tls_version=unv_tls,
                    cipher=unv_cipher,
                    status=ProbeStatus.FAIL,
                    error=f"Certificate verification failed: {err_msg}",
                )
            except Exception:
                pass

        # 3. Complete TLS connection failure
        return SSLResult(
            hostname=hostname,
            is_valid=False,
            status=ProbeStatus.FAIL,
            error=f"TLS connection failed on {hostname}:{port} - {str(verify_err or unv_err)}",
        )

    def _handle_timeout(self, target: str, elapsed_ms: float) -> SSLResult:
        hostname, _, _ = self.parse_host_and_port(target)
        return SSLResult(
            hostname=hostname,
            is_valid=False,
            status=ProbeStatus.FAIL,
            error=f"TLS handshake timed out after {self.settings.timeouts.tls_timeout}s",
        )

    def _handle_error(self, target: str, exc: Exception, elapsed_ms: float) -> SSLResult:
        hostname, _, _ = self.parse_host_and_port(target)
        return SSLResult(
            hostname=hostname,
            is_valid=False,
            status=ProbeStatus.FAIL,
            error=f"SSL probe exception: {str(exc)}",
        )
