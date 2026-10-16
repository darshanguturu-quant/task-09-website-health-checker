"""Asynchronous DNS health and resolution prober."""

from __future__ import annotations

import ipaddress
import time
from urllib.parse import urlparse
import dns.asyncresolver
import dns.exception
import dns.resolver

from src.config import Settings, default_settings
from src.models.probes import DNSResult, ProbeStatus
from src.probers.base import BaseProber


class DNSProber(BaseProber[DNSResult]):
    """Asynchronous DNS resolver probe measuring query latency and record availability."""

    def __init__(self, settings: Settings | None = None, resolver: dns.asyncresolver.Resolver | None = None) -> None:
        super().__init__(settings)
        self.resolver = resolver or dns.asyncresolver.Resolver()
        self.resolver.timeout = self.settings.timeouts.dns_timeout
        self.resolver.lifetime = self.settings.timeouts.dns_timeout

    @property
    def name(self) -> str:
        return "DNSProber"

    @staticmethod
    def extract_domain(target: str) -> str:
        """Extract clean hostname or domain from target URL or host string."""
        target = target.strip()
        if target.startswith(("http://", "https://")):
            parsed = urlparse(target)
            hostname = parsed.hostname or target
            return hostname
        # If passed without scheme but has path or port
        if "/" in target:
            target = target.split("/")[0]
        if ":" in target and not target.startswith("["):
            # Check if it's host:port or ipv6
            parts = target.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                return parts[0]
        return target.strip("[]")

    async def probe(self, target: str, **kwargs: object) -> DNSResult:
        domain = self.extract_domain(target)
        if not domain:
            return DNSResult(
                domain=target,
                status=ProbeStatus.FAIL,
                error="Empty or invalid domain provided",
            )

        # Check if already a raw IP literal
        try:
            ipaddress.ip_address(domain)
            return DNSResult(
                domain=domain,
                resolved_ips=[domain],
                cnames=[],
                latency_ms=0.0,
                status=ProbeStatus.PASS,
            )
        except ValueError:
            pass

        start_time = time.perf_counter()
        resolved_ips: list[str] = []
        cnames: list[str] = []

        try:
            # Query IPv4 (A) records
            try:
                a_answers = await self.resolver.resolve(domain, "A")
                for rdata in a_answers:
                    resolved_ips.append(rdata.to_text())
                if a_answers.canonical_name and a_answers.canonical_name.to_text().rstrip(".") != domain:
                    cnames.append(a_answers.canonical_name.to_text().rstrip("."))
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                pass

            # Query IPv6 (AAAA) records
            try:
                aaaa_answers = await self.resolver.resolve(domain, "AAAA")
                for rdata in aaaa_answers:
                    resolved_ips.append(rdata.to_text())
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                pass

            # Query CNAME directly if not discovered yet
            if not cnames:
                try:
                    cname_answers = await self.resolver.resolve(domain, "CNAME")
                    for rdata in cname_answers:
                        cnames.append(rdata.to_text().rstrip("."))
                except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
                    pass

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            if not resolved_ips:
                return DNSResult(
                    domain=domain,
                    resolved_ips=[],
                    cnames=cnames,
                    latency_ms=round(elapsed_ms, 2),
                    status=ProbeStatus.FAIL,
                    error="No A or AAAA records resolved for domain",
                )

            return DNSResult(
                domain=domain,
                resolved_ips=resolved_ips,
                cnames=cnames,
                latency_ms=round(elapsed_ms, 2),
                status=ProbeStatus.PASS,
            )

        except dns.resolver.NXDOMAIN:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return DNSResult(
                domain=domain,
                resolved_ips=[],
                cnames=[],
                latency_ms=round(elapsed_ms, 2),
                status=ProbeStatus.FAIL,
                error=f"Domain {domain} does not exist (NXDOMAIN)",
            )
        except dns.exception.Timeout:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return DNSResult(
                domain=domain,
                resolved_ips=[],
                cnames=[],
                latency_ms=round(elapsed_ms, 2),
                status=ProbeStatus.FAIL,
                error="DNS query timed out",
            )
        except dns.exception.DNSException as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return DNSResult(
                domain=domain,
                resolved_ips=[],
                cnames=[],
                latency_ms=round(elapsed_ms, 2),
                status=ProbeStatus.FAIL,
                error=f"DNS resolution failure: {type(exc).__name__} - {str(exc)}",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return DNSResult(
                domain=domain,
                resolved_ips=[],
                cnames=[],
                latency_ms=round(elapsed_ms, 2),
                status=ProbeStatus.FAIL,
                error=f"Unexpected DNS resolution error: {str(exc)}",
            )

    def _handle_timeout(self, target: str, elapsed_ms: float) -> DNSResult:
        domain = self.extract_domain(target)
        return DNSResult(
            domain=domain,
            resolved_ips=[],
            cnames=[],
            latency_ms=round(elapsed_ms, 2),
            status=ProbeStatus.FAIL,
            error=f"DNS resolution timed out after {self.settings.timeouts.dns_timeout}s",
        )

    def _handle_error(self, target: str, exc: Exception, elapsed_ms: float) -> DNSResult:
        domain = self.extract_domain(target)
        return DNSResult(
            domain=domain,
            resolved_ips=[],
            cnames=[],
            latency_ms=round(elapsed_ms, 2),
            status=ProbeStatus.FAIL,
            error=f"DNS probe exception: {str(exc)}",
        )
