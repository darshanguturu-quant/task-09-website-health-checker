"""Data models for individual probe telemetry and results."""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class ProbeStatus(str, Enum):
    """Standardized probe execution outcome."""
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


class DNSResult(BaseModel):
    """Raw and structured DNS probe output."""
    domain: str
    resolved_ips: list[str] = Field(default_factory=list, description="Resolved IPv4 and IPv6 addresses")
    cnames: list[str] = Field(default_factory=list, description="Canonical name aliases")
    latency_ms: float = Field(default=0.0, description="DNS resolution duration in milliseconds")
    status: ProbeStatus = Field(default=ProbeStatus.PASS)
    error: Optional[str] = Field(default=None, description="DNS query error message if failed")

    @property
    def ip_addresses(self) -> list[str]:
        return self.resolved_ips

    @property
    def records_a(self) -> list[str]:
        return self.resolved_ips

    @property
    def query_time_ms(self) -> float:
        return self.latency_ms

    @property
    def cname_target(self) -> Optional[str]:
        return self.cnames[0] if self.cnames else None


class SSLResult(BaseModel):
    """SSL/TLS certificate inspection findings."""
    hostname: str
    is_valid: bool = Field(default=False, description="Certificate cryptographic validity")
    issuer: Optional[str] = Field(default=None, description="Certificate Authority (CA) issuer")
    subject: Optional[str] = Field(default=None, description="Certificate Subject CN")
    sans: list[str] = Field(default_factory=list, description="Subject Alternative Names")
    valid_from: Optional[str] = Field(default=None, description="Certificate validity start date (ISO)")
    valid_to: Optional[str] = Field(default=None, description="Certificate expiration date (ISO)")
    days_until_expiration: Optional[int] = Field(default=None, description="Days remaining until certificate expires")
    tls_version: Optional[str] = Field(default=None, description="Negotiated TLS version (e.g., TLSv1.3)")
    cipher: Optional[str] = Field(default=None, description="Negotiated cipher suite name")
    status: ProbeStatus = Field(default=ProbeStatus.PASS)
    error: Optional[str] = Field(default=None, description="SSL handshake or verification error")

    @property
    def issuer_name(self) -> Optional[str]:
        return self.issuer

    @property
    def valid_until(self) -> Optional[str]:
        return self.valid_to

    @property
    def protocol_version(self) -> Optional[str]:
        return self.tls_version


class RedirectHop(BaseModel):
    """Single hop in an HTTP redirect progression."""
    url: str
    status_code: int
    location: Optional[str] = None


class HTTPResult(BaseModel):
    """HTTP protocol and header inspection findings."""
    url: str
    final_url: str
    status_code: int = Field(default=0, description="Final HTTP status code")
    ttfb_ms: float = Field(default=0.0, description="Time to first byte in milliseconds")
    total_latency_ms: float = Field(default=0.0, description="Total request/response latency in milliseconds")
    content_type: Optional[str] = None
    content_length: Optional[int] = None
    redirect_chain: list[RedirectHop] = Field(default_factory=list, description="Sequence of redirect hops")
    security_headers: dict[str, Optional[str]] = Field(default_factory=dict, description="Inspected security headers and values")
    missing_security_headers: list[str] = Field(default_factory=list, description="Recommended security headers missing")
    is_spa: bool = Field(default=False, description="Whether HTML contains Single Page Application signatures")
    spa_markers: list[str] = Field(default_factory=list, description="Detected SPA indicators (e.g., root div, bundle scripts)")
    status: ProbeStatus = Field(default=ProbeStatus.PASS)
    error: Optional[str] = None

    @property
    def spa_detected(self) -> bool:
        return self.is_spa

    @property
    def total_time_ms(self) -> float:
        return self.total_latency_ms



class ConsoleMessage(BaseModel):
    """Captured browser console error or warning."""
    level: str  # error, warning, log
    text: str
    location: Optional[str] = None


class FailedRequest(BaseModel):
    """Network asset load failure encountered during browser rendering."""
    url: str
    method: str = "GET"
    failure_text: str
    status_code: Optional[int] = None


class BrowserResult(BaseModel):
    """Dynamic Playwright browser rendering and client-side integrity telemetry."""
    executed: bool = Field(default=False, description="Whether Tier 2 browser probe was executed")
    reason_for_execution: Optional[str] = Field(default=None, description="Trigger rule prompting browser escalation")
    page_title: Optional[str] = None
    dom_hydrated: bool = Field(default=True, description="Whether client framework hydrated non-empty DOM")
    console_errors: list[ConsoleMessage] = Field(default_factory=list, description="Uncaught console errors")
    uncaught_exceptions: list[str] = Field(default_factory=list, description="Page-level unhandled JS exceptions")
    failed_requests: list[FailedRequest] = Field(default_factory=list, description="Assets failing to load (4xx, 5xx, CORS)")
    screenshot_path: Optional[str] = Field(default=None, description="Local path to error visual capture")
    interactive_elements_count: int = Field(default=0, description="Count of clickable/interactive buttons or links")
    render_duration_ms: float = Field(default=0.0, description="Browser launch, render, and idle duration in ms")
    status: ProbeStatus = Field(default=ProbeStatus.SKIPPED)
    error: Optional[str] = None
