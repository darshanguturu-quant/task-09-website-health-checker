"""Asynchronous HTTP prober measuring status, TTFB, latency, headers, and SPA signatures."""

from __future__ import annotations

import re
import time
from typing import Optional, Set
from urllib.parse import urljoin, urlparse
import aiohttp

from src.config import Settings, default_settings
from src.models.probes import HTTPResult, ProbeStatus, RedirectHop
from src.probers.base import BaseProber


class HTTPProber(BaseProber[HTTPResult]):
    """Probes HTTP status, response latency, redirect sequences, security headers, and SPA markers."""

    RECOMMENDED_SECURITY_HEADERS = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ]

    SPA_PATTERNS = [
        (re.compile(r'<div[^>]+id=["\']root["\']', re.IGNORECASE), '<div id="root"> (React)'),
        (re.compile(r'<div[^>]+id=["\']app["\']', re.IGNORECASE), '<div id="app"> (Vue/Generic SPA)'),
        (re.compile(r'<div[^>]+id=["\']__next["\']', re.IGNORECASE), '<div id="__next"> (Next.js)'),
        (re.compile(r'<app-root[ >]', re.IGNORECASE), '<app-root> (Angular)'),
        (re.compile(r'<script[^>]+type=["\']module["\']', re.IGNORECASE), '<script type="module"> (Vite/ESM SPA)'),
        (re.compile(r'data-reactroot', re.IGNORECASE), 'data-reactroot (React SSR/Hydration)'),
        (re.compile(r'<div[^>]+id=["\']svelte["\']', re.IGNORECASE), '<div id="svelte"> (Svelte)'),
    ]

    def __init__(self, settings: Settings | None = None) -> None:
        super().__init__(settings)

    @property
    def name(self) -> str:
        return "HTTPProber"

    @staticmethod
    def normalize_url(target: str) -> str:
        """Ensure the target has a valid scheme."""
        target = target.strip()
        if not target.startswith(("http://", "https://")):
            return f"https://{target}"
        return target

    def _detect_spa_markers(self, html_content: str) -> tuple[bool, list[str]]:
        """Inspect HTML content for Single Page Application patterns."""
        markers: list[str] = []
        for pattern, label in self.SPA_PATTERNS:
            if pattern.search(html_content):
                markers.append(label)
        return len(markers) > 0, markers

    def _evaluate_security_headers(self, headers: aiohttp.typedefs.LooseHeaders) -> tuple[dict[str, Optional[str]], list[str]]:
        """Extract and check required OWASP security headers."""
        headers_lower = {k.lower(): v for k, v in headers.items()}
        found_headers: dict[str, Optional[str]] = {}
        missing_headers: list[str] = []

        for header_name in self.RECOMMENDED_SECURITY_HEADERS:
            if header_name in headers_lower:
                found_headers[header_name] = headers_lower[header_name]
            else:
                found_headers[header_name] = None
                missing_headers.append(header_name)

        return found_headers, missing_headers

    async def probe(self, target: str, **kwargs: object) -> HTTPResult:
        url = self.normalize_url(target)
        client_timeout = aiohttp.ClientTimeout(
            total=self.settings.timeouts.http_total_timeout,
            connect=self.settings.timeouts.http_connect_timeout,
            sock_read=self.settings.timeouts.http_total_timeout,
        )
        custom_headers = {
            "User-Agent": self.settings.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }

        current_url = url
        redirect_chain: list[RedirectHop] = []
        visited_urls: Set[str] = set()

        total_start = time.perf_counter()
        ttfb_ms = 0.0
        total_latency_ms = 0.0

        connector = aiohttp.TCPConnector(ssl=False)  # SSL verification handled by SSLProber
        async with aiohttp.ClientSession(timeout=client_timeout, headers=custom_headers, connector=connector) as session:
            while len(redirect_chain) <= self.settings.thresholds.max_redirect_hops:
                if current_url in visited_urls:
                    return HTTPResult(
                        url=url,
                        final_url=current_url,
                        status_code=310,
                        ttfb_ms=round(ttfb_ms, 2),
                        total_latency_ms=round((time.perf_counter() - total_start) * 1000, 2),
                        redirect_chain=redirect_chain,
                        status=ProbeStatus.FAIL,
                        error="Redirect loop detected",
                    )
                visited_urls.add(current_url)

                req_start = time.perf_counter()
                try:
                    async with session.get(current_url, allow_redirects=False) as resp:
                        req_ttfb = (time.perf_counter() - req_start) * 1000
                        if not redirect_chain:
                            ttfb_ms = req_ttfb

                        # Check for redirects
                        if 300 <= resp.status < 400 and "Location" in resp.headers:
                            loc = resp.headers["Location"]
                            next_url = urljoin(current_url, loc)
                            redirect_chain.append(RedirectHop(
                                url=current_url,
                                status_code=resp.status,
                                location=next_url,
                            ))
                            current_url = next_url
                            continue

                        # Terminal response reached
                        body_bytes = await resp.read()
                        total_latency_ms = (time.perf_counter() - total_start) * 1000
                        content_type = resp.headers.get("Content-Type")
                        content_length = len(body_bytes)

                        # Detect SPA markers if HTML
                        is_spa = False
                        spa_markers: list[str] = []
                        if content_type and "html" in content_type.lower():
                            html_text = body_bytes[:100000].decode("utf-8", errors="ignore")
                            is_spa, spa_markers = self._detect_spa_markers(html_text)

                        # Security headers
                        sec_headers, missing_sec_headers = self._evaluate_security_headers(resp.headers)

                        # Status classification
                        status = ProbeStatus.PASS
                        error_msg = None

                        if resp.status >= 500:
                            status = ProbeStatus.FAIL
                            error_msg = f"Server returned error status code: {resp.status}"
                        elif resp.status >= 400:
                            status = ProbeStatus.WARN
                            error_msg = f"Client error status code: {resp.status}"
                        elif total_latency_ms > self.settings.thresholds.ttfb_critical_ms:
                            status = ProbeStatus.WARN
                            error_msg = f"High response latency ({round(total_latency_ms, 1)}ms)"

                        return HTTPResult(
                            url=url,
                            final_url=current_url,
                            status_code=resp.status,
                            ttfb_ms=round(ttfb_ms, 2),
                            total_latency_ms=round(total_latency_ms, 2),
                            content_type=content_type,
                            content_length=content_length,
                            redirect_chain=redirect_chain,
                            security_headers=sec_headers,
                            missing_security_headers=missing_sec_headers,
                            is_spa=is_spa,
                            spa_markers=spa_markers,
                            status=status,
                            error=error_msg,
                        )

                except aiohttp.ClientConnectorError as exc:
                    return HTTPResult(
                        url=url,
                        final_url=current_url,
                        status_code=0,
                        ttfb_ms=0.0,
                        total_latency_ms=round((time.perf_counter() - total_start) * 1000, 2),
                        redirect_chain=redirect_chain,
                        status=ProbeStatus.FAIL,
                        error=f"Connection error: {str(exc)}",
                    )
                except TimeoutError:
                    return HTTPResult(
                        url=url,
                        final_url=current_url,
                        status_code=0,
                        ttfb_ms=round(ttfb_ms, 2),
                        total_latency_ms=round((time.perf_counter() - total_start) * 1000, 2),
                        redirect_chain=redirect_chain,
                        status=ProbeStatus.FAIL,
                        error=f"HTTP request timed out after {self.settings.timeouts.http_total_timeout}s",
                    )
                except Exception as exc:
                    return HTTPResult(
                        url=url,
                        final_url=current_url,
                        status_code=0,
                        ttfb_ms=round(ttfb_ms, 2),
                        total_latency_ms=round((time.perf_counter() - total_start) * 1000, 2),
                        redirect_chain=redirect_chain,
                        status=ProbeStatus.FAIL,
                        error=f"HTTP probe failure: {str(exc)}",
                    )

            # Exceeded max redirects
            return HTTPResult(
                url=url,
                final_url=current_url,
                status_code=300,
                ttfb_ms=round(ttfb_ms, 2),
                total_latency_ms=round((time.perf_counter() - total_start) * 1000, 2),
                redirect_chain=redirect_chain,
                status=ProbeStatus.FAIL,
                error=f"Exceeded maximum redirect hops ({self.settings.thresholds.max_redirect_hops})",
            )

    def _handle_timeout(self, target: str, elapsed_ms: float) -> HTTPResult:
        url = self.normalize_url(target)
        return HTTPResult(
            url=url,
            final_url=url,
            status_code=0,
            ttfb_ms=0.0,
            total_latency_ms=round(elapsed_ms, 2),
            status=ProbeStatus.FAIL,
            error=f"HTTP request timed out after {self.settings.timeouts.http_total_timeout}s",
        )

    def _handle_error(self, target: str, exc: Exception, elapsed_ms: float) -> HTTPResult:
        url = self.normalize_url(target)
        return HTTPResult(
            url=url,
            final_url=url,
            status_code=0,
            ttfb_ms=0.0,
            total_latency_ms=round(elapsed_ms, 2),
            status=ProbeStatus.FAIL,
            error=f"HTTP probe exception: {str(exc)}",
        )
