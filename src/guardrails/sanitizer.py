"""Header and secret sanitization to protect sensitive credentials from telemetry logs."""

from __future__ import annotations

import re
from typing import Dict, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "bearer",
    "token",
    "secret",
}

SENSITIVE_PARAM_PATTERNS = re.compile(
    r"(token|key|api_?key|secret|password|pwd|auth|access_?token|session)",
    re.IGNORECASE,
)


def sanitize_headers(headers: Dict[str, Optional[str]]) -> Dict[str, Optional[str]]:
    """Return a copy of headers with sensitive values masked."""
    sanitized: Dict[str, Optional[str]] = {}
    for key, val in headers.items():
        if val is None:
            sanitized[key] = None
            continue
        if key.lower() in SENSITIVE_HEADER_KEYS or SENSITIVE_PARAM_PATTERNS.search(key):
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = val
    return sanitized


def sanitize_url(url: str) -> str:
    """Strip embedded basic auth credentials and mask sensitive query parameters."""
    if not url:
        return ""

    parsed = urlparse(url)

    # Strip embedded credentials (e.g. https://user:pass@example.com)
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = netloc.split("@")[-1]

    # Sanitize query parameters
    query_params = parse_qsl(parsed.query, keep_blank_values=True)
    sanitized_params = []
    for k, v in query_params:
        if SENSITIVE_PARAM_PATTERNS.search(k):
            sanitized_params.append((k, "[REDACTED]"))
        else:
            sanitized_params.append((k, v))

    new_query = urlencode(sanitized_params)
    sanitized_parsed = parsed._replace(netloc=netloc, query=new_query)
    return urlunparse(sanitized_parsed)
