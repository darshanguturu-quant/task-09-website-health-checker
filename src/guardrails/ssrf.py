"""Production-grade SSRF (Server-Side Request Forgery) protection with DNS rebinding defense."""

from __future__ import annotations

import ipaddress
import socket
from typing import List, Tuple
from urllib.parse import urljoin, urlparse


class SSRFSecurityException(Exception):
    """Raised when a URL, IP, or redirect target violates security guardrails."""
    pass


class SSRFGuardrail:
    """Validates URLs, resolved IP addresses, and redirect hops against private,
    loopback, link-local, multicast, and cloud metadata CIDR ranges.
    
    Includes defenses against:
    - IPv4/IPv6 private network access (RFC 1918, RFC 4193).
    - Cloud instance metadata service (IMDS) attacks (169.254.169.254).
    - IPv4-mapped IPv6 obfuscation (::ffff:127.0.0.1).
    - DNS rebinding attacks via address pinning.
    - Protocol smuggling (restricts strictly to http / https).
    """

    # Forbidden IPv4 networks
    FORBIDDEN_IPV4_NETWORKS = [
        ipaddress.ip_network("0.0.0.0/8"),          # Current network (only valid as source)
        ipaddress.ip_network("10.0.0.0/8"),         # Private-use (RFC 1918)
        ipaddress.ip_network("100.64.0.0/10"),      # Shared Address Space / CGNAT (RFC 6598)
        ipaddress.ip_network("127.0.0.0/8"),        # Loopback (RFC 1122)
        ipaddress.ip_network("169.254.0.0/16"),     # Link-local & AWS/GCP/Azure IMDS (RFC 3927)
        ipaddress.ip_network("172.16.0.0/12"),      # Private-use (RFC 1918)
        ipaddress.ip_network("192.0.0.0/24"),       # IETF Protocol Assignments
        ipaddress.ip_network("192.0.2.0/24"),       # Documentation TEST-NET-1
        ipaddress.ip_network("192.168.0.0/16"),     # Private-use (RFC 1918)
        ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
        ipaddress.ip_network("198.51.100.0/24"),    # Documentation TEST-NET-2
        ipaddress.ip_network("203.0.113.0/24"),     # Documentation TEST-NET-3
        ipaddress.ip_network("224.0.0.0/4"),        # Multicast
        ipaddress.ip_network("240.0.0.0/4"),        # Reserved for future use
        ipaddress.ip_network("255.255.255.255/32"), # Limited broadcast
    ]

    # Forbidden IPv6 networks
    FORBIDDEN_IPV6_NETWORKS = [
        ipaddress.ip_network("::/128"),             # Unspecified address
        ipaddress.ip_network("::1/128"),            # Loopback
        ipaddress.ip_network("100::/64"),           # Discard-only prefix
        ipaddress.ip_network("fc00::/7"),           # Unique Local Addresses (ULA)
        ipaddress.ip_network("fe80::/10"),          # Link-Local Unicast
        ipaddress.ip_network("ff00::/8"),           # Multicast
        ipaddress.ip_network("2001:db8::/32"),      # Documentation
    ]

    CLOUD_METADATA_IP = ipaddress.ip_address("169.254.169.254")

    def __init__(self, allow_local: bool = False) -> None:
        """Initialize guardrail with optional local development testing override.
        
        Args:
            allow_local: If True, loopback (127.0.0.1/::1) is permitted for unit/integration
                         test servers. Cloud metadata (169.254.169.254) remains STRICTLY BLOCKED.
        """
        self.allow_local = allow_local

    def parse_and_validate_url(self, url: str) -> Tuple[str, str, int]:
        """Validate URL syntax, scheme, and extract hostname and port.
        
        Returns:
            Tuple of (scheme, hostname, port)
        Raises:
            SSRFSecurityException if URL scheme is not http/https or host is invalid.
        """
        if not url or not isinstance(url, str):
            raise SSRFSecurityException("Target URL cannot be empty.")

        url_stripped = url.strip()
        parsed = urlparse(url_stripped)

        if parsed.scheme.lower() not in ("http", "https"):
            raise SSRFSecurityException(
                f"Forbidden protocol scheme '{parsed.scheme}'. Only 'http' and 'https' are allowed."
            )

        hostname = parsed.hostname
        if not hostname:
            raise SSRFSecurityException(f"Invalid URL '{url}': No hostname specified.")

        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        return parsed.scheme.lower(), hostname, port

    def is_ip_forbidden(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, str]:
        """Check if an IP address falls into a forbidden or dangerous range."""
        # Normalize IPv4-mapped IPv6 address (e.g. ::ffff:127.0.0.1)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped

        # Strict check: Cloud metadata is ALWAYS forbidden, even in local testing mode
        if ip_obj == self.CLOUD_METADATA_IP:
            return True, f"Target IP {ip_obj} is a prohibited Cloud Instance Metadata Service (IMDS) address."

        # Loopback check with testing mode bypass
        if ip_obj.is_loopback:
            if self.allow_local:
                return False, ""
            return True, f"Target IP {ip_obj} is a forbidden loopback address."

        if isinstance(ip_obj, ipaddress.IPv4Address):
            for net in self.FORBIDDEN_IPV4_NETWORKS:
                if net.network_address == ipaddress.IPv4Address("127.0.0.0") and self.allow_local:
                    continue
                if ip_obj in net:
                    return True, f"Target IP {ip_obj} falls into restricted network range {net}."
        else:
            for net in self.FORBIDDEN_IPV6_NETWORKS:
                if net.network_address == ipaddress.IPv6Address("::1") and self.allow_local:
                    continue
                if ip_obj in net:
                    return True, f"Target IP {ip_obj} falls into restricted IPv6 range {net}."

        return False, ""

    def validate_ip(self, ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        """Validate a literal IP string against forbidden networks."""
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
        except ValueError as err:
            raise SSRFSecurityException(f"Invalid IP address format '{ip_str}': {err}")

        is_forbidden, reason = self.is_ip_forbidden(ip_obj)
        if is_forbidden:
            raise SSRFSecurityException(f"SSRF Policy Violation: {reason}")

        return ip_obj

    def resolve_and_validate_hostname(self, hostname: str, port: int = 80) -> List[str]:
        """Resolve hostname to all corresponding IP addresses and validate EVERY address.
        
        This prevents DNS rebinding vulnerabilities and dual-stack bypasses where
        one address is public but another points to an internal network.
        
        Returns:
            List of validated IP address strings.
        Raises:
            SSRFSecurityException if any resolved IP address is forbidden.
        """
        try:
            # Check if hostname is already a direct IP address
            direct_ip = ipaddress.ip_address(hostname)
            self.validate_ip(str(direct_ip))
            return [str(direct_ip)]
        except ValueError:
            pass  # Not a literal IP, proceed to DNS resolution

        try:
            addr_info = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as err:
            raise SSRFSecurityException(f"Failed to resolve hostname '{hostname}': {err}")

        if not addr_info:
            raise SSRFSecurityException(f"DNS resolution returned no records for hostname '{hostname}'.")

        validated_ips: List[str] = []
        for entry in addr_info:
            sockaddr = entry[4]
            ip_str = sockaddr[0]
            if ip_str not in validated_ips:
                self.validate_ip(ip_str)
                validated_ips.append(ip_str)

        return validated_ips

    def validate_url_and_pin_ip(self, url: str) -> Tuple[str, List[str]]:
        """Complete pre-flight verification: parses URL, resolves host, and validates IPs.
        
        Returns:
            Tuple of (normalized_url, validated_ip_list)
        """
        scheme, hostname, port = self.parse_and_validate_url(url)
        validated_ips = self.resolve_and_validate_hostname(hostname, port)
        return url.strip(), validated_ips

    def validate_redirect_target(self, current_url: str, location_header: str) -> Tuple[str, List[str]]:
        """Validate HTTP redirect target against SSRF rules before following it.
        
        Safeguards against open redirects pointing to internal network endpoints.
        """
        if not location_header:
            raise SSRFSecurityException("Empty redirect location header.")

        target_url = urljoin(current_url, location_header.strip())
        return self.validate_url_and_pin_ip(target_url)
