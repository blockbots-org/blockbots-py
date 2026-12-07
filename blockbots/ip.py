"""Client IP resolution.

The address comes from the socket. Forwarding headers are honoured only when the
request arrived from a private address, from Cloudflare (ranges built in), or from a
range the caller listed in ``trusted_proxies``. Trusting those headers
unconditionally lets anyone pick their own IP with one curl flag, which defeats the
verdict cache and the token's IP binding at once.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Mapping, Sequence

UNKNOWN = "unknown"

# Addresses that cannot reach the site from the internet, so only our own kit uses
# them: nginx in front of the app, a container on the same Docker network, a load
# balancer on the LAN. Django has an equivalent notion, and Rails trusts these by
# default, for the same reason.
#
# Without this, every visitor behind such a proxy collapses onto its address, and the
# token issued by the API -- bound to the browser's real address -- can never match,
# leaving each visitor in an endless verification loop.
_PRIVATE_RANGES: tuple[str, ...] = (
    "127.0.0.0/8",      # loopback
    "10.0.0.0/8",       # RFC 1918
    "172.16.0.0/12",    # RFC 1918 - the usual Docker bridge range
    "192.168.0.0/16",   # RFC 1918
    "169.254.0.0/16",   # link-local
    "::1/128",          # IPv6 loopback
    "fc00::/7",         # IPv6 unique local
    "fe80::/10",        # IPv6 link-local
)

# Cloudflare edge ranges, snapshot taken 2026-10-14.
# Source: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
# A stale entry degrades gracefully (that visitor falls back to the socket address);
# it never grants trust, so refreshing this list is maintenance, not a security fix.
_CLOUDFLARE_RANGES: tuple[str, ...] = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

_IPV4_WITH_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")

_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(r) for r in _PRIVATE_RANGES)
_CLOUDFLARE_NETWORKS = tuple(ipaddress.ip_network(r) for r in _CLOUDFLARE_RANGES)


def normalize_ip(value: str | None) -> str:
    """Strip a port, unwrap brackets, and unmap IPv4-in-IPv6."""
    text = (value or "").strip()
    if not text:
        return ""

    # IPv6 with port: [::1]:80
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    else:
        # IPv4 with port: 1.2.3.4:80. Anchored, because an unanchored "dots plus a
        # colon" test also matches the IPv4-mapped form below and ruins it.
        matched = _IPV4_WITH_PORT.match(text)
        if matched:
            return matched.group(1)

    # A server listening on IPv6 reports IPv4 clients as "::ffff:1.2.3.4"; the API,
    # the cache and the token's ip claim all speak the dotted quad.
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    return text


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def parse_ranges(value: str | Sequence[str] | None) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    return tuple(str(part).strip() for part in value if str(part).strip())


def ip_in_range(ip: str, cidr: str) -> bool:
    """Is ``ip`` inside ``cidr``? A bare address compares for equality.

    Mismatched families are never a match, which ``ipaddress`` enforces for us.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if "/" not in cidr:
        try:
            return address == ipaddress.ip_address(cidr.strip())
        except ValueError:
            return False

    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return False

    if address.version != network.version:
        return False
    return address in network


def is_trusted_proxy(ip: str, trusted_proxies: str | Sequence[str] | None = None) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    for network in _PRIVATE_NETWORKS:
        if address.version == network.version and address in network:
            return True

    # Cloudflare is trusted automatically: the match is on the socket address, which
    # cannot be spoofed, and Cloudflare overwrites CF-Connecting-IP with the real one.
    for network in _CLOUDFLARE_NETWORKS:
        if address.version == network.version and address in network:
            return True

    for cidr in parse_ranges(trusted_proxies):
        if ip_in_range(ip, cidr):
            return True

    return False


_FORWARDING_HEADERS: tuple[str, ...] = (
    "cf-connecting-ip",
    "true-client-ip",
    "x-real-ip",
)


def get_ip(
    remote_addr: str | None,
    headers: Mapping[str, str],
    trusted_proxies: str | Sequence[str] | None = None,
) -> str:
    """The client address, or ``"unknown"``."""
    remote = normalize_ip(remote_addr)
    if not valid_ip(remote):
        return UNKNOWN

    # Not behind a known proxy: every forwarding header is attacker-controlled input.
    if not is_trusted_proxy(remote, trusted_proxies):
        return remote

    for header in _FORWARDING_HEADERS:
        candidate = normalize_ip(headers.get(header))
        if valid_ip(candidate):
            return candidate

    # X-Forwarded-For is read right to left: proxies append, so the left-hand side of
    # the chain is whatever the client sent. The rightmost non-proxy entry is the one
    # our own infrastructure vouched for.
    chain = headers.get("x-forwarded-for")
    if chain:
        for part in reversed(chain.split(",")):
            candidate = normalize_ip(part)
            if not valid_ip(candidate):
                continue
            if is_trusted_proxy(candidate, trusted_proxies):
                continue  # one of our own hops, keep walking
            return candidate

    return remote


def rightmost_valid(values: Iterable[str]) -> str:
    """Rightmost parsable address in a forwarding chain, or ``""``."""
    for part in reversed(list(values)):
        candidate = normalize_ip(part)
        if valid_ip(candidate):
            return candidate
    return ""
