"""ssrf_guard.py — URL, IDNA, proxy, and DNS/IP SSRF validation helpers (stdlib only)."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import unquote, urlparse

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_FORBIDDEN_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "instance-data",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "metadata.tencentyun.com",
        "metadata.packet.net",
        "host.docker.internal",
        "gateway.docker.internal",
    }
)
_FORBIDDEN_SUFFIXES = (
    ".localhost",
    ".localdomain",
    ".local",
    ".internal",
    ".arpa",
    ".home.arpa",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".svc",
    ".cluster.local",
    ".docker.internal",
    ".compute.internal",
    ".internal.cloudapp.net",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
    ".rbndr.us",
    ".traefik.me",
)
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks4", "socks4a", "socks5", "socks5h"})
_OBFUSCATED_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){0,3}$"
)
_IDNA_DOTS_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


class FetchSecurityError(ValueError):
    """Raised when a URL fails scheme, CRLF, redirect, proxy, or SSRF validation."""


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_forbidden_ip(ip_str: str) -> bool:
    if "%" in ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None and _is_forbidden_ip(str(addr.ipv4_mapped)):
            return True
        if addr.sixtofour is not None and _is_forbidden_ip(str(addr.sixtofour)):
            return True
        if addr.teredo is not None and any(_is_forbidden_ip(str(ep)) for ep in addr.teredo):
            return True
        if addr in _NAT64_LOCAL_NET:
            return True
        if addr in _NAT64_NET and _is_forbidden_ip(str(ipaddress.IPv4Address(addr.packed[12:]))):
            return True
    elif addr in _CGNAT_NET:
        return True
    return bool(
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _normalize_host(raw_host: str) -> str:
    """Normalize hostname via IDNA/UTS-46 dot folding so Unicode homoglyphs cannot bypass SSRF."""
    host = raw_host.translate(_IDNA_DOTS_TRANS).strip().lower()
    if not host:
        return ""
    if ":" in host:
        # IPv6 literal (must be ASCII)
        if not host.isascii():
            raise FetchSecurityError(f"Blocked non-ASCII IPv6 literal: {raw_host}")
        return host.rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise FetchSecurityError(f"Blocked invalid IDNA hostname: {raw_host}") from exc
    return host.rstrip(".")


def resolve_public_ips(host: str, port: int) -> list[str]:
    """Resolve `host` and verify every returned IP is public; return deduplicated IP strings."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchSecurityError(f"DNS lookup failed for {host}: {exc}") from exc
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip = str(info[4][0])
        if _is_forbidden_ip(ip):
            raise FetchSecurityError(f"Hostname {host} resolved to non-public IP {ip}")
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        raise FetchSecurityError(f"DNS lookup returned no addresses for {host}")
    return ips


def validate_url(url: str, *, allow_private: bool = False, via_proxy: bool = False) -> str:
    """Validate URL scheme, port, IDNA host, and guard against SSRF to non-public targets."""
    if _has_control_chars(url):
        raise FetchSecurityError("Control characters are not allowed in URLs")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise FetchSecurityError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise FetchSecurityError("Embedded URL credentials are not allowed")
    try:
        port = parsed.port
    except ValueError as exc:
        raise FetchSecurityError(f"Invalid URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise FetchSecurityError(f"URL port out of range: {port}")

    raw_host = unquote((parsed.hostname or "").strip().lower())
    if "%" in raw_host or _has_control_chars(raw_host):
        raise FetchSecurityError(f"Blocked invalid/zone identifier in host: {raw_host}")
    host = _normalize_host(raw_host)
    if not host:
        raise FetchSecurityError("URL is missing hostname")
    if allow_private:
        return url
    if host in _FORBIDDEN_HOSTS or host.endswith(_FORBIDDEN_SUFFIXES):
        raise FetchSecurityError(f"Blocked private/local hostname: {host}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip_literal = False
    else:
        is_ip_literal = True
    if is_ip_literal:
        if _is_forbidden_ip(host):
            raise FetchSecurityError(f"Blocked non-public IP address: {host}")
        return url
    if _OBFUSCATED_IPV4_RE.fullmatch(host):
        raise FetchSecurityError(f"Blocked non-canonical numeric host: {host}")
    if "." not in host:
        raise FetchSecurityError(f"Blocked single-label internal hostname: {host}")
    if via_proxy:
        # Let the configured proxy resolve DNS without leaking queries from the local host.
        return url
    resolve_public_ips(host, port or (443 if parsed.scheme == "https" else 80))
    return url


def parse_proxies(proxy_arg: str = "") -> list[str]:
    """Resolve and validate explicit `--proxy` / `LLMS_TXT_PROXIES` proxy list (empty = direct)."""
    raw = (proxy_arg or os.getenv("LLMS_TXT_PROXIES", "")).strip()
    if not raw:
        return []
    proxies: list[str] = []
    for item in raw.split(","):
        p = item.strip()
        if not p:
            continue
        if _has_control_chars(p):
            raise FetchSecurityError("Control characters are not allowed in proxy URL")
        scheme = urlparse(p).scheme.lower()
        if scheme not in _ALLOWED_PROXY_SCHEMES:
            raise FetchSecurityError(f"Unsupported proxy scheme: {scheme!r}")
        proxies.append(p)
    return proxies
