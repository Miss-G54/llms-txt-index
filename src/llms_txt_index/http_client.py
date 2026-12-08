"""http_client.py — SSRF-guarded stdlib HTTP fetcher with ETag, proxy rotation, and retries."""

from __future__ import annotations

import ipaddress
import os
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from llms_txt_index import __version__

USER_AGENT = f"llms-txt-index/{__version__} (+https://github.com/Miss-G54/llms-txt-index)"
DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB cap per response


class FetchSecurityError(ValueError):
    """Raised when a URL fails scheme or SSRF validation."""


@dataclass(slots=True)
class FetchResult:
    url: str
    status: int
    text: str
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_url(url: str, *, allow_private: bool = False, via_proxy: bool = False) -> str:
    """Validate URL scheme and guard against SSRF to loopback/private/metadata addresses."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise FetchSecurityError(f"Unsupported URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise FetchSecurityError("URL is missing hostname")
    if allow_private:
        return url
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise FetchSecurityError(f"Blocked private/local hostname: {host}")
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host):
            raise FetchSecurityError(f"Blocked non-public IP address: {host}")
        return url
    except ValueError:
        pass
    if via_proxy:
        # Let the configured proxy resolve DNS without leaking queries from the local host.
        return url
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except OSError as exc:
        raise FetchSecurityError(f"DNS lookup failed for {host}: {exc}") from exc
    for info in infos:
        ip = info[4][0]
        if _is_forbidden_ip(ip):
            raise FetchSecurityError(f"Hostname {host} resolved to non-public IP {ip}")
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, allow_private: bool = False, via_proxy: bool = False) -> None:
        super().__init__()
        self.allow_private = allow_private
        self.via_proxy = via_proxy

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_url(newurl, allow_private=self.allow_private, via_proxy=self.via_proxy)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_proxies(proxy_arg: str = "") -> list[str]:
    """Resolve explicit `--proxy` / `LLMS_TXT_PROXIES` proxy list (empty = direct)."""
    raw = (proxy_arg or os.getenv("LLMS_TXT_PROXIES", "")).strip()
    if not raw:
        return []
    return [p.strip() for p in raw.split(",") if p.strip()]


def fetch_url(
    url: str,
    *,
    proxies: list[str] | None = None,
    start_idx: int = 0,
    timeout: int = 30,
    max_tries: int = 3,
    max_bytes: int = DEFAULT_MAX_BYTES,
    etag: str = "",
    last_modified: str = "",
    allow_private: bool = False,
) -> FetchResult:
    """Fetch UTF-8 text via stdlib urllib with SSRF guard, ETag conditional GET, and backoff."""
    proxy_list = proxies or []
    via_proxy = bool(proxy_list)
    validate_url(url, allow_private=allow_private, via_proxy=via_proxy)

    last_err: Exception | None = None
    for attempt in range(max(1, max_tries)):
        handlers: list[urllib.request.BaseHandler] = [
            _SafeRedirectHandler(allow_private=allow_private, via_proxy=via_proxy)
        ]
        if proxy_list:
            proxy = proxy_list[(start_idx + attempt) % len(proxy_list)]
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        opener = urllib.request.build_opener(*handlers)
        headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError(f"Response exceeded max_bytes limit ({max_bytes} bytes)")
                return FetchResult(
                    url=resp.geturl(),
                    status=int(getattr(resp, "status", 200)),
                    text=data.decode("utf-8", errors="replace"),
                    etag=(resp.headers.get("ETag") or "").strip(),
                    last_modified=(resp.headers.get("Last-Modified") or "").strip(),
                )
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return FetchResult(
                    url=url,
                    status=304,
                    text="",
                    etag=etag,
                    last_modified=last_modified,
                    not_modified=True,
                )
            last_err = exc
            if exc.code in (400, 401, 403, 404, 410):
                raise
            if exc.code in (429, 500, 502, 503, 504) and attempt + 1 < max_tries:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                delay = (
                    float(retry_after)
                    if retry_after and retry_after.isdigit()
                    else min(15.0, 1.0 * (2**attempt))
                )
                time.sleep(min(delay, 20.0))
                continue
            raise
        except FetchSecurityError:
            raise
        except (OSError, ValueError) as exc:
            last_err = exc
            if attempt + 1 < max_tries:
                time.sleep(min(5.0, 0.8 + attempt))
                continue
            raise
    raise RuntimeError(f"Failed fetching {url}: {last_err}")
