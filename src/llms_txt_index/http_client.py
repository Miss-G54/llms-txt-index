"""http_client.py — SSRF-guarded, DNS-rebinding-pinned stdlib HTTP fetcher with ETag & retries."""

from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from llms_txt_index._version import __version__
from llms_txt_index.ssrf_guard import (
    FetchSecurityError,
    _has_control_chars,
    _is_forbidden_ip,
    parse_proxies,
    resolve_public_ips,
    validate_url,
)

USER_AGENT = f"llms-txt-index/{__version__} (+https://github.com/Miss-G54/llms-txt-index)"
DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB cap per response
MAX_REDIRECTS = 5


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response exceeds the configured max_bytes cap."""


@dataclass(slots=True)
class FetchResult:
    url: str
    status: int
    text: str
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False


def _dial_pinned_public(
    host: str,
    port: int,
    timeout: float | None,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """Resolve `host`, verify all IPs are public, and dial the validated IP directly (no TOCTOU)."""
    ips = resolve_public_ips(host, port)
    last_exc: OSError | None = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout, source_address)
        except OSError as exc:
            last_exc = exc
    raise last_exc or OSError(f"Could not connect to {host}:{port}")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that re-validates DNS and dials the validated public IP directly."""

    def connect(self) -> None:
        self.sock = _dial_pinned_public(
            self.host, self.port, self.timeout, self.source_address
        )
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials the validated public IP while preserving TLS SNI & cert verify."""

    def connect(self) -> None:
        raw_sock = _dial_pinned_public(
            self.host, self.port, self.timeout, self.source_address
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
            raw_sock = self.sock
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self) -> None:
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = 2

    def __init__(self, *, allow_private: bool = False, via_proxy: bool = False) -> None:
        super().__init__()
        self.allow_private = allow_private
        self.via_proxy = via_proxy

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_url(newurl, allow_private=self.allow_private, via_proxy=self.via_proxy)
        old_scheme = urlparse(req.full_url).scheme.lower()
        new_scheme = urlparse(newurl).scheme.lower()
        if not self.allow_private and old_scheme == "https" and new_scheme != "https":
            raise FetchSecurityError(f"Refusing HTTPS-to-{new_scheme.upper()} redirect downgrade")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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
    """Fetch UTF-8 text via stdlib urllib with SSRF/TOCTOU guard, ETag GET, and backoff."""
    proxy_list = proxies or []
    via_proxy = bool(proxy_list)
    if _has_control_chars(etag) or _has_control_chars(last_modified):
        raise FetchSecurityError("Header control characters are not allowed in conditional headers")
    validate_url(url, allow_private=allow_private, via_proxy=via_proxy)

    last_err: Exception | None = None
    for attempt in range(max(1, max_tries)):
        handlers: list[urllib.request.BaseHandler] = [
            _SafeRedirectHandler(allow_private=allow_private, via_proxy=via_proxy)
        ]
        if proxy_list:
            proxy = proxy_list[(start_idx + attempt) % len(proxy_list)]
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            # Explicit empty ProxyHandler prevents ambient HTTP_PROXY/HTTPS_PROXY hijacking.
            handlers.append(urllib.request.ProxyHandler({}))
            if not allow_private:
                handlers.extend([_PinnedHTTPHandler(), _PinnedHTTPSHandler()])
        opener = urllib.request.build_opener(*handlers)
        headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                cl_hdr = resp.headers.get("Content-Length") if resp.headers else None
                if cl_hdr and cl_hdr.strip().isdigit() and int(cl_hdr.strip()) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Content-Length ({cl_hdr.strip()}) exceeded max_bytes limit ({max_bytes} bytes)"
                    )
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Response exceeded max_bytes limit ({max_bytes} bytes)"
                    )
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
        except (FetchSecurityError, ResponseTooLargeError):
            raise
        except (OSError, ValueError) as exc:
            last_err = exc
            if attempt + 1 < max_tries:
                time.sleep(min(5.0, 0.8 + attempt))
                continue
            raise
    raise RuntimeError(f"Failed fetching {url}: {last_err}")


__all__ = [
    "DEFAULT_MAX_BYTES",
    "MAX_REDIRECTS",
    "USER_AGENT",
    "FetchResult",
    "FetchSecurityError",
    "ResponseTooLargeError",
    "_SafeRedirectHandler",
    "_has_control_chars",
    "_is_forbidden_ip",
    "fetch_url",
    "parse_proxies",
    "resolve_public_ips",
    "validate_url",
]
