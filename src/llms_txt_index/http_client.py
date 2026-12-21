"""http_client.py — SSRF-guarded, DNS-rebinding-pinned stdlib HTTP fetcher with ETag, retries & Accept: text/markdown."""

from __future__ import annotations

import http.client
import re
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
DEFAULT_MARKDOWN_ACCEPT = "text/markdown, text/plain;q=0.9, */*;q=0.1"
DEFAULT_HTML_ACCEPT = "text/html, application/xhtml+xml;q=0.9, */*;q=0.1"
DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB cap per response
MAX_REDIRECTS = 5

_MARKDOWN_MIME_TYPES = frozenset({"text/markdown", "text/x-markdown", "application/markdown"})
_HTML_MIME_TYPES = frozenset({"text/html", "application/xhtml+xml"})
_HTML_SNIFF_RE = re.compile(
    r"^\s*(?:<!--[\s\S]{0,400}?-->\s*)*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b)",
    re.IGNORECASE,
)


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
    content_type: str = ""
    raw_content_type: str = ""
    vary: str = ""
    x_markdown_tokens: int | None = None
    content_signal: str = ""


def _primary_media_type(raw_ct: str) -> str:
    return raw_ct.split(";", 1)[0].strip().lower() if raw_ct else ""


def _parse_optional_nonneg_int(raw_val: str | None) -> int | None:
    if not raw_val:
        return None
    s = raw_val.strip()
    return int(s) if s.isdigit() else None


def is_markdown_content_type(content_type: str) -> bool:
    """Return True if a Content-Type value indicates a Markdown media type."""
    return _primary_media_type(content_type) in _MARKDOWN_MIME_TYPES


def has_vary_accept(vary_header: str) -> bool:
    """Return True if a Vary header includes `Accept` or `*` for safe CDN cache separation."""
    if not vary_header:
        return False
    tokens = {tok.strip().lower() for tok in vary_header.split(",") if tok.strip()}
    return "accept" in tokens or "*" in tokens


def looks_like_html(text: str, content_type: str = "") -> bool:
    """Detect HTML documents or SPA soft-404 shells masquerading as Markdown/llms.txt."""
    media = _primary_media_type(content_type)
    if media in _HTML_MIME_TYPES:
        return True
    if media in _MARKDOWN_MIME_TYPES:
        return False
    return bool(_HTML_SNIFF_RE.match(text[:1024]))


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
            self.host, self.port, self.timeout, getattr(self, "source_address", None)
        )
        if getattr(self, "_tunnel_host", None):
            tunnel_fn = getattr(self, "_tunnel", None)
            if callable(tunnel_fn):
                tunnel_fn()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials the validated public IP while preserving TLS SNI & cert verify."""

    def connect(self) -> None:
        raw_sock = _dial_pinned_public(
            self.host, self.port, self.timeout, getattr(self, "source_address", None)
        )
        tunnel_host = getattr(self, "_tunnel_host", None)
        server_hostname = tunnel_host if tunnel_host else self.host
        if tunnel_host:
            self.sock = raw_sock
            tunnel_fn = getattr(self, "_tunnel", None)
            if callable(tunnel_fn):
                tunnel_fn()
            raw_sock = self.sock
        ssl_ctx = getattr(self, "_context", None)
        if ssl_ctx is None:
            raise OSError("Missing SSL context on HTTPSConnection")
        self.sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=server_hostname)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self) -> None:
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPSConnection, req, context=getattr(self, "_context", None))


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
    accept: str = DEFAULT_MARKDOWN_ACCEPT,
    allow_private: bool = False,
) -> FetchResult:
    """Fetch UTF-8 text via stdlib urllib with SSRF/TOCTOU guard, Accept: text/markdown & ETag."""
    proxy_list = proxies or []
    via_proxy = bool(proxy_list)
    if _has_control_chars(etag) or _has_control_chars(last_modified) or _has_control_chars(accept):
        raise FetchSecurityError("Header control characters are not allowed in request headers")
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
        if accept:
            headers["Accept"] = accept
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        req = urllib.request.Request(url, headers=headers)
        try:
            with opener.open(req, timeout=timeout) as resp:
                hdrs = resp.headers
                cl_hdr = hdrs.get("Content-Length") if hdrs else None
                if cl_hdr and cl_hdr.strip().isdigit() and int(cl_hdr.strip()) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Content-Length ({cl_hdr.strip()}) exceeded max_bytes limit ({max_bytes} bytes)"
                    )
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ResponseTooLargeError(
                        f"Response exceeded max_bytes limit ({max_bytes} bytes)"
                    )
                raw_ct = (hdrs.get("Content-Type") or "").strip() if hdrs else ""
                vary = (hdrs.get("Vary") or "").strip() if hdrs else ""
                md_tok = _parse_optional_nonneg_int(hdrs.get("x-markdown-tokens") if hdrs else None)
                sig = (hdrs.get("Content-Signal") or "").strip() if hdrs else ""
                return FetchResult(
                    url=resp.geturl(),
                    status=int(getattr(resp, "status", 200)),
                    text=data.decode("utf-8", errors="replace"),
                    etag=(hdrs.get("ETag") or "").strip() if hdrs else "",
                    last_modified=(hdrs.get("Last-Modified") or "").strip() if hdrs else "",
                    content_type=_primary_media_type(raw_ct),
                    raw_content_type=raw_ct,
                    vary=vary,
                    x_markdown_tokens=md_tok,
                    content_signal=sig,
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
    "DEFAULT_HTML_ACCEPT",
    "DEFAULT_MARKDOWN_ACCEPT",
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
    "has_vary_accept",
    "is_markdown_content_type",
    "looks_like_html",
    "parse_proxies",
    "resolve_public_ips",
    "validate_url",
]
