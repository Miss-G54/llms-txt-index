"""Regression tests for SSRF, obfuscated IP/IPv6 bypasses, metadata hosts, and header injection."""

from __future__ import annotations

import pytest

from llms_txt_index.http_client import FetchSecurityError, _is_forbidden_ip, fetch_url, validate_url


@pytest.mark.parametrize(
    "bad_ip",
    [
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "2002:7f00:0001::",
        "2002:a9fe:a9fe::1",
        "64:ff9b::127.0.0.1",
        "fe80::1%eth0",
    ],
)
def test_is_forbidden_ip_blocks_cgnat_mapped_and_tunnel_addresses(bad_ip: str) -> None:
    assert _is_forbidden_ip(bad_ip) is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/llms.txt",
        "http://169.254.169.254/latest/meta-data/",
        "https://localhost./llms.txt",
        "https://api.localhost/llms.txt",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://internal.service.internal/llms.txt",
        "http://2130706433/llms.txt",
        "http://0x7f000001/llms.txt",
        "http://0177.0.0.1/llms.txt",
        "http://0/llms.txt",
        "https://user:secret@docs.example.com/llms.txt",
        "http://[2002:7f00:0001::]/llms.txt",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[fe80::1%25eth0]/llms.txt",
    ],
)
def test_validate_url_blocks_obfuscated_ssrf_even_via_proxy(bad_url: str) -> None:
    with pytest.raises(FetchSecurityError):
        validate_url(bad_url, via_proxy=True)


def test_fetch_url_rejects_crlf_in_conditional_headers() -> None:
    with pytest.raises(FetchSecurityError):
        fetch_url(
            "https://docs.example.com/llms.txt",
            proxies=["http://127.0.0.1:1080"],
            etag='abc\r\nX-Injected: 1',
        )
    with pytest.raises(FetchSecurityError):
        fetch_url(
            "https://docs.example.com/llms.txt",
            proxies=["http://127.0.0.1:1080"],
            last_modified='Mon, 01 Jan 2026 00:00:00 GMT\nX-Bad: 1',
        )
