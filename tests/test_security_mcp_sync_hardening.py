"""TDD tests for SSRF/redirect/proxy hardening, local symlink/traversal confinement, MCP DoS/type safety, ReDoS, and RO URI encoding."""
from __future__ import annotations

import io
import urllib.request
from pathlib import Path

import pytest

from llms_txt_index.http_client import (
    FetchSecurityError,
    ResponseTooLargeError,
    _SafeRedirectHandler,
    fetch_url,
    parse_proxies,
    validate_url,
)
from llms_txt_index.mcp_server import StdioMCPServer, _read_rpc_message
from llms_txt_index.outline import grep_markdown
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex
from llms_txt_index.sync import export_docs_markdown, ingest_local


def test_ingest_local_llms_txt_blocks_path_traversal_and_absolute(tmp_path: Path) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("# TOP SECRET\napi_key=sk-123456\n", encoding="utf-8")
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    safe = docs_dir / "guide.md"
    safe.write_text("# Safe Guide\nHello world.\n", encoding="utf-8")
    llms = docs_dir / "llms.txt"
    llms.write_text(
        f"# Demo\n\n## Docs\n"
        f"- [Safe](guide.md): ok\n"
        f"- [Traversal](../secret.md): escape\n"
        f"- [Absolute]({secret}): abs escape\n",
        encoding="utf-8",
    )
    idx = DocsIndex(tmp_path / "idx.db")
    res = ingest_local(llms, source="demo", index=idx)
    assert res["docs"] == 1
    listed = idx.list_docs(source="demo")
    assert [d["title"] for d in listed] == ["Safe"]


def test_ingest_local_dir_skips_escaping_symlink(tmp_path: Path) -> None:
    secret = tmp_path / "outside.md"
    secret.write_text("# Outside Secret\nSHOULD_NOT_INDEX\n", encoding="utf-8")
    docs_dir = tmp_path / "repo"
    docs_dir.mkdir()
    (docs_dir / "ok.md").write_text("# Inside\nSafe doc.\n", encoding="utf-8")
    (docs_dir / "escape.md").symlink_to(secret)
    idx = DocsIndex(tmp_path / "idx.db")
    res = ingest_local(docs_dir, source="repo", index=idx)
    assert res["docs"] == 1
    assert idx.search("SHOULD_NOT_INDEX") == []
    assert len(idx.search("Safe")) == 1


def test_export_docs_markdown_sanitizes_html_comment_breakout(tmp_path: Path) -> None:
    doc = ParsedDoc(
        path="demo/page.md",
        source="demo",
        url="https://example.com/a --> <script>alert(1)</script>",
        title="Title -->\nInjected",
        summary="",
        content="# Body",
    )
    export_docs_markdown(tmp_path, [doc])
    written = (tmp_path / "demo/page.md").read_text(encoding="utf-8")
    header_lines = written.splitlines()[:2]
    assert all(line.startswith("<!-- ") and line.endswith(" -->") for line in header_lines)
    assert all(line.count("-->") == 1 for line in header_lines)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/a\r\nX-Injected: 1",
        "https://example.com/a\x00b",
        "http://metadata/latest/meta-data/",
        "http://couchdb:5984/_all_dbs",
        "http://redis:6379/",
        "https://host.docker.internal/api",
        "https://api.default.svc.cluster.local/v1",
        "https://127.0.0.1.nip.io/llms.txt",
        "https://169.254.169.254.sslip.io/latest",
    ],
)
def test_validate_url_blocks_crlf_single_label_and_rebinding_under_proxy(url: str) -> None:
    with pytest.raises(FetchSecurityError):
        validate_url(url, via_proxy=True)


def test_redirect_handler_blocks_https_to_http_downgrade() -> None:
    handler = _SafeRedirectHandler(allow_private=False, via_proxy=True)
    req = urllib.request.Request("https://example.com/llms.txt")
    with pytest.raises(FetchSecurityError, match="downgrade"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://example.com/llms.txt")


def test_fetch_url_does_not_retry_oversized_response(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    class _FakeResp:
        def __init__(self) -> None:
            self.headers = {"Content-Length": "999999"}
            self.status = 200

        def geturl(self) -> str:
            return "https://example.com/llms.txt"

        def read(self, _n: int = -1) -> bytes:
            return b"x" * 2048

        def __enter__(self) -> object:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _FakeOpener:
        def open(self, _req: object, timeout: int = 30) -> _FakeResp:
            nonlocal calls
            calls += 1
            return _FakeResp()

    monkeypatch.setattr("llms_txt_index.http_client.validate_url", lambda u, **kw: u)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: _FakeOpener())
    with pytest.raises(ResponseTooLargeError):
        fetch_url("https://example.com/llms.txt", max_tries=3, max_bytes=1024)
    assert calls == 1


def test_parse_proxies_rejects_bad_scheme_and_crlf() -> None:
    with pytest.raises(FetchSecurityError):
        parse_proxies("file:///etc/passwd")
    with pytest.raises(FetchSecurityError):
        parse_proxies("http://127.0.0.1:1080\r\nX: 1")
    assert parse_proxies("http://127.0.0.1:1080,socks5://127.0.0.1:1081") == [
        "http://127.0.0.1:1080",
        "socks5://127.0.0.1:1081",
    ]


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b"Content-Length: -1\r\n\r\n{}",
        b"Content-Length: 999999999\r\n\r\n{}",
        b"[1, 2, 3]\n",
        b'"just-a-string"\n',
    ],
)
def test_mcp_read_rpc_message_rejects_dos_length_and_non_object(raw_bytes: bytes) -> None:
    msg, _ = _read_rpc_message(io.BytesIO(raw_bytes))
    assert msg is not None
    assert "_parse_error" in msg or "_invalid_request" in msg


def test_mcp_server_handles_malformed_params_types_and_bad_resource_uri(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "mcp.db")
    idx.upsert_docs(
        [ParsedDoc(path="s/a.md", source="s", url="file:///etc/hosts", title="A", summary="", content="# A\nhello")]
    )
    srv = StdioMCPServer(idx)

    resp_bad_params = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["bad"]})
    assert resp_bad_params is not None and resp_bad_params["error"]["code"] == -32602

    resp_bad_int = srv.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_docs", "arguments": {"query": "hello", "limit": "not-an-int"}}}
    )
    assert resp_bad_int is not None and resp_bad_int["result"]["isError"] is True

    resp_bad_bool_int = srv.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_doc", "arguments": {"path_or_url": "s/a.md", "max_chars": True}}}
    )
    assert resp_bad_bool_int is not None and resp_bad_bool_int["result"]["isError"] is True

    resp_bad_uri = srv.handle_message(
        {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "file:///etc/hosts"}}
    )
    assert resp_bad_uri is not None and resp_bad_uri["error"]["code"] == -32602

    resp_ok_uri = srv.handle_message(
        {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "llms-doc:///s/a.md"}}
    )
    assert resp_ok_uri is not None and "result" in resp_ok_uri


def test_grep_markdown_blocks_redos_nested_quantifier() -> None:
    with pytest.raises(ValueError, match="nested quantifier|unsafe"):
        grep_markdown("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!", "(a+)+$", regex=True)
    ok = grep_markdown("hello world 123", r"world\s+\d+", regex=True)
    assert ok["total_matches"] == 1


def test_readonly_sqlite_uri_handles_hash_and_question_mark_in_path(tmp_path: Path) -> None:
    tricky = tmp_path / "dir#1?v=2"
    tricky.mkdir()
    db_file = tricky / "docs#main.db"
    w_idx = DocsIndex(db_file)
    w_idx.upsert_docs(
        [ParsedDoc(path="s/a.md", source="s", url="https://e.com/a", title="A", summary="", content="# A\nbody")]
    )
    r_idx = DocsIndex(db_file, read_only=True)
    assert len(r_idx.list_docs()) == 1
