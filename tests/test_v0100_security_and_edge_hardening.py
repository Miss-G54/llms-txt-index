"""TDD tests for v0.10.0 security & edge-case hardening across HTTP/SSRF, manifest, sync, ReDoS, MCP, and notes."""

from __future__ import annotations

import io
import json
import socket
import urllib.request
from pathlib import Path

import pytest

from llms_txt_index.cli import main
from llms_txt_index.http_client import FetchSecurityError, fetch_url, validate_url
from llms_txt_index.manifest import import_manifest
from llms_txt_index.mcp_server import StdioMCPServer, _read_rpc_message
from llms_txt_index.outline import grep_markdown
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex
from llms_txt_index.sync import export_docs_markdown, ingest_local, sync_remote


# 1. HTTP SSRF: IDNA homoglyphs, rebinding suffixes, invalid port, ambient proxy, DNS rebinding TOCTOU
@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127\u30020\u30020.1/llms.txt",
        "http://127\uff0e0\uff0e0.1/llms.txt",
        "https://localhost\u3002localdomain/llms.txt",
        "http://\uff11\uff12\uff17.0.0.1/llms.txt",
        "https://app.localtest.me/llms.txt",
        "https://sub.lvh.me/llms.txt",
        "https://rebind.rbndr.us/llms.txt",
        "https://vm.internal.cloudapp.net/llms.txt",
        "https://docs.example.com:99999/llms.txt",
    ],
)
def test_validate_url_blocks_idna_homoglyphs_rebinding_suffixes_and_bad_port(bad_url: str) -> None:
    with pytest.raises(FetchSecurityError):
        validate_url(bad_url, via_proxy=True)


def test_fetch_url_blocks_dns_rebinding_toctou_at_connect_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def fake_getaddrinfo(host: str, port: object, *args: object, **kwargs: object) -> list[tuple]:
        nonlocal calls
        calls += 1
        # 1st lookup (validate_url): public IP; 2nd lookup (connect): rebinds to loopback!
        ip = "93.184.216.34" if calls == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 80)))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(FetchSecurityError):
        fetch_url("http://rebind.example.com/llms.txt", max_tries=1, timeout=2)
    assert calls >= 2


def test_fetch_url_direct_ignores_ambient_env_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_handlers: list[object] = []

    class _Stop(RuntimeError):
        pass

    def fake_build_opener(*handlers: object) -> object:
        captured_handlers.extend(handlers)
        raise _Stop("inspected")

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setattr("llms_txt_index.http_client.validate_url", lambda u, **kw: u)
    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    with pytest.raises(_Stop):
        fetch_url("https://docs.example.com/llms.txt", proxies=[], max_tries=1)

    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}


# 2. Manifest-to-LFI persistence & schema validation
def test_import_manifest_rejects_local_path_lfi_and_bool_schema_version(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "m.db")
    with pytest.raises(ValueError, match="schema_version"):
        import_manifest(idx, {"schema_version": True, "sources": [], "annotations": []})

    evil_manifest = {
        "schema_version": 1,
        "sources": [
            {"name": "pwn_abs", "origin_url": "/etc/passwd"},
            {"name": "pwn_file", "origin_url": "file:///etc/hosts"},
            {"name": "pwn_ssrf", "origin_url": "http://169.254.169.254/latest/meta-data/"},
            {"name": "../../evil", "origin_url": "https://docs.example.com/llms.txt"},
        ],
        "annotations": [],
    }
    res = import_manifest(idx, evil_manifest, sync_fn=None)
    assert len(res["errors"]) == 4
    assert res["sources_registered"] == 0
    assert idx.list_sources() == []


def test_cli_import_manifest_non_object_json_returns_clean_exit_code(
    tmp_path: Path, capsys
) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("[1, 2, 3]\n", encoding="utf-8")
    rc = main(["--db", str(tmp_path / "c.db"), "import-manifest", str(bad_file), "--no-sync"])
    assert rc == 1
    assert "error:" in capsys.readouterr().err.lower()


# 3. Local ingest & export hardening: source slug injection, fragment/percent-traversal, symlink overwrite, dedup
def test_ingest_local_sanitizes_source_slug_and_handles_fragments_and_encoded_traversal(
    tmp_path: Path,
) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("# Secret\nLEAKED_DATA\n", encoding="utf-8")
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "guide.md").write_text("# Guide\nSafe content here.\n", encoding="utf-8")
    llms = docs_dir / "llms.txt"
    llms.write_text(
        "# Demo\n\n## Core\n"
        "- [Intro](guide.md#intro): Intro section\n"
        "- [Details](guide.md#details): Details section\n"
        "- [EncodedEscape](%2e%2e/secret.md): Must not escape\n"
        "- [UpperScheme](FILE:///etc/passwd): Must not escape\n",
        encoding="utf-8",
    )
    idx = DocsIndex(tmp_path / "idx.db")
    res = ingest_local(llms, source="../../evil", index=idx)
    assert res["docs"] == 2
    listed = idx.list_docs()
    assert all(not d["path"].startswith("..") and "/../" not in d["path"] for d in listed)
    assert len({d["path"] for d in listed}) == 2
    assert idx.search("LEAKED_DATA") == []

    # Directory ingestion also sanitizes source slug
    res_dir = ingest_local(docs_dir, source="../bad/slug", index=idx)
    assert res_dir["docs"] == 1
    dir_docs = [d for d in idx.list_docs() if d["source"] == "bad-slug"]
    assert len(dir_docs) == 1
    assert dir_docs[0]["path"] == "bad-slug/guide.md"


def test_export_docs_markdown_refuses_target_symlink(tmp_path: Path) -> None:
    export_dir = tmp_path / "exp"
    (export_dir / "demo").mkdir(parents=True)
    victim = tmp_path / "victim.md"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    (export_dir / "demo" / "page.md").symlink_to(victim)

    doc = ParsedDoc(
        path="demo/page.md",
        source="demo",
        url="https://example.com/page",
        title="Page",
        summary="",
        content="OVERWRITTEN",
    )
    with pytest.raises(ValueError, match="symlink|traversal"):
        export_docs_markdown(export_dir, [doc])
    assert victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # Also refuse a symlink whose target stays inside export_dir
    inside_victim = export_dir / "demo" / "real.md"
    inside_victim.write_text("KEEP_INSIDE", encoding="utf-8")
    (export_dir / "demo" / "alias.md").symlink_to(inside_victim)
    doc_inside = ParsedDoc(
        path="demo/alias.md",
        source="demo",
        url="https://example.com/alias",
        title="Alias",
        summary="",
        content="CLOBBERED",
    )
    with pytest.raises(ValueError, match="symlink"):
        export_docs_markdown(export_dir, [doc_inside])
    assert inside_victim.read_text(encoding="utf-8") == "KEEP_INSIDE"


def test_sync_remote_propagates_security_error_when_all_toc_links_blocked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from llms_txt_index.http_client import FetchResult

    def fake_fetch(url: str, **kwargs: object) -> FetchResult:
        if url.endswith("/llms-full.txt"):
            raise OSError("404")
        if url.endswith("/llms.txt"):
            return FetchResult(
                url=url,
                status=200,
                text="# Site\n\n## Core\n- [Meta](http://169.254.169.254/latest/meta-data/)\n",
            )
        return fetch_url(url, **kwargs)  # real validate_url -> FetchSecurityError

    monkeypatch.setattr("llms_txt_index.sync.fetch_url", fake_fetch)
    idx = DocsIndex(tmp_path / "s.db")
    with pytest.raises(FetchSecurityError):
        sync_remote("https://docs.example.com", source="demo", index=idx)


# 4. ReDoS hardening in outline.grep_markdown
@pytest.mark.parametrize(
    "evil_pat",
    [
        "(a|a)+$",
        "(a|aa)+$",
        "(a?)+$",
        "(?:a?a)+$",
        ".*.*.*.*.*X",
        r"(\w+)\1+$",
    ],
)
def test_grep_markdown_blocks_alternation_optional_and_polynomial_redos(evil_pat: str) -> None:
    with pytest.raises(ValueError, match="unsafe|nested"):
        grep_markdown("a" * 30 + "!", evil_pat, regex=True)


def test_grep_markdown_allows_benign_regex_patterns() -> None:
    text = "GET /api/v1.2.3 https://example.com\nPOST /api/v2.0\n"
    assert grep_markdown(text, r"(GET|POST)\s+/api", regex=True)["total_matches"] == 2
    assert grep_markdown(text, r"https?://\S+", regex=True)["total_matches"] == 1
    assert grep_markdown(text, r"v\d+\.\d+(?:\.\d+)?", regex=True)["total_matches"] == 2
    assert grep_markdown(text, r"[^]a]+\s+/api", regex=True)["total_matches"] == 2


# 5. MCP framing & strict bool/str validation
def test_mcp_read_rpc_message_handles_content_type_before_content_length_and_rejects_duplicate() -> None:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
    raw_ok = (
        b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )
    msg, framed = _read_rpc_message(io.BytesIO(raw_ok))
    assert framed is True
    assert msg is not None and msg["method"] == "ping"

    raw_dup = (
        f"Content-Length: {len(body)}\r\nContent-Length: 99\r\n\r\n".encode("ascii") + body
    )
    msg_dup, _ = _read_rpc_message(io.BytesIO(raw_dup))
    assert msg_dup is not None and "_parse_error" in msg_dup

    raw_trunc = b"Content-Length: 100\r\n\r\n{\"partial"
    msg_trunc, _ = _read_rpc_message(io.BytesIO(raw_trunc))
    assert msg_trunc is not None and "_parse_error" in msg_trunc


def test_mcp_server_rejects_string_false_for_bool_and_none_for_string_args(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "mcp.db")
    idx.upsert_docs(
        [ParsedDoc(path="s/a.md", source="s", url="https://e.com/a", title="A", summary="", content="# A\nhello")]
    )
    idx.set_annotation("s/a.md", "Keep this note", tags=["important"])
    srv = StdioMCPServer(idx, allow_annotations=True)

    # String "false" must NOT be coerced by bool("false") == True to wipe the annotation!
    resp_clear = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "annotate_doc",
                "arguments": {"doc_key": "s/a.md", "clear": "false", "note": "Updated"},
            },
        }
    )
    assert resp_clear is not None and resp_clear["result"]["isError"] is True
    assert idx.get_annotation("s/a.md")["note"] == "Keep this note"

    # None query must NOT become literal string "None"
    resp_none = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"query": None}},
        }
    )
    assert resp_none is not None and resp_none["result"]["isError"] is True

    # Non-string regex flag must fail cleanly
    resp_regex = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "grep_doc",
                "arguments": {"path_or_url": "s/a.md", "pattern": "hello", "regex": "false"},
            },
        }
    )
    assert resp_regex is not None and resp_regex["result"]["isError"] is True


# 6. SQLite LIKE wildcard escape in notes_store.list_annotations & invalid tags type
def test_list_annotations_escapes_sql_like_wildcards_and_validates_tags(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "notes.db")
    idx.set_annotation("my_docs/a.md", "Underscore source note")
    idx.set_annotation("myXdocs/b.md", "Other source note")

    matched = idx.list_annotations(source="my_docs")
    assert [m["doc_key"] for m in matched] == ["my_docs/a.md"]

    with pytest.raises(TypeError):
        idx.set_annotation("my_docs/a.md", "Bad tags", tags={"k": "v"})  # type: ignore[arg-type]
