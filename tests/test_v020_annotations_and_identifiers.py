"""TDD suite for llms-txt-index v0.2.0 (annotations + identifier-aware FTS5 search)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from llms_txt_index import __version__
from llms_txt_index.cli import main as cli_main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex, sanitize_fts5_query


def _seed_index(tmp_path: Path) -> tuple[Path, DocsIndex]:
    db_path = tmp_path / "docs.db"
    idx = DocsIndex(db_path)
    idx.upsert_source("sdk", "https://example.com/llms.txt", mode="llms_txt")
    idx.upsert_docs(
        [
            ParsedDoc(
                path="sdk/auth-guide.md",
                source="sdk",
                url="https://example.com/auth-guide",
                title="Auth0 OAuth Integration",
                section="Guides",
                summary="Configure Auth 0 middleware and JWT refresh.",
                content="Use node-fetch or FastAPI OAuth2PasswordBearer with Auth 0 tenants.",
            ),
            ParsedDoc(
                path="sdk/streaming.md",
                source="sdk",
                url="https://example.com/streaming",
                title="Streaming SSE Client",
                section="API",
                summary="Server-sent events and retry backoff.",
                content="Call stream_events() with exponential backoff.",
            ),
        ]
    )
    return db_path, idx


def test_version_is_semver() -> None:
    parts = tuple(int(p) for p in __version__.split(".")[:3])
    assert parts >= (0, 3, 0)


def test_identifier_aware_fts5_search_matches_split_and_joined_variants(tmp_path: Path) -> None:
    _, idx = _seed_index(tmp_path)

    # Exact joined query "auth0" matches doc containing "Auth 0" via identifier expansion fallback.
    hits_auth = idx.search("auth0")
    assert hits_auth and hits_auth[0]["path"] == "sdk/auth-guide.md"

    # CamelCase query "OAuth2PasswordBearer" or "FastAPI" matches cleanly.
    hits_camel = idx.search("FastAPI")
    assert hits_camel and hits_camel[0]["path"] == "sdk/auth-guide.md"

    # Joined "nodefetch" matches "node-fetch" via identifier-aware expansion.
    q_exp = sanitize_fts5_query("node-fetch", joiner=" OR ", expand_identifiers=True)
    assert '"node"' in q_exp and '"fetch"' in q_exp and '"nodefetch"' in q_exp

    hits_split = idx.search("auth 0")
    assert hits_split and hits_split[0]["path"] == "sdk/auth-guide.md"


def test_annotations_crud_canonical_url_resolution_and_persistence_across_resync(
    tmp_path: Path,
) -> None:
    _, idx = _seed_index(tmp_path)

    # Annotating by URL resolves to canonical doc path.
    saved = idx.set_annotation(
        "https://example.com/auth-guide",
        note="Gotcha: pass audience= parameter or tokens come back opaque.",
        tags=("gotcha", "oauth"),
    )
    assert saved["doc_key"] == "sdk/auth-guide.md"
    assert saved["tags"] == ["gotcha", "oauth"]

    # Lookup works via either path or URL.
    by_path = idx.get_annotation("sdk/auth-guide.md")
    by_url = idx.get_annotation("https://example.com/auth-guide")
    assert by_path is not None and by_url is not None
    assert by_path["note"] == saved["note"]
    assert by_url["doc_key"] == "sdk/auth-guide.md"

    # get_doc & search attach annotations when requested.
    doc = idx.get_doc("sdk/auth-guide.md", with_annotation=True)
    assert doc is not None and doc["annotation"]["note"] == saved["note"]
    hits = idx.search("OAuth", with_annotations=True)
    assert hits[0]["annotation"]["note"] == saved["note"]

    # Annotations survive upstream doc re-sync/update.
    idx.upsert_docs(
        [
            ParsedDoc(
                path="sdk/auth-guide.md",
                source="sdk",
                url="https://example.com/auth-guide",
                title="Auth0 OAuth Integration v2",
                section="Guides",
                summary="Updated summary",
                content="Updated content",
            )
        ]
    )
    assert idx.get_annotation("sdk/auth-guide.md") is not None
    assert idx.stats()["annotations"] == 1
    assert len(idx.list_annotations(source="sdk")) == 1

    # Clear removes annotation cleanly.
    assert idx.clear_annotation("sdk/auth-guide.md") is True
    assert idx.clear_annotation("sdk/auth-guide.md") is False
    assert idx.get_annotation("sdk/auth-guide.md") is None


def test_cli_annotate_search_and_read_with_annotations(tmp_path: Path, capsys: Any) -> None:
    db_path, _ = _seed_index(tmp_path)

    rc = cli_main(
        [
            "--db",
            str(db_path),
            "annotate",
            "sdk/streaming.md",
            "Always set timeout=30 on SSE stream.",
            "--tags",
            "sse,timeout",
            "--json",
        ]
    )
    assert rc == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["doc_key"] == "sdk/streaming.md"
    assert saved["tags"] == ["sse", "timeout"]

    rc = cli_main(["--db", str(db_path), "annotate", "--list", "--json"])
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1

    rc = cli_main(["--db", str(db_path), "read", "sdk/streaming.md", "--with-annotations", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["annotation"]["note"] == "Always set timeout=30 on SSE stream."

    rc = cli_main(["--db", str(db_path), "search", "SSE", "--with-annotations", "--json"])
    assert rc == 0
    hits = json.loads(capsys.readouterr().out)
    assert hits[0]["annotation"]["note"] == "Always set timeout=30 on SSE stream."

    rc = cli_main(["--db", str(db_path), "annotate", "sdk/streaming.md", "--clear", "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["cleared"] is True


def test_mcp_annotations_readonly_by_default_and_writable_when_enabled(tmp_path: Path) -> None:
    db_path, idx = _seed_index(tmp_path)
    idx.set_annotation("sdk/streaming.md", "Keep backoff <= 60s.")

    # Default read-only MCP server exposes list_annotations, NOT annotate_doc.
    ro_server = StdioMCPServer(DocsIndex(db_path, read_only=True))
    tools_resp = ro_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert tools_resp is not None
    ro_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert "list_annotations" in ro_names
    assert "annotate_doc" not in ro_names

    # read_doc includes annotation by default.
    read_resp = ro_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_doc", "arguments": {"path_or_url": "sdk/streaming.md"}},
        }
    )
    assert read_resp is not None
    payload = json.loads(read_resp["result"]["content"][0]["text"])
    assert payload["annotation"]["note"] == "Keep backoff <= 60s."

    # Attempting annotate_doc in read-only mode fails closed.
    deny_resp = ro_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "annotate_doc",
                "arguments": {"doc_key": "sdk/streaming.md", "note": "x"},
            },
        }
    )
    assert deny_resp is not None and deny_resp["result"]["isError"] is True

    # Opt-in allow_annotations=True enables annotate_doc write/clear cleanly.
    rw_server = StdioMCPServer(DocsIndex(db_path, read_only=False), allow_annotations=True)
    rw_tools = rw_server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
    assert rw_tools is not None
    assert "annotate_doc" in {t["name"] for t in rw_tools["result"]["tools"]}

    write_resp = rw_server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "annotate_doc",
                "arguments": {
                    "doc_key": "sdk/auth-guide.md",
                    "note": "Use RS256 JWKS endpoint.",
                    "tags": ["jwt"],
                },
            },
        }
    )
    assert write_resp is not None and not write_resp["result"].get("isError")
    w_data = json.loads(write_resp["result"]["content"][0]["text"])
    assert w_data["note"] == "Use RS256 JWKS endpoint."
