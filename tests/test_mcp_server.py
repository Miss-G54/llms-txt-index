"""Tests for zero-dependency JSON-RPC 2.0 stdio MCP server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def _seeded_index(tmp_path: Path) -> DocsIndex:
    db = tmp_path / "mcp.db"
    idx = DocsIndex(db)
    idx.upsert_source(
        name="fastlib",
        origin_url="https://docs.fastlib.dev/llms-full.txt",
        mode="llms-full",
        site_title="FastLib",
    )
    idx.upsert_docs(
        [
            ParsedDoc(
                path="fastlib/caching.md",
                source="fastlib",
                url="https://docs.fastlib.dev/caching.md",
                title="Caching Guide",
                summary="Configure SQLite WAL caching and ETag revalidation.",
                content="# Caching Guide\n\nConfigure SQLite WAL caching and ETag revalidation cleanly.",
                section="Core",
            )
        ]
    )
    return DocsIndex(db, read_only=True)


def test_mcp_newline_delimited_full_lifecycle(tmp_path: Path) -> None:
    server = StdioMCPServer(_seeded_index(tmp_path))
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "search_docs", "arguments": {"query": "ETag caching"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "read_doc", "arguments": {"path_or_url": "fastlib/caching.md", "max_chars": 30}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "list_sources", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "list_docs", "arguments": {"source": "fastlib"}},
        },
        {"jsonrpc": "2.0", "id": 8, "method": "resources/list"},
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": {"uri": "llms-doc:///fastlib/caching.md"},
        },
        {"jsonrpc": "2.0", "id": 10, "method": "unknown/method"},
    ]
    raw_in = "\n".join(json.dumps(r) for r in requests) + "\n"
    out_buf = io.BytesIO()
    server.serve(io.BytesIO(raw_in.encode("utf-8")), out_buf)

    responses = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
    # Notification #2 produces no response -> 10 responses total.
    assert [r["id"] for r in responses] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    assert responses[0]["result"]["serverInfo"]["name"] == "llms-txt-index"
    assert len(responses[2]["result"]["tools"]) == 15

    search_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert search_payload["count"] == 1
    assert search_payload["hits"][0]["path"] == "fastlib/caching.md"

    read_payload = json.loads(responses[4]["result"]["content"][0]["text"])
    assert read_payload["truncated"] is True
    assert len(read_payload["content"]) == 30

    sources_payload = json.loads(responses[5]["result"]["content"][0]["text"])
    assert sources_payload["sources"][0]["name"] == "fastlib"

    docs_payload = json.loads(responses[6]["result"]["content"][0]["text"])
    assert docs_payload["count"] == 1

    assert responses[7]["result"]["resources"][0]["uri"] == "llms-doc:///fastlib/caching.md"
    assert "ETag revalidation" in responses[8]["result"]["contents"][0]["text"]
    assert responses[9]["error"]["code"] == -32601


def test_mcp_content_length_framing_and_error_paths(tmp_path: Path) -> None:
    server = StdioMCPServer(_seeded_index(tmp_path))
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "cl-1",
            "method": "tools/call",
            "params": {"name": "read_doc", "arguments": {"path_or_url": "missing.md"}},
        }
    ).encode("utf-8")
    framed_in = f"Content-Length: {len(req)}\r\n\r\n".encode("ascii") + req
    out_buf = io.BytesIO()
    server.serve(io.BytesIO(framed_in), out_buf)

    raw_out = out_buf.getvalue().decode("utf-8")
    assert raw_out.startswith("Content-Length: ")
    body = raw_out.split("\r\n\r\n", 1)[1]
    parsed = json.loads(body)
    assert parsed["id"] == "cl-1"
    assert parsed["result"]["isError"] is True
    assert "Document not found" in parsed["result"]["content"][0]["text"]
