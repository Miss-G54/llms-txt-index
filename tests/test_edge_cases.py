"""Edge-case tests for CLI text output, MCP errors, parser disambiguation, and HTTP limits."""

from __future__ import annotations

import http.server
import io
import json
import threading
from pathlib import Path
from typing import ClassVar

import pytest

from llms_txt_index.cli import main
from llms_txt_index.http_client import fetch_url, parse_proxies
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import split_llms_full
from llms_txt_index.storage import DocsIndex


class _LimitHandler(http.server.BaseHTTPRequestHandler):
    payload: ClassVar[bytes] = b"x" * 2048

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, format: str, *args) -> None:
        return


def test_http_max_bytes_and_parse_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLMS_TXT_PROXIES", "http://127.0.0.1:1080, http://127.0.0.1:1081")
    assert parse_proxies() == ["http://127.0.0.1:1080", "http://127.0.0.1:1081"]
    assert parse_proxies("http://127.0.0.1:9999") == ["http://127.0.0.1:9999"]

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LimitHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="max_bytes"):
            fetch_url(f"http://127.0.0.1:{port}/big", max_bytes=100, allow_private=True, max_tries=1)
    finally:
        server.shutdown()
        server.server_close()


def test_parser_duplicate_path_disambiguation() -> None:
    bundle = """### First Copy
https://docs.example.com/guide/same

First unique body content for disambiguation check.

### Second Copy
https://docs.example.com/guide/same

Second unique body content with same URL path.
"""
    docs, _ = split_llms_full("dup", bundle)
    assert [d.path for d in docs] == ["dup/guide/same.md", "dup/guide/same_2.md"]


def test_cli_human_outputs_and_error_codes(tmp_path: Path, capsys) -> None:
    db = tmp_path / "human.db"
    md = tmp_path / "single.md"
    md.write_text("# Hello\n\nPlain single markdown file for human CLI output.", encoding="utf-8")

    assert main(["--db", str(db), "add", str(tmp_path / "missing.md")]) == 2
    assert main(["--db", str(db), "add", str(md), "--source", "solo"]) == 0
    assert "mode=local-file" in capsys.readouterr().out

    assert main(["--db", str(db), "sync"]) == 0
    assert "[solo]" in capsys.readouterr().out

    assert main(["--db", str(db), "search", "Plain"]) == 0
    assert "[solo]" in capsys.readouterr().out

    assert main(["--db", str(db), "read", "solo/hello.md"]) == 0
    assert "Plain single markdown" in capsys.readouterr().out

    assert main(["--db", str(db), "read", "solo/nope.md"]) == 1
    capsys.readouterr()

    assert main(["--db", str(db), "list"]) == 0
    assert "solo" in capsys.readouterr().out

    assert main(["--db", str(db), "list", "--source", "solo"]) == 0
    assert "solo/hello.md" in capsys.readouterr().out

    assert main(["--db", str(db), "stats"]) == 0
    assert "docs=1" in capsys.readouterr().out

    assert main(["--db", str(db), "remove", "solo"]) == 0
    assert "Removed source" in capsys.readouterr().out


def test_mcp_error_paths_and_malformed_frames(tmp_path: Path) -> None:
    db = tmp_path / "err.db"
    DocsIndex(db)
    server = StdioMCPServer(DocsIndex(db, read_only=True))

    lines = [
        "{not valid json",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_docs", "arguments": "bad"}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_docs", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_doc", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "llms-doc:///x.md"}}),
    ]
    out_buf = io.BytesIO()
    server.serve(io.BytesIO(("\n".join(lines) + "\n").encode("utf-8")), out_buf)
    resps = [json.loads(x) for x in out_buf.getvalue().decode("utf-8").splitlines() if x.strip()]
    assert resps[0]["error"]["code"] == -32700
    assert resps[1]["error"]["code"] == -32602
    assert resps[2]["result"]["isError"] is True
    assert resps[3]["result"]["isError"] is True
    assert resps[4]["result"]["isError"] is True
    assert resps[5]["error"]["code"] == -32002
