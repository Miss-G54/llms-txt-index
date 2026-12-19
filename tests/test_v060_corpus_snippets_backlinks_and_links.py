"""TDD tests for v0.6.0: cross-doc `search_snippets`, `backlinks_doc`, and `check_links`."""

from __future__ import annotations

import json
from pathlib import Path

from llms_txt_index import ParsedDoc, __version__
from llms_txt_index.cli import main as cli_main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.storage import DocsIndex


def _seed_corpus(db_path: Path) -> DocsIndex:
    idx = DocsIndex(db_path)
    idx.upsert_source("sdk", "https://docs.example.test/llms-full.txt", "llms-full")
    idx.upsert_docs(
        [
            ParsedDoc(
                source="sdk",
                path="sdk/index.md",
                url="https://docs.example.test/index.md",
                title="SDK Overview",
                section="Root",
                summary="Entry",
                content=(
                    "# SDK Overview\n\n"
                    "Start with [Authentication](./guides/auth.md#tokens) and [Missing](./guides/ghost.md).\n\n"
                    "## Install\n\n"
                    "```bash\npip install example-sdk\n```\n"
                ),
            ),
            ParsedDoc(
                source="sdk",
                path="sdk/guides/auth.md",
                url="https://docs.example.test/guides/auth.md",
                title="Authentication",
                section="Guides",
                summary="Auth guide",
                content=(
                    "# Authentication\n\n"
                    "See also [self](./auth.md) and [API](../api/client.md).\n\n"
                    "## Tokens\n\n"
                    "```python\nfrom example_sdk import AsyncClient\n\n"
                    "client = AsyncClient(api_key='demo', retry_budget=3)\n```\n\n"
                    "```bash\nexport EXAMPLE_API_KEY=demo\n```\n"
                ),
            ),
            ParsedDoc(
                source="sdk",
                path="sdk/api/client.md",
                url="https://docs.example.test/api/client.md",
                title="Client API",
                section="API",
                summary="Client reference",
                content=(
                    "# Client API\n\n"
                    "Requires [Auth Guide](../guides/auth.md).\n\n"
                    "## Streaming\n\n"
                    "```python\nasync with AsyncClient(api_key='k') as cli:\n"
                    "    async for chunk in cli.stream('hello'):\n"
                    "        print(chunk)\n```\n"
                ),
            ),
        ]
    )
    return idx


def test_search_snippets_across_docs_lang_and_truncation(tmp_path: Path) -> None:
    db = tmp_path / "docs.db"
    idx = _seed_corpus(db)

    res = idx.search_snippets("AsyncClient", source="sdk", lang="python", limit=10)
    assert res["count"] == 2
    paths = {h["path"] for h in res["hits"]}
    assert paths == {"sdk/guides/auth.md", "sdk/api/client.md"}
    assert all(h["lang"] == "python" for h in res["hits"])

    # Language filter separates bash from python
    bash_res = idx.search_snippets("EXAMPLE_API_KEY", source="sdk", lang="bash")
    assert bash_res["count"] == 1
    assert bash_res["hits"][0]["path"] == "sdk/guides/auth.md"

    # Truncation cap works deterministically
    trunc = idx.search_snippets("AsyncClient", lang="python", max_code_chars=25)
    assert trunc["count"] >= 1
    assert trunc["hits"][0]["truncated"] is True
    assert len(trunc["hits"][0]["code"]) == 25


def test_backlinks_and_check_links(tmp_path: Path) -> None:
    db = tmp_path / "docs.db"
    idx = _seed_corpus(db)

    bl = idx.backlinks_doc("sdk/guides/auth.md")
    assert bl is not None
    assert bl["total_backlinks"] == 2
    referrers = {b["source_path"] for b in bl["backlinks"]}
    # Both index.md and client.md link to auth.md; self-link inside auth.md is excluded
    assert referrers == {"sdk/index.md", "sdk/api/client.md"}
    assert idx.backlinks_doc("sdk/does-not-exist.md") is None

    broken = idx.check_links(source="sdk")
    assert broken["docs_scanned"] == 3
    assert broken["broken_count"] == 1
    assert broken["broken_links"][0]["doc_path"] == "sdk/index.md"
    assert broken["broken_links"][0]["resolved_path"] == "sdk/guides/ghost.md"


def test_cli_and_ro_mcp_v060_tools(tmp_path: Path, capsys) -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 6, 0)
    db = tmp_path / "docs.db"
    _seed_corpus(db)

    # CLI search-snippets
    assert cli_main(["--db", str(db), "search-snippets", "AsyncClient", "--lang", "py", "--json"]) == 0
    sn = json.loads(capsys.readouterr().out)
    assert sn["count"] == 2

    # CLI backlinks
    assert cli_main(["--db", str(db), "backlinks", "sdk/guides/auth.md", "--json"]) == 0
    bl = json.loads(capsys.readouterr().out)
    assert bl["total_backlinks"] == 2

    # CLI check-links with --fail-on-broken exits 2 when broken link exists
    rc_broken = cli_main(["--db", str(db), "check-links", "--source", "sdk", "--fail-on-broken", "--json"])
    assert rc_broken == 2
    chk = json.loads(capsys.readouterr().out)
    assert chk["broken_count"] == 1

    # Read-only MCP server exposes all 3 new tools cleanly
    srv = StdioMCPServer(DocsIndex(db, read_only=True))
    tools = {
        t["name"]
        for t in srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"][
            "tools"
        ]
    }
    assert {"search_snippets", "backlinks_doc", "check_links"}.issubset(tools)

    r_sn = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "search_snippets", "arguments": {"query": "stream", "lang": "python"}},
        }
    )
    assert r_sn["result"]["isError"] is False
    assert json.loads(r_sn["result"]["content"][0]["text"])["count"] == 1

    r_bl = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "backlinks_doc", "arguments": {"path_or_url": "sdk/guides/auth.md"}},
        }
    )
    assert r_bl["result"]["isError"] is False
    assert json.loads(r_bl["result"]["content"][0]["text"])["total_backlinks"] == 2

    r_chk = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "check_links", "arguments": {"source": "sdk"}},
        }
    )
    assert r_chk["result"]["isError"] is False
    assert json.loads(r_chk["result"]["content"][0]["text"])["broken_count"] == 1
