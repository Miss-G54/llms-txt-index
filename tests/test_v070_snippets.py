"""TDD tests for fenced code snippet extraction (snippets_doc MCP + CLI)."""

from __future__ import annotations

import io
import json
from pathlib import Path

from llms_txt_index.cli import main as cli_main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def _sample_markdown() -> str:
    return (
        "# API Guide\n\n"
        "## Python Setup\n\n"
        "```py\n"
        "import httpx\n"
        "client = httpx.Client()\n"
        "```\n\n"
        "## Shell Check\n\n"
        "~~~bash\n"
        "curl -s http://localhost:8080/health\n"
        "~~~\n\n"
        "## Nested Example\n\n"
        "````markdown\n"
        "Outer prose\n"
        "```json\n"
        '{"ok": true}\n'
        "```\n"
        "````\n"
    )


def test_extract_snippets_fences_aliases_sections_and_nesting() -> None:
    from llms_txt_index.snippets import extract_code_blocks

    md = _sample_markdown()
    all_blocks = extract_code_blocks(md)
    assert len(all_blocks) == 3
    assert [b["lang"] for b in all_blocks] == ["py", "bash", "markdown"]
    assert all_blocks[0]["section"] == "Python Setup"
    assert all_blocks[0]["section_slug"] == "python-setup"
    assert "httpx.Client()" in all_blocks[0]["code"]
    assert all_blocks[1]["section"] == "Shell Check"
    assert "curl -s" in all_blocks[1]["code"]
    assert '```json\n{"ok": true}\n```' in all_blocks[2]["code"]

    py_only = extract_code_blocks(md, lang="python")
    assert len(py_only) == 1
    assert py_only[0]["lang"] == "py"

    sh_only = extract_code_blocks(md, lang="sh")
    assert len(sh_only) == 1
    assert sh_only[0]["lang"] == "bash"

    queried = extract_code_blocks(md, query="health")
    assert len(queried) == 1
    assert queried[0]["lang"] == "bash"


def test_storage_mcp_and_cli_snippets_doc(tmp_path: Path, capsys) -> None:
    db_path = tmp_path / "docs.db"
    idx = DocsIndex(db_path)
    idx.upsert_docs(
        [
            ParsedDoc(
                path="sdk/quickstart.md",
                source="sdk",
                url="https://example.com/sdk/quickstart.md",
                title="Quickstart",
                section="Guide",
                summary="SDK snippets",
                content=_sample_markdown(),
            )
        ],
    )

    res = idx.snippets_doc("sdk/quickstart.md", lang="python")
    assert res is not None
    assert res["total_snippets"] == 1
    assert res["counts_by_lang"] == {"py": 1}
    assert "import httpx" in res["snippets"][0]["code"]

    missing_sec = idx.snippets_doc("sdk/quickstart.md", section="nope")
    assert missing_sec is not None
    assert missing_sec["total_snippets"] == 0
    assert missing_sec["section_not_found"] == "nope"

    srv = StdioMCPServer(idx)
    req = {
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "snippets_doc",
            "arguments": {"path_or_url": "sdk/quickstart.md", "section": "Shell Check"},
        },
    }
    out = io.BytesIO()
    srv.serve(io.BytesIO((json.dumps(req) + "\n").encode("utf-8")), out)
    resp = json.loads(out.getvalue().decode("utf-8").splitlines()[0])
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["total_snippets"] == 1
    assert payload["snippets"][0]["lang"] == "bash"

    assert (
        cli_main(["--db", str(db_path), "snippets", "sdk/quickstart.md", "--lang", "python", "--json"])
        == 0
    )
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["total_snippets"] == 1
    assert cli_out["snippets"][0]["lang"] == "py"
