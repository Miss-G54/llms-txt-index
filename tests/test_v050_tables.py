"""TDD tests for CarveLab-derived GFM table extraction (`tables_doc` MCP + CLI `tables`)."""
from __future__ import annotations

import json
from pathlib import Path

from llms_txt_index.cli import main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex
from llms_txt_index.tables import extract_tables, parse_gfm_row

SAMPLE_DOC = """\
# API Reference

## Models
Available endpoints and context limits:

| Model | Context | Escape \\| Pipe | Notes |
| :--- | ---: | :---: | --- |
| gemma-4-26B | 128k | a \\| b | fast MoE |
| gemma-4-E4B | 32k | ok | compact edge |

```markdown
| Fake | Header |
| --- | --- |
| inside | fence |
```

## Pricing
| Tier | Cost | Limit |
| --- | --- | --- |
| Free | $0 | 20 RPD |
| Live | $0 | 1M TPM |
"""


def _seed_tables_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "tables.db"
    idx = DocsIndex(db_path)
    idx.upsert_source(name="sdk", origin_url="https://docs.sdk.dev/llms.txt", mode="local", site_title="SDK")
    idx.upsert_docs(
        [
            ParsedDoc(
                path="sdk/ref.md",
                source="sdk",
                url="https://docs.sdk.dev/ref.md",
                title="API Reference",
                summary="Models and pricing reference.",
                content=SAMPLE_DOC,
                section="Ref",
            )
        ]
    )
    return db_path


def test_parse_gfm_row_handles_escaped_pipes_and_ragged_whitespace() -> None:
    cells = parse_gfm_row(r"| Model | a \| b | trailing\\ |")
    assert cells == ["Model", "a | b", r"trailing\\"]


def test_extract_tables_ignores_fences_tracks_lines_and_filters_query() -> None:
    tables = extract_tables(SAMPLE_DOC)
    assert len(tables) == 2

    first = tables[0]
    assert first["headers"] == ["Model", "Context", "Escape | Pipe", "Notes"]
    assert first["row_count"] == 2
    assert first["rows"][0] == ["gemma-4-26B", "128k", "a | b", "fast MoE"]
    assert first["records"][1] == {"Model": "gemma-4-E4B", "Context": "32k", "Escape | Pipe": "ok", "Notes": "compact edge"}
    assert first["line_start"] == 6
    assert first["line_end"] == 9

    filtered = extract_tables(SAMPLE_DOC, query="1M TPM")
    assert len(filtered) == 1
    assert filtered[0]["headers"] == ["Tier", "Cost", "Limit"]
    assert filtered[0]["rows"] == [["Live", "$0", "1M TPM"]]
    assert filtered[0]["total_rows"] == 2


def test_storage_mcp_and_cli_tables(tmp_path: Path, capsys) -> None:
    db_path = _seed_tables_db(tmp_path)
    idx = DocsIndex(db_path)

    scoped = idx.tables_doc("sdk/ref.md", section="pricing")
    assert scoped is not None
    assert scoped["total_tables"] == 1
    assert scoped["tables"][0]["line_start"] == 18
    assert scoped["tables"][0]["rows"][0][0] == "Free"

    srv = StdioMCPServer(DocsIndex(db_path, read_only=True))
    tool_names = {t["name"] for t in srv.handle_message({"id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "tables_doc" in tool_names

    mcp_res = srv.handle_message(
        {
            "id": 2,
            "method": "tools/call",
            "params": {"name": "tables_doc", "arguments": {"path_or_url": "sdk/ref.md", "query": "gemma-4-E4B"}},
        }
    )["result"]
    assert mcp_res["isError"] is False
    payload = json.loads(mcp_res["content"][0]["text"])
    assert payload["total_tables"] == 1
    assert payload["tables"][0]["rows"] == [["gemma-4-E4B", "32k", "ok", "compact edge"]]

    assert main(["--db", str(db_path), "tables", "sdk/ref.md", "--section", "models", "--json"]) == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["tables"][0]["headers"][0] == "Model"

    assert main(["--db", str(db_path), "tables", "sdk/ref.md", "--section", "pricing"]) == 0
    cli_text = capsys.readouterr().out
    assert "Tier | Cost | Limit" in cli_text
