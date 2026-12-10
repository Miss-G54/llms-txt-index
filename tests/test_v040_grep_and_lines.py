"""TDD tests for v0.4.0: line-range slicing (`read_doc`), `grep_doc`, and CLI `read`/`grep`."""
from __future__ import annotations

import json
from pathlib import Path

from llms_txt_index.cli import main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.outline import grep_markdown, slice_lines
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def _seed_doc(tmp_path: Path) -> Path:
    db_path = tmp_path / "docs.db"
    content = (
        "# Inference Guide\n"
        "Intro line.\n\n"
        "## Attention\n"
        "Enable FlashAttention-2 with attn_implementation='flash_attention_2'.\n"
        "Line after flash attention.\n"
        "Third line.\n\n"
        "## Quantization\n"
        "Use Q4_K_XL or bitsandbytes 4-bit.\n"
        "Verify VRAM budget.\n"
    )
    idx = DocsIndex(db_path)
    idx.upsert_source(name="guide", origin_url="https://docs.example.com/llms.txt", mode="local", site_title="Guide")
    idx.upsert_docs(
        [
            ParsedDoc(
                path="guide/guide.md",
                source="guide",
                url="https://docs.example.com/guide.md",
                title="Inference Guide",
                summary="FlashAttention-2 and quantization guide.",
                content=content,
                section="Core",
            )
        ]
    )
    return db_path


def test_slice_lines_and_grep_markdown_basic_and_regex() -> None:
    text = "L1 alpha\nL2 beta\nL3 FlashAttention-2 match\nL4 gamma\nL5 beta again\n"
    sliced = slice_lines(text, start_line=2, end_line=4)
    assert sliced["line_start"] == 2
    assert sliced["line_end"] == 4
    assert sliced["total_lines"] == 5
    assert sliced["content"] == "L2 beta\nL3 FlashAttention-2 match\nL4 gamma"

    hit = grep_markdown(text, "flashattention", context_lines=1, max_matches=10)
    assert hit["total_matches"] == 1
    assert hit["matches"][0]["line"] == 3
    assert [c["line"] for c in hit["matches"][0]["context"]] == [2, 3, 4]

    rx = grep_markdown(text, r"L[25]\s+beta", regex=True, context_lines=0)
    assert [m["line"] for m in rx["matches"]] == [2, 5]


def test_storage_read_lines_and_grep_doc_with_section(tmp_path: Path) -> None:
    db_path = _seed_doc(tmp_path)
    idx = DocsIndex(db_path)
    doc = idx.get_doc("guide/guide.md", start_line=4, end_line=6)
    assert doc is not None
    assert doc["line_start"] == 4
    assert doc["line_end"] == 6
    assert "## Attention" in doc["content"]
    assert "Quantization" not in doc["content"]

    gr = idx.grep_doc("guide/guide.md", "4-bit", section="quantization", context_lines=1)
    assert gr is not None
    assert gr["total_matches"] == 1
    assert "bitsandbytes 4-bit" in gr["matches"][0]["text"]


def test_mcp_grep_doc_and_read_doc_lines(tmp_path: Path) -> None:
    db_path = _seed_doc(tmp_path)
    srv = StdioMCPServer(DocsIndex(db_path, read_only=True))

    tools = {t["name"] for t in srv.handle_message({"id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "grep_doc" in tools

    r_lines = srv.handle_message(
        {
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_doc",
                "arguments": {"path_or_url": "guide/guide.md", "start_line": 9, "end_line": 11},
            },
        }
    )["result"]
    assert r_lines["isError"] is False
    payload = json.loads(r_lines["content"][0]["text"])
    assert "Quantization" in payload["content"]
    assert "FlashAttention-2" not in payload["content"]

    r_grep = srv.handle_message(
        {
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "grep_doc",
                "arguments": {"path_or_url": "guide/guide.md", "pattern": "attn_implementation"},
            },
        }
    )["result"]
    assert r_grep["isError"] is False
    gp = json.loads(r_grep["content"][0]["text"])
    assert gp["total_matches"] == 1
    assert gp["matches"][0]["line"] == 5


def test_cli_grep_and_read_lines(tmp_path: Path, capsys) -> None:
    db_path = _seed_doc(tmp_path)
    rc_read = main(["--db", str(db_path), "read", "guide/guide.md", "--start-line", "4", "--end-line", "5", "--json"])
    assert rc_read == 0
    data_r = json.loads(capsys.readouterr().out)
    assert data_r["line_start"] == 4
    assert data_r["line_end"] == 5

    rc_grep = main(["--db", str(db_path), "grep", "guide/guide.md", "Q4_K_XL", "--json"])
    assert rc_grep == 0
    data_g = json.loads(capsys.readouterr().out)
    assert data_g["total_matches"] == 1
