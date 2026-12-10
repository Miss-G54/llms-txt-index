"""Tests for fence-aware Markdown link extraction and cross-doc index resolution (`links_doc`)."""

from __future__ import annotations

import json
from pathlib import Path

from llms_txt_index.cli import main as cli_main
from llms_txt_index.links import extract_links
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def test_extract_links_classifies_skips_fences_and_resolves_paths() -> None:
    md = """\
# Setup Guide

Inline `[ignored](https://bad.example.com)` and image ![logo](logo.png).

```markdown
[fenced](https://fenced.example.com)
```

Read [Auth Guide](../api/auth.md#tokens), [Overview](#overview), or [Docs](https://docs.python.org/3/library/re.html).
Send questions to [Mail](mailto:ops@example.com)."""
    all_links = extract_links(
        md,
        doc_path="fastlib/guides/setup.md",
        known_paths={"fastlib/api/auth.md", "fastlib/guides/setup.md"},
    )
    assert len(all_links) == 4
    by_label = {item["label"]: item for item in all_links}

    assert by_label["Auth Guide"]["kind"] == "internal"
    assert by_label["Auth Guide"]["line"] == 9
    assert by_label["Auth Guide"]["resolved_path"] == "fastlib/api/auth.md"
    assert by_label["Auth Guide"]["fragment"] == "tokens"
    assert by_label["Auth Guide"]["indexed"] is True

    assert by_label["Overview"]["kind"] == "anchor"
    assert by_label["Overview"]["fragment"] == "overview"

    assert by_label["Docs"]["kind"] == "external"
    assert by_label["Docs"]["domain"] == "docs.python.org"

    assert by_label["Mail"]["kind"] == "other"

    with_img = extract_links(md, doc_path="fastlib/guides/setup.md", include_images=True)
    assert any(item["target"] == "logo.png" and item["is_image"] is True for item in with_img)


def test_storage_links_doc_section_scoping_cli_and_mcp(tmp_path: Path, capsys: object) -> None:
    db_path = tmp_path / "idx.db"
    idx = DocsIndex(db_path)
    idx.upsert_source(name="fastlib", origin_url="https://example.com/llms.txt", mode="local", site_title="FastLib")
    idx.upsert_docs(
        [
            ParsedDoc(
                path="fastlib/guides/start.md",
                source="fastlib",
                url="https://example.com/guides/start.md",
                title="Quickstart",
                section="Guides",
                summary="Start",
                content=(
                    "# Quickstart\n\n"
                    "## Intro\n"
                    "See [API](../ref/api.md) and [Missing](missing.md).\n\n"
                    "## External\n"
                    "Check [PyPI](https://pypi.org/project/httpx/ 'HTTPX').\n"
                ),
            ),
            ParsedDoc(
                path="fastlib/ref/api.md",
                source="fastlib",
                url="https://example.com/ref/api.md",
                title="API Reference",
                section="Reference",
                summary="API",
                content="# API Reference\n\nEndpoints list.\n",
            ),
        ]
    )

    scoped = idx.links_doc("fastlib/guides/start.md", section="Intro")
    assert scoped is not None
    assert scoped["total_links"] == 2
    assert scoped["counts_by_kind"]["internal"] == 2
    assert scoped["links"][0]["resolved_path"] == "fastlib/ref/api.md"
    assert scoped["links"][0]["indexed"] is True
    assert scoped["links"][1]["indexed"] is False
    assert scoped["links"][0]["line"] == 4

    ext_only = idx.links_doc("fastlib/guides/start.md", kind="external")
    assert ext_only is not None
    assert [x["domain"] for x in ext_only["links"]] == ["pypi.org"]

    assert cli_main(["--db", str(db_path), "links", "fastlib/guides/start.md", "--kind", "internal", "--json"]) == 0
    cli_payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert cli_payload["total_links"] == 2

    server = StdioMCPServer(idx)
    resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "links_doc", "arguments": {"path_or_url": "fastlib/guides/start.md", "query": "PyPI"}},
        }
    )
    assert resp is not None
    mcp_payload = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_payload["total_links"] == 1
    assert mcp_payload["links"][0]["label"] == "PyPI"
