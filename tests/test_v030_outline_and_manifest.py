"""Tests for v0.3.0: fence-aware Markdown outline, section slicing, and portable manifests."""

from __future__ import annotations

import json
from pathlib import Path

from llms_txt_index.cli import main
from llms_txt_index.manifest import export_manifest, import_manifest
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.outline import extract_outline, slice_section, slugify_heading
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex

SAMPLE_MD = """\
# Attention Backends

Intro paragraph before sections.

## FlashAttention-2

Install flash-attn first.

```python
# Not a heading inside fenced code!
## Also not a heading
print("hello")
```

### Hardware Requirements

Requires Ampere or newer GPUs.

## SDPA (PyTorch Native)

~~~bash
# Tilde fence comment
~~~

Built into PyTorch 2.0+.

## SDPA (PyTorch Native)

Second occurrence tests duplicate slug disambiguation.
"""


def _seed_index(tmp_path: Path) -> DocsIndex:
    idx = DocsIndex(tmp_path / "docs.db")
    idx.upsert_source(
        name="transformers",
        origin_url="https://huggingface.co/docs/transformers",
        resolved_url="https://huggingface.co/docs/transformers/llms-full.txt",
        mode="llms-full",
        site_title="Transformers",
        site_summary="HF Transformers docs",
    )
    idx.upsert_docs(
        [
            ParsedDoc(
                source="transformers",
                path="transformers/attention.md",
                url="https://huggingface.co/docs/transformers/attention",
                title="Attention Backends",
                section="Performance",
                summary="FlashAttention-2 and SDPA guide",
                content=SAMPLE_MD,
            )
        ]
    )
    idx.set_annotation(
        "transformers/attention.md",
        "Pin torch>=2.5 for SDPA.",
        tags=["gpu", "gotcha"],
    )
    return idx


def test_slugify_and_fence_aware_outline() -> None:
    assert slugify_heading("FlashAttention-2") == "flashattention-2"
    assert slugify_heading("SDPA (PyTorch Native)") == "sdpa-pytorch-native"

    outline = extract_outline(SAMPLE_MD)
    titles = [h["title"] for h in outline]
    assert titles == [
        "Attention Backends",
        "FlashAttention-2",
        "Hardware Requirements",
        "SDPA (PyTorch Native)",
        "SDPA (PyTorch Native)",
    ]
    assert [h["level"] for h in outline] == [1, 2, 3, 2, 2]
    assert [h["slug"] for h in outline] == [
        "attention-backends",
        "flashattention-2",
        "hardware-requirements",
        "sdpa-pytorch-native",
        "sdpa-pytorch-native-1",
    ]
    # Code comments inside ``` and ~~~ fences must never appear as headings.
    assert all("Not a heading" not in t and "Tilde" not in t for t in titles)


def test_slice_section_includes_nested_subsections_and_matches_queries() -> None:
    # By slug: includes nested ### Hardware Requirements, stops before ## SDPA
    sec = slice_section(SAMPLE_MD, "flashattention-2")
    assert sec is not None
    assert sec["title"] == "FlashAttention-2"
    assert "Install flash-attn first." in sec["content"]
    assert "### Hardware Requirements" in sec["content"]
    assert "Requires Ampere" in sec["content"]
    assert "Built into PyTorch 2.0+." not in sec["content"]

    # By case-insensitive substring
    sub = slice_section(SAMPLE_MD, "hardware")
    assert sub is not None
    assert sub["slug"] == "hardware-requirements"
    assert "Requires Ampere" in sub["content"]
    assert "## SDPA" not in sub["content"]

    # Duplicate heading disambiguated by slug
    dup = slice_section(SAMPLE_MD, "sdpa-pytorch-native-1")
    assert dup is not None
    assert "Second occurrence" in dup["content"]

    # Non-existent section returns None
    assert slice_section(SAMPLE_MD, "nonexistent-xyz") is None


def test_storage_outline_and_section_read(tmp_path: Path) -> None:
    idx = _seed_index(tmp_path)
    out = idx.get_outline("transformers/attention.md")
    assert out is not None
    assert out["path"] == "transformers/attention.md"
    assert len(out["headings"]) == 5

    doc = idx.get_doc(
        "transformers/attention.md",
        section="FlashAttention-2",
        max_chars=120,
        with_annotation=True,
    )
    assert doc is not None
    assert doc["matched_section"]["slug"] == "flashattention-2"
    assert doc["truncated"] is True
    assert len(doc["content"]) == 120
    assert doc["annotation"]["note"] == "Pin torch>=2.5 for SDPA."

    # Missing section raises ValueError so callers know doc exists but section didn't match
    missing = idx.get_doc("transformers/attention.md", section="no-such-heading")
    assert missing is not None
    assert missing["section_not_found"] == "no-such-heading"
    assert missing["available_sections"] == [
        "attention-backends",
        "flashattention-2",
        "hardware-requirements",
        "sdpa-pytorch-native",
        "sdpa-pytorch-native-1",
    ]


def test_mcp_outline_doc_and_read_doc_section(tmp_path: Path) -> None:
    idx = _seed_index(tmp_path)
    srv = StdioMCPServer(DocsIndex(idx.db_path, read_only=True))

    tools = {t["name"] for t in srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "outline_doc" in tools

    resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "outline_doc", "arguments": {"path_or_url": "transformers/attention.md"}},
        }
    )
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["heading_count"] == 5
    assert payload["headings"][1]["slug"] == "flashattention-2"

    resp2 = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_doc",
                "arguments": {"path_or_url": "transformers/attention.md", "section": "hardware"},
            },
        }
    )
    payload2 = json.loads(resp2["result"]["content"][0]["text"])
    assert payload2["matched_section"]["title"] == "Hardware Requirements"
    assert "Ampere" in payload2["content"]


def test_manifest_export_and_import_roundtrip(tmp_path: Path) -> None:
    src_idx = _seed_index(tmp_path / "src")
    manifest = export_manifest(src_idx, include_annotations=True)
    assert manifest["schema_version"] == 1
    assert len(manifest["sources"]) == 1
    assert manifest["sources"][0]["name"] == "transformers"
    assert len(manifest["annotations"]) == 1
    assert manifest["annotations"][0]["doc_key"] == "transformers/attention.md"

    dst_idx = DocsIndex(tmp_path / "dst" / "docs.db")
    synced: list[tuple[str, str]] = []

    def fake_sync(origin: str, source: str) -> None:
        synced.append((origin, source))

    res = import_manifest(dst_idx, manifest, sync_fn=fake_sync, import_annotations=True)
    assert res["sources_imported"] == 1
    assert res["annotations_imported"] == 1
    assert synced == [("https://huggingface.co/docs/transformers", "transformers")]
    ann = dst_idx.get_annotation("transformers/attention.md")
    assert ann is not None
    assert ann["note"] == "Pin torch>=2.5 for SDPA."
    assert ann["tags"] == ["gpu", "gotcha"]


def test_cli_outline_read_section_and_manifest(tmp_path: Path, capsys) -> None:
    idx = _seed_index(tmp_path)
    db = str(idx.db_path)

    rc = main(["--db", db, "outline", "transformers/attention.md", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["heading_count"] == 5

    rc2 = main(["--db", db, "read", "transformers/attention.md", "--section", "hardware", "--json"])
    assert rc2 == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["matched_section"]["slug"] == "hardware-requirements"

    mpath = tmp_path / "llms-sources.json"
    rc3 = main(["--db", db, "export-manifest", "-o", str(mpath)])
    assert rc3 == 0
    assert mpath.exists()
    data = json.loads(mpath.read_text(encoding="utf-8"))
    assert data["sources"][0]["name"] == "transformers"

    dst_db = str(tmp_path / "imported.db")
    rc4 = main(["--db", dst_db, "import-manifest", str(mpath), "--no-sync", "--json"])
    assert rc4 == 0
    imp = json.loads(capsys.readouterr().out)
    assert imp["annotations_imported"] == 1
    assert imp["sources_registered"] == 1
