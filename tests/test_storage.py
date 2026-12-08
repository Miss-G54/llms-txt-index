"""Unit tests for `llms_txt_index.storage`."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex, sanitize_fts5_query


def _doc(path: str, source: str, title: str, content: str, url: str = "") -> ParsedDoc:
    return ParsedDoc(
        path=path,
        source=source,
        url=url or f"https://example.com/{path}",
        title=title,
        summary=content[:120],
        content=content,
        section="Guides",
    )


def test_sanitize_fts5_query_escapes_special_chars_and_dedups() -> None:
    q = sanitize_fts5_query('  "bm25" OR fts5:bm25 --flag! ')
    assert q == '"bm25" "OR" "fts5" "flag"'
    assert sanitize_fts5_query("   ") == ""


def test_upsert_incremental_prune_search_and_pagination(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "docs.db")
    d1 = _doc(
        "alpha/fts.md",
        "alpha",
        "SQLite FTS5 Guide",
        "Use unicode61 tokenization and BM25 ranking for fast offline search.",
    )
    d2 = _doc(
        "alpha/mcp.md",
        "alpha",
        "MCP Stdio Server",
        "Expose search_docs and read_doc tools over JSON-RPC 2.0 stdio transport.",
    )
    d3 = _doc(
        "beta/proxy.md",
        "beta",
        "Proxy Rotation",
        "Rotate HTTP proxies safely with SSRF protection and ETag caching.",
    )

    r1 = idx.upsert_docs([d1, d2, d3])
    assert r1 == {"inserted": 3, "updated": 0, "unchanged": 0, "deleted": 0}

    # Re-upserting identical docs should be 100% unchanged.
    r2 = idx.upsert_docs([d1, d2, d3])
    assert r2 == {"inserted": 0, "updated": 0, "unchanged": 3, "deleted": 0}

    # Update one doc and prune removed doc inside source `alpha`.
    d1_mod = _doc(
        "alpha/fts.md",
        "alpha",
        "SQLite FTS5 Guide",
        "Updated content: unicode61 BM25 ranking plus WAL mode concurrency.",
    )
    r3 = idx.upsert_docs([d1_mod], prune_source="alpha")
    assert r3 == {"inserted": 0, "updated": 1, "unchanged": 0, "deleted": 1}

    # Source-filtered BM25 search + auto OR fallback.
    hits = idx.search("BM25 WAL", source="alpha", limit=5)
    assert len(hits) == 1
    assert hits[0]["path"] == "alpha/fts.md"

    fallback_hits = idx.search("BM25 nonexistenttermxyz", match_mode="auto")
    assert len(fallback_hits) == 1
    assert idx.search("BM25 nonexistenttermxyz", match_mode="and") == []
    assert len(idx.search("BM25 proxy", match_mode="or")) == 2

    # Paginated get_doc by path and by URL.
    page = idx.get_doc("alpha/fts.md", offset=0, max_chars=20)
    assert page is not None
    assert len(page["content"]) == 20
    assert page["truncated"] is True
    by_url = idx.get_doc("https://example.com/beta/proxy.md")
    assert by_url is not None and by_url["title"] == "Proxy Rotation"

    # Stats, list_sources, list_docs, remove_source.
    st = idx.stats()
    assert st["total_docs"] == 2
    assert st["by_source"] == {"alpha": 1, "beta": 1}
    assert len(idx.list_sources()) == 2
    assert len(idx.list_docs(source="beta")) == 1
    assert idx.remove_source("beta") == 1
    assert idx.stats()["total_docs"] == 1


def test_read_only_index_blocks_writes(tmp_path: Path) -> None:
    db = tmp_path / "ro.db"
    idx = DocsIndex(db)
    idx.upsert_docs([_doc("s/a.md", "s", "Title", "Some indexed documentation body text.")])

    ro = DocsIndex(db, read_only=True)
    assert len(ro.search("indexed")) == 1
    with pytest.raises(sqlite3.OperationalError):
        ro.remove_source("s")
