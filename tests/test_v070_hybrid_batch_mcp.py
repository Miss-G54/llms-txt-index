"""Tests for llms-txt-index v0.7.0: hybrid RRF+trigram search, batch sync, MCP match_mode & live MCP benchmark."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from llms_txt_index import __version__
from llms_txt_index.batch_sync import parse_sources_file, sync_batch
from llms_txt_index.cli import main as cli_main
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def test_hybrid_search_rrf_phrase_and_trigram_substring(tmp_path: Path) -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 7, 0)
    db = tmp_path / "docs.db"
    idx = DocsIndex(db)
    idx.upsert_docs(
        [
            ParsedDoc(
                path="a/exact.md",
                source="core",
                url="https://example.com/a",
                title="Zero Egress Container Sandbox",
                section="Security",
                summary="Strict network isolation guide.",
                content="Always enforce zero egress container sandbox rules and RugPullLockfileGuard checks.",
            ),
            ParsedDoc(
                path="b/loose.md",
                source="core",
                url="https://example.com/b",
                title="General Sandbox Notes",
                section="Misc",
                summary="Loose notes about zero things and egress later.",
                content="Zero downtime is nice. Container logs are separate from sandbox notes.",
            ),
        ]
    )

    hits = idx.search("Zero Egress Container Sandbox", match_mode="hybrid", limit=5)
    assert hits
    assert hits[0]["path"] == "a/exact.md"
    assert "phrase" in hits[0]["match_signals"] or "title_boost" in hits[0]["match_signals"]

    # Substring inside compound identifier resolved via FTS5 trigram!
    sub_hits = idx.search("PullLockfile", match_mode="hybrid", limit=5)
    assert sub_hits
    assert sub_hits[0]["path"] == "a/exact.md"
    assert "trigram" in sub_hits[0]["match_signals"]

    # MCP server passes match_mode="hybrid"
    srv = StdioMCPServer(idx)
    mcp_res = srv._dispatch_tool("search_docs", {"query": "PullLockfile", "match_mode": "hybrid"})
    payload = json.loads(mcp_res["content"][0]["text"])
    assert payload["match_mode"] == "hybrid"
    assert payload["count"] >= 1


def test_batch_sync_fault_isolation_and_sources_file(tmp_path: Path, capsys: object) -> None:
    db = tmp_path / "batch.db"
    idx = DocsIndex(db)
    d1 = tmp_path / "doc1.md"
    d1.write_text("# Alpha Guide\n\nClean content.\n", encoding="utf-8")
    d2 = tmp_path / "doc2.md"
    d2.write_text("# Beta Guide\n\nMore clean content.\n", encoding="utf-8")
    missing = tmp_path / "missing.md"

    src_file = tmp_path / "sources.txt"
    src_file.write_text(f"alpha={d1}\nbeta={d2}\nbroken={missing}\n", encoding="utf-8")
    parsed = parse_sources_file(src_file)
    assert len(parsed) == 3

    summary = sync_batch(parsed, idx, jobs=2)
    assert summary["ok"] == 2
    assert summary["failed"] == 1
    assert idx.stats()["total_docs"] == 2

    rc = cli_main(["--db", str(db), "sync", "--file", str(src_file), "--jobs", "2", "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out["ok"] == 2
    assert out["failed"] == 1


def test_live_mcp_benchmark_runs_cleanly() -> None:
    bench_dir = str(Path(__file__).resolve().parents[1] / "benchmarks")
    if bench_dir not in sys.path:
        sys.path.insert(0, bench_dir)
    import bench_mcp

    res = bench_mcp.run_mcp_benchmark(n_docs=60)
    assert res["modes"]["hybrid"]["mrr_at_5"] >= res["modes"]["auto"]["mrr_at_5"]
    assert res["modes"]["hybrid"]["mrr_at_5"] >= 0.8
