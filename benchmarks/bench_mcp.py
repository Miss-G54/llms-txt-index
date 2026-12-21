#!/usr/bin/env python3
"""Live stdio JSON-RPC MCP benchmark for llms-txt-index v0.7.0 (`auto` vs `hybrid` RRF+trigram)."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def _seed_corpus(db_path: Path, n_docs: int = 300) -> list[tuple[str, str]]:
    """Populate a realistic local docs corpus and return `(query, expected_path)` pairs."""
    idx = DocsIndex(db_path)
    records: list[ParsedDoc] = [
        ParsedDoc(
            path="sec/zero_egress_sandbox.md",
            source="security",
            url="https://docs.example/zero-egress",
            title="Zero Egress Docker Sandbox",
            section="Isolation",
            summary="Run untrusted models with --network none and read-only mounts.",
            content="# Zero Egress Docker Sandbox\n\n## Isolation\nUse `--network none` and `--cap-drop=ALL` for local tool sandboxes.\n",
        ),
        ParsedDoc(
            path="mcp/rugpull_lockfile.md",
            source="mcp",
            url="https://docs.example/rugpull",
            title="MCP RugPull Lockfile Pinning",
            section="Pinning",
            summary="Canonical SHA-256 lockfiles stop mid-session tools/list mutation.",
            content="# MCP RugPull Lockfile Pinning\n\n## Verification\nCanonicalToolDigest catches silent description drift.\n",
        ),
        ParsedDoc(
            path="db/trigram_substrings.md",
            source="sqlite",
            url="https://docs.example/trigram",
            title="SQLite FTS5 Trigram Substring Matching",
            section="Indexing",
            summary="Trigram indexing resolves partial identifiers like `CanonicalTool`.",
            content="# SQLite FTS5 Trigram Substring Matching\n\n## Substrings\nEnables fast matching of substrings like `RugPullLockfile` and `MicroSaaS`.\n",
        ),
    ]
    for i in range(max(0, n_docs - len(records))):
        records.append(
            ParsedDoc(
                path=f"api/endpoint_{i:04d}.md",
                source="api",
                url=f"https://docs.example/api/{i}",
                title=f"API Endpoint Reference {i}",
                section="Endpoints",
                summary=f"Handler specification for endpoint #{i} pagination and rate limits.",
                content=f"# API Endpoint Reference {i}\n\n## Request\nGET /v1/items/{i} returns JSON payload.\n",
            )
        )
    idx.upsert_docs(records)
    return [
        ("Zero Egress Docker Sandbox", "sec/zero_egress_sandbox.md"),
        ("RugPullLockfile", "db/trigram_substrings.md"),
        ("CanonicalToolDigest", "mcp/rugpull_lockfile.md"),
        ("substrings MicroSaaS", "db/trigram_substrings.md"),
        ("endpoint 0042 pagination", "api/endpoint_0042.md"),
    ]


def _rpc(proc: subprocess.Popen[str], req_id: int, method: str, params: dict[str, Any]) -> tuple[dict[str, Any], float]:
    assert proc.stdin is not None and proc.stdout is not None
    t0 = time.perf_counter()
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return json.loads(line), elapsed_ms


def run_mcp_benchmark(n_docs: int = 300) -> dict[str, Any]:
    """Spawn real `llms-txt-index serve` stdio MCP subprocess and measure latency & MRR@5."""
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "bench.db"
        queries = _seed_corpus(db_path, n_docs=n_docs)
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_dir
        proc = subprocess.Popen(
            [sys.executable, "-m", "llms_txt_index", "--db", str(db_path), "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        try:
            _rpc(proc, 1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})
            rid = 2
            mode_stats: dict[str, dict[str, Any]] = {}
            for mode in ("auto", "hybrid"):
                lats: list[float] = []
                rr_scores: list[float] = []
                for q, expected in queries:
                    resp, ms = _rpc(
                        proc,
                        rid,
                        "tools/call",
                        {"name": "search_docs", "arguments": {"query": q, "limit": 5, "match_mode": mode}},
                    )
                    rid += 1
                    lats.append(ms)
                    payload = json.loads(resp["result"]["content"][0]["text"])
                    paths = [h["path"] for h in payload.get("hits", [])]
                    rr = 1.0 / (paths.index(expected) + 1) if expected in paths else 0.0
                    rr_scores.append(rr)
                lats.sort()
                mode_stats[mode] = {
                    "mrr_at_5": round(sum(rr_scores) / max(1, len(rr_scores)), 4),
                    "p50_ms": round(statistics.median(lats), 2),
                    "p95_ms": round(lats[min(len(lats) - 1, int(len(lats) * 0.95))], 2),
                }

            _, outline_ms = _rpc(
                proc, rid, "tools/call", {"name": "outline_doc", "arguments": {"path_or_url": "sec/zero_egress_sandbox.md"}}
            )
            _, read_ms = _rpc(
                proc, rid + 1, "tools/call", {"name": "read_doc", "arguments": {"path_or_url": "sec/zero_egress_sandbox.md"}}
            )
            _, grep_ms = _rpc(
                proc,
                rid + 2,
                "tools/call",
                {"name": "grep_doc", "arguments": {"path_or_url": "sec/zero_egress_sandbox.md", "pattern": "network none"}},
            )
        finally:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)

    return {
        "docs": n_docs,
        "queries": len(queries),
        "modes": mode_stats,
        "outline_doc_ms": round(outline_ms, 2),
        "read_doc_ms": round(read_ms, 2),
        "grep_doc_ms": round(grep_ms, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Live stdio MCP benchmark for llms-txt-index v0.7.0.")
    ap.add_argument("--docs", type=int, default=300)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    res = run_mcp_benchmark(n_docs=args.docs)
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(f"MCP Live Benchmark (docs={res['docs']}, queries={res['queries']}):")
        for m, st in res["modes"].items():
            print(f"  - search_docs({m:<6}): MRR@5={st['mrr_at_5']:.3f} | p50={st['p50_ms']}ms | p95={st['p95_ms']}ms")
        print(f"  - outline_doc={res['outline_doc_ms']}ms | read_doc={res['read_doc_ms']}ms | grep_doc={res['grep_doc_ms']}ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
