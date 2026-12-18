"""hybrid_search.py — Reciprocal Rank Fusion (RRF) combining BM25 AND/OR, phrase boost, and FTS5 trigram."""

from __future__ import annotations

import sqlite3
from typing import Any

from llms_txt_index.query_utils import (
    build_phrase_query,
    build_trigram_query,
    sanitize_fts5_query,
)
from llms_txt_index.storage_schema import has_trigram_index


def _run_fts_lane(
    conn: sqlite3.Connection,
    table: str,
    fts_q: str,
    source: str,
    limit: int,
    *,
    is_trigram: bool = False,
) -> list[dict[str, Any]]:
    if not fts_q:
        return []
    if is_trigram:
        sql = (
            "SELECT d.path, d.source, d.url, d.title, d.section, d.summary, "
            "substr(d.content, 1, 220) AS snippet, "
            "bm25(docs_fts_trigram, 3.0, 1.5, 1.0) AS score "
            "FROM docs_fts_trigram JOIN docs d ON docs_fts_trigram.rowid = d.id "
            "WHERE docs_fts_trigram MATCH ? "
        )
    else:
        sql = (
            "SELECT d.path, d.source, d.url, d.title, d.section, d.summary, "
            "snippet(docs_fts, 3, '[', ']', '...', 28) AS snippet, "
            "bm25(docs_fts, 4.0, 2.0, 1.5, 1.0, 1.5) AS score "
            "FROM docs_fts JOIN docs d ON docs_fts.rowid = d.id "
            "WHERE docs_fts MATCH ? "
        )
    params: list[Any] = [fts_q]
    if source:
        sql += "AND lower(d.source) = ? "
        params.append(source)
    sql += "ORDER BY score LIMIT ?"
    params.append(limit)
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []


def hybrid_search(
    conn: sqlite3.Connection,
    query: str,
    *,
    source: str = "",
    limit: int = 5,
    rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """Fuse BM25 AND, exact phrase, expanded OR, FTS5 trigram, and title boost via RRF."""
    lim = max(1, min(int(limit or 5), 50))
    cand_limit = max(lim * 4, 20)
    src = (source or "").strip().lower()

    lanes: list[tuple[str, float, list[dict[str, Any]]]] = []

    q_and = sanitize_fts5_query(query, joiner=" ")
    if q_and:
        lanes.append(("bm25_and", 1.2, _run_fts_lane(conn, "docs_fts", q_and, src, cand_limit)))

    q_phrase = build_phrase_query(query)
    if q_phrase:
        lanes.append(("phrase", 1.5, _run_fts_lane(conn, "docs_fts", q_phrase, src, cand_limit)))

    q_or = sanitize_fts5_query(query, joiner=" OR ", expand_identifiers=True)
    if q_or:
        lanes.append(("bm25_or", 0.85, _run_fts_lane(conn, "docs_fts", q_or, src, cand_limit)))

    if has_trigram_index(conn):
        q_tri = build_trigram_query(query)
        if q_tri:
            lanes.append(
                (
                    "trigram",
                    1.0,
                    _run_fts_lane(conn, "docs_fts_trigram", q_tri, src, cand_limit, is_trigram=True),
                )
            )

    fused: dict[str, dict[str, Any]] = {}
    scores: dict[str, float] = {}
    signals: dict[str, list[str]] = {}
    q_low = (query or "").strip().lower()

    for lane_name, weight, rows in lanes:
        for rank, row in enumerate(rows, start=1):
            path = str(row["path"])
            if path not in fused:
                fused[path] = dict(row)
                scores[path] = 0.0
                signals[path] = []
            elif lane_name != "trigram" and "[" in str(row.get("snippet", "")):
                fused[path]["snippet"] = row["snippet"]
            scores[path] += weight / (rrf_k + rank)
            if lane_name not in signals[path]:
                signals[path].append(lane_name)

    for path, row in fused.items():
        title_low = str(row.get("title", "")).lower()
        if q_low and len(q_low) >= 3 and q_low in title_low:
            scores[path] += 0.02
            signals[path].append("title_boost")
        row["score"] = round(scores[path], 6)
        row["match_signals"] = signals[path]

    ranked = sorted(fused.values(), key=lambda r: (-float(r["score"]), str(r["path"])))
    return ranked[:lim]
