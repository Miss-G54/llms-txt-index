"""corpus_views.py — Cross-document code snippet search, backlinks, and broken-link audits (stdlib only)."""

from __future__ import annotations

import re
from contextlib import closing
from typing import TYPE_CHECKING, Any

from llms_txt_index.links import collect_reference_defs, extract_links
from llms_txt_index.snippets import extract_code_blocks

if TYPE_CHECKING:
    from llms_txt_index.storage import DocsIndex

_TERM_RE = re.compile(r"[A-Za-z0-9_.-]+")


def _query_terms(query: str) -> list[str]:
    seen: list[str] = []
    for tok in _TERM_RE.findall((query or "").lower()):
        if tok and tok not in seen:
            seen.append(tok)
    return seen


def search_corpus_snippets(
    index: DocsIndex,
    query: str,
    *,
    source: str = "",
    lang: str = "",
    limit: int = 10,
    max_code_chars: int = 4000,
) -> dict[str, Any]:
    """Search fenced code snippets across indexed docs using FTS5 candidates + language/term scoring."""
    q = (query or "").strip()
    lim = max(1, min(int(limit or 10), 100))
    cap = max(0, min(int(max_code_chars or 0), 50_000))
    src = (source or "").strip()
    lang_f = (lang or "").strip()
    terms = _query_terms(q)
    q_low = q.lower()

    cand_paths: list[str] = []
    if q:
        for h in index.search(q, source=src, limit=min(50, max(15, lim * 4))):
            p = str(h.get("path") or "")
            if p and p not in cand_paths:
                cand_paths.append(p)

    with closing(index.connect()) as conn:
        if not cand_paths:
            sql = "SELECT path FROM docs "
            params: list[Any] = []
            if src:
                sql += "WHERE lower(source) = ? "
                params.append(src.lower())
            sql += "ORDER BY path LIMIT 100"
            cand_paths = [str(r["path"]) for r in conn.execute(sql, params).fetchall()]

        rows_by_path: dict[str, dict[str, Any]] = {}
        if cand_paths:
            placeholders = ",".join("?" for _ in cand_paths)
            for row in conn.execute(
                f"SELECT path, source, url, title, content FROM docs WHERE path IN ({placeholders})",
                cand_paths,
            ).fetchall():
                rows_by_path[str(row["path"])] = dict(row)

    scored: list[tuple[int, int, dict[str, Any]]] = []
    for rank_idx, p in enumerate(cand_paths):
        doc = rows_by_path.get(p)
        if not doc:
            continue
        blocks = extract_code_blocks(doc["content"], lang=lang_f, query="", max_snippets=100)
        for blk in blocks:
            haystack = f"{blk['code']}\n{blk['section']}\n{blk['info']}".lower()
            matched_terms = [t for t in terms if t in haystack]
            if terms and not matched_terms:
                continue
            exact_bonus = 100 if (q_low and q_low in haystack) else 0
            code_only = blk["code"].lower()
            code_hits = sum(1 for t in terms if t in code_only)
            score = exact_bonus + len(matched_terms) * 10 + code_hits * 5
            raw_code = str(blk["code"])
            truncated = bool(cap and len(raw_code) > cap)
            code_out = raw_code[:cap] if truncated else raw_code
            scored.append(
                (
                    -score,
                    rank_idx,
                    {
                        "path": doc["path"],
                        "source": doc["source"],
                        "url": doc["url"],
                        "title": doc["title"],
                        "section": blk["section"],
                        "section_slug": blk["section_slug"],
                        "lang": blk["lang"],
                        "line_start": blk["line_start"],
                        "line_end": blk["line_end"],
                        "code": code_out,
                        "truncated": truncated,
                        "matched_terms": matched_terms,
                    },
                )
            )

    scored.sort(key=lambda item: (item[0], item[1], item[2]["path"], item[2]["line_start"]))
    hits = [item[2] for item in scored[:lim]]
    return {
        "query": q,
        "source": src,
        "lang": lang_f,
        "count": len(hits),
        "hits": hits,
    }


def find_doc_backlinks(
    index: DocsIndex,
    path_or_url: str,
    *,
    limit: int = 100,
) -> dict[str, Any] | None:
    """Find all other indexed documents in the same source that link to ``path_or_url``."""
    fetched = index._fetch_doc_row(path_or_url, with_annotation=False)
    if fetched is None:
        return None
    target_doc = fetched[0]
    target_path = str(target_doc["path"])
    source = str(target_doc["source"])
    lim = max(1, min(int(limit or 100), 500))

    with closing(index.connect()) as conn:
        rows = conn.execute(
            "SELECT path, title, content FROM docs WHERE source = ? ORDER BY path",
            (source,),
        ).fetchall()

    known_paths = {str(r["path"]) for r in rows}
    backlinks: list[dict[str, Any]] = []
    for row in rows:
        src_path = str(row["path"])
        if src_path == target_path:
            continue
        content = str(row["content"])
        links = extract_links(
            content,
            doc_path=src_path,
            known_paths=known_paths,
            ref_defs=collect_reference_defs(content),
            kind="internal",
            max_links=500,
        )
        for item in links:
            if item.get("resolved_path") == target_path:
                backlinks.append(
                    {
                        "source_path": src_path,
                        "source_title": str(row["title"]),
                        "line": item["line"],
                        "label": item["label"],
                        "raw_target": item["target"],
                        "fragment": item.get("fragment", ""),
                    }
                )
                if len(backlinks) >= lim:
                    break
        if len(backlinks) >= lim:
            break

    return {
        "path": target_path,
        "source": source,
        "title": target_doc["title"],
        "total_backlinks": len(backlinks),
        "backlinks": backlinks,
    }


def check_broken_links(
    index: DocsIndex,
    *,
    source: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Audit internal Markdown links across indexed docs and report targets missing from the index."""
    src = (source or "").strip()
    lim = max(1, min(int(limit or 200), 1000))

    with closing(index.connect()) as conn:
        sql = "SELECT path, source, content FROM docs "
        params: list[Any] = []
        if src:
            sql += "WHERE lower(source) = ? "
            params.append(src.lower())
        sql += "ORDER BY source, path"
        rows = conn.execute(sql, params).fetchall()

    paths_by_source: dict[str, set[str]] = {}
    for row in rows:
        paths_by_source.setdefault(str(row["source"]), set()).add(str(row["path"]))

    broken: list[dict[str, Any]] = []
    for row in rows:
        doc_path = str(row["path"])
        doc_src = str(row["source"])
        content = str(row["content"])
        links = extract_links(
            content,
            doc_path=doc_path,
            known_paths=paths_by_source.get(doc_src, set()),
            ref_defs=collect_reference_defs(content),
            kind="internal",
            max_links=500,
        )
        for item in links:
            if item.get("indexed") is False:
                broken.append(
                    {
                        "doc_path": doc_path,
                        "source": doc_src,
                        "line": item["line"],
                        "label": item["label"],
                        "raw_target": item["target"],
                        "resolved_path": item.get("resolved_path", ""),
                    }
                )
                if len(broken) >= lim:
                    break
        if len(broken) >= lim:
            break

    return {
        "source": src,
        "docs_scanned": len(rows),
        "broken_count": len(broken),
        "broken_links": broken,
    }
