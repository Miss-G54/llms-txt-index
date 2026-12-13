"""doc_views.py — Pure Markdown document view builders (outline, slice, grep, tables, links, snippets)."""

from __future__ import annotations

from typing import Any

from llms_txt_index.links import collect_reference_defs, extract_links
from llms_txt_index.outline import extract_outline, grep_markdown, slice_lines, slice_section
from llms_txt_index.snippets import extract_code_blocks
from llms_txt_index.tables import extract_tables


def build_outline_view(doc: dict[str, Any]) -> dict[str, Any]:
    headings = extract_outline(doc["content"])
    return {
        "path": doc["path"],
        "source": doc["source"],
        "url": doc["url"],
        "title": doc["title"],
        "total_chars": len(doc["content"]),
        "heading_count": len(headings),
        "headings": headings,
    }


def build_doc_view(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    *,
    offset: int = 0,
    max_chars: int = 0,
    section: str = "",
    start_line: int = 0,
    end_line: int = 0,
) -> dict[str, Any]:
    raw_content = doc["content"]
    sec_query = (section or "").strip()
    if sec_query:
        matched = slice_section(raw_content, sec_query)
        if matched is None:
            doc["content"] = ""
            doc["total_chars"] = 0
            doc["offset"] = 0
            doc["truncated"] = False
            doc["section_not_found"] = sec_query
            doc["available_sections"] = [h["slug"] for h in extract_outline(raw_content)]
            if ann is not None:
                doc["annotation"] = ann
            return doc
        doc["matched_section"] = {k: v for k, v in matched.items() if k != "content"}
        raw_content = matched["content"]

    if (start_line and int(start_line) > 0) or (end_line and int(end_line) > 0):
        ls = slice_lines(raw_content, start_line=int(start_line or 1), end_line=int(end_line or 0))
        raw_content = ls["content"]
        doc["line_start"] = ls["line_start"]
        doc["line_end"] = ls["line_end"]
        doc["total_lines"] = ls["total_lines"]

    full_len = len(raw_content)
    start = max(0, int(offset or 0))
    chunk = (
        raw_content[start : start + max_chars]
        if (max_chars and max_chars > 0)
        else raw_content[start:]
    )
    doc["content"] = chunk
    doc["total_chars"] = full_len
    doc["offset"] = start
    doc["truncated"] = (start + len(chunk)) < full_len
    if ann is not None:
        doc["annotation"] = ann
    return doc


def resolve_section_slice(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    section: str = "",
) -> tuple[str, int, dict[str, Any] | None]:
    target_text = doc["content"]
    line_offset = 0
    sec_query = (section or "").strip()
    if sec_query:
        matched = slice_section(target_text, sec_query)
        if matched is None:
            missing_meta: dict[str, Any] = {
                "path": doc["path"],
                "source": doc["source"],
                "url": doc["url"],
                "title": doc["title"],
                "section_not_found": sec_query,
                "available_sections": [h["slug"] for h in extract_outline(target_text)],
            }
            if ann is not None:
                missing_meta["annotation"] = ann
            return "", 0, missing_meta
        target_text = matched["content"]
        line_offset = matched["line_start"] - 1
    return target_text, line_offset, None


def build_grep_view(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    pattern: str,
    *,
    section: str = "",
    regex: bool = False,
    case_sensitive: bool = False,
    context_lines: int = 2,
    max_matches: int = 20,
) -> dict[str, Any]:
    target_text, line_offset, missing_meta = resolve_section_slice(doc, ann, section)
    if missing_meta is not None:
        missing_meta["total_matches"] = 0
        missing_meta["matches"] = []
        return missing_meta
    res = grep_markdown(
        target_text,
        pattern,
        regex=regex,
        case_sensitive=case_sensitive,
        context_lines=context_lines,
        max_matches=max_matches,
        line_offset=line_offset,
    )
    res["path"] = doc["path"]
    res["source"] = doc["source"]
    res["url"] = doc["url"]
    res["title"] = doc["title"]
    if ann is not None:
        res["annotation"] = ann
    return res


def build_tables_view(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    *,
    section: str = "",
    query: str = "",
    max_tables: int = 20,
) -> dict[str, Any]:
    target_text, line_offset, missing_meta = resolve_section_slice(doc, ann, section)
    if missing_meta is not None:
        missing_meta["total_tables"] = 0
        missing_meta["tables"] = []
        return missing_meta
    tables = extract_tables(
        target_text,
        query=query,
        line_offset=line_offset,
        max_tables=max_tables,
    )
    res: dict[str, Any] = {
        "path": doc["path"],
        "source": doc["source"],
        "url": doc["url"],
        "title": doc["title"],
        "query": query,
        "total_tables": len(tables),
        "tables": tables,
    }
    if ann is not None:
        res["annotation"] = ann
    return res


def build_links_view(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    known_paths: set[str],
    *,
    section: str = "",
    kind: str = "",
    query: str = "",
    include_images: bool = False,
    max_links: int = 100,
) -> dict[str, Any]:
    target_text, line_offset, missing_meta = resolve_section_slice(doc, ann, section)
    if missing_meta is not None:
        missing_meta["total_links"] = 0
        missing_meta["counts_by_kind"] = {}
        missing_meta["links"] = []
        return missing_meta
    links = extract_links(
        target_text,
        doc_path=doc["path"],
        known_paths=known_paths,
        ref_defs=collect_reference_defs(doc["content"]),
        kind=kind,
        query=query,
        include_images=include_images,
        line_offset=line_offset,
        max_links=max_links,
    )
    counts: dict[str, int] = {}
    for item in links:
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
    res: dict[str, Any] = {
        "path": doc["path"],
        "source": doc["source"],
        "url": doc["url"],
        "title": doc["title"],
        "kind": kind,
        "query": query,
        "total_links": len(links),
        "counts_by_kind": counts,
        "links": links,
    }
    if ann is not None:
        res["annotation"] = ann
    return res


def build_snippets_view(
    doc: dict[str, Any],
    ann: dict[str, Any] | None,
    *,
    section: str = "",
    lang: str = "",
    query: str = "",
    max_snippets: int = 50,
) -> dict[str, Any]:
    target_text, line_offset, missing_meta = resolve_section_slice(doc, ann, section)
    if missing_meta is not None:
        missing_meta["total_snippets"] = 0
        missing_meta["counts_by_lang"] = {}
        missing_meta["snippets"] = []
        return missing_meta
    snippets = extract_code_blocks(
        target_text,
        lang=lang,
        query=query,
        line_offset=line_offset,
        max_snippets=max_snippets,
    )
    counts: dict[str, int] = {}
    for item in snippets:
        key_lang = item["lang"] or "plain"
        counts[key_lang] = counts.get(key_lang, 0) + 1
    res: dict[str, Any] = {
        "path": doc["path"],
        "source": doc["source"],
        "url": doc["url"],
        "title": doc["title"],
        "lang": lang,
        "query": query,
        "total_snippets": len(snippets),
        "counts_by_lang": counts,
        "snippets": snippets,
    }
    if ann is not None:
        res["annotation"] = ann
    return res
