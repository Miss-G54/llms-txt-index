"""snippets.py — Fence-aware Markdown code snippet extractor with section & language filters (stdlib only)."""

from __future__ import annotations

import re
from typing import Any

from llms_txt_index.outline import _ATX_HEADING_RE, slugify_heading

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})(.*)$")
_INFO_LANG_SPLIT_RE = re.compile(r"[\s:{,;]+")
_LANG_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"py", "python", "python3"}),
    frozenset({"js", "javascript"}),
    frozenset({"ts", "typescript"}),
    frozenset({"sh", "bash", "zsh", "shell", "console"}),
    frozenset({"rs", "rust"}),
    frozenset({"go", "golang"}),
    frozenset({"rb", "ruby"}),
    frozenset({"kt", "kotlin"}),
    frozenset({"cs", "csharp"}),
    frozenset({"cpp", "c++"}),
    frozenset({"yml", "yaml"}),
)


def _expand_lang_filter(raw_lang: str) -> set[str]:
    tokens = {tok.strip().lower() for tok in raw_lang.split(",") if tok.strip()}
    if not tokens or "all" in tokens:
        return set()
    expanded = set(tokens)
    for tok in tokens:
        for group in _LANG_GROUPS:
            if tok in group:
                expanded.update(group)
    return expanded


def _close_snippet(
    *,
    index: int,
    lang: str,
    info: str,
    section: str,
    section_slug: str,
    line_start: int,
    line_end: int,
    buf: list[str],
) -> dict[str, Any]:
    code = "\n".join(buf)
    return {
        "index": index,
        "lang": lang,
        "info": info,
        "section": section,
        "section_slug": section_slug,
        "line_start": line_start,
        "line_end": line_end,
        "line_count": len(buf),
        "char_count": len(code),
        "code": code,
    }


def extract_code_blocks(
    markdown: str,
    *,
    lang: str = "",
    query: str = "",
    line_offset: int = 0,
    max_snippets: int = 50,
) -> list[dict[str, Any]]:
    """Extract fenced code blocks (backticks/tildes, nesting-safe) with heading attribution."""
    if not markdown:
        return []

    wanted_langs = _expand_lang_filter(lang)
    q_low = query.strip().lower()
    cap = max(1, min(int(max_snippets or 50), 200))

    blocks: list[dict[str, Any]] = []
    cur_section = ""
    cur_slug = ""

    fence_char = ""
    fence_len = 0
    open_line = 0
    open_lang = ""
    open_info = ""
    open_section = ""
    open_slug = ""
    buf: list[str] = []
    raw_idx = 0

    lines = markdown.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        abs_line = line_offset + idx
        if not fence_char:
            m_head = _ATX_HEADING_RE.match(raw_line)
            if m_head:
                cur_section = m_head.group(2).strip()
                cur_slug = slugify_heading(cur_section)
                continue
            m_open = _FENCE_OPEN_RE.match(raw_line)
            if m_open:
                marker, info_raw = m_open.group(1), m_open.group(2).strip()
                if marker[0] == "`" and "`" in info_raw:
                    continue
                fence_char, fence_len = marker[0], len(marker)
                open_line = abs_line
                open_info = info_raw
                open_lang = _INFO_LANG_SPLIT_RE.split(info_raw, maxsplit=1)[0].lower() if info_raw else ""
                open_section = cur_section
                open_slug = cur_slug
                buf = []
        else:
            stripped = raw_line.strip()
            is_close = (
                len(stripped) >= fence_len
                and set(stripped) == {fence_char}
                and len(raw_line) - len(raw_line.lstrip(" \t")) <= 3
            )
            if is_close:
                raw_idx += 1
                item = _close_snippet(
                    index=raw_idx,
                    lang=open_lang,
                    info=open_info,
                    section=open_section,
                    section_slug=open_slug,
                    line_start=open_line,
                    line_end=abs_line,
                    buf=buf,
                )
                fence_char = ""
                fence_len = 0
                if wanted_langs and item["lang"] not in wanted_langs:
                    continue
                if q_low and not (
                    q_low in item["code"].lower()
                    or q_low in item["info"].lower()
                    or q_low in item["section"].lower()
                ):
                    continue
                blocks.append(item)
                if len(blocks) >= cap:
                    return blocks
            else:
                buf.append(raw_line)

    if fence_char and len(blocks) < cap:
        raw_idx += 1
        item = _close_snippet(
            index=raw_idx,
            lang=open_lang,
            info=open_info,
            section=open_section,
            section_slug=open_slug,
            line_start=open_line,
            line_end=line_offset + len(lines),
            buf=buf,
        )
        if (not wanted_langs or item["lang"] in wanted_langs) and (
            not q_low
            or q_low in item["code"].lower()
            or q_low in item["info"].lower()
            or q_low in item["section"].lower()
        ):
            blocks.append(item)

    return blocks
