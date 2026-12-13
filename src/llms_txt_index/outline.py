"""outline.py — Fence-aware Markdown heading outline and targeted section slicer (stdlib only)."""

from __future__ import annotations

import re
from typing import Any

_ATX_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$")
_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_SLUG_STRIP_RE = re.compile(r"[^\w\s-]", re.UNICODE)
_SLUG_SEP_RE = re.compile(r"[\s_-]+")


def slugify_heading(title: str) -> str:
    """Produce a GitHub-style lowercase ASCII/Unicode heading slug."""
    cleaned = _SLUG_STRIP_RE.sub("", title.strip().lower())
    return _SLUG_SEP_RE.sub("-", cleaned).strip("-") or "section"


def extract_outline(markdown: str) -> list[dict[str, Any]]:
    """Return a fence-aware list of ATX headings with line ranges and character offsets."""
    if not markdown:
        return []

    lines = markdown.splitlines(keepends=True)
    headings: list[dict[str, Any]] = []
    slug_counts: dict[str, int] = {}

    fence_char = ""
    fence_len = 0
    char_pos = 0

    for line_idx, raw_line in enumerate(lines, start=1):
        line_no_nl = raw_line.rstrip("\r\n")
        m_fence = _FENCE_RE.match(line_no_nl)
        if m_fence:
            marker = m_fence.group(1)
            ch, length = marker[0], len(marker)
            rest = line_no_nl[m_fence.end() :]
            if not fence_char:
                if ch == "`" and "`" in rest:
                    m_fence = None
                else:
                    fence_char, fence_len = ch, length
            elif ch == fence_char and length >= fence_len and not rest.strip():
                fence_char, fence_len = "", 0
            if m_fence is not None:
                char_pos += len(raw_line)
                continue

        if not fence_char:
            m_head = _ATX_HEADING_RE.match(line_no_nl)
            if m_head:
                level = len(m_head.group(1))
                title = m_head.group(2).strip()
                base_slug = slugify_heading(title)
                count = slug_counts.get(base_slug, 0)
                slug_counts[base_slug] = count + 1
                slug = base_slug if count == 0 else f"{base_slug}-{count}"
                headings.append(
                    {
                        "level": level,
                        "title": title,
                        "slug": slug,
                        "line_start": line_idx,
                        "line_end": len(lines),
                        "char_offset": char_pos,
                        "char_length": 0,
                    }
                )
        char_pos += len(raw_line)

    total_chars = len(markdown)
    total_lines = len(lines)
    for idx, h in enumerate(headings):
        end_line = total_lines
        end_offset = total_chars
        for nxt in headings[idx + 1 :]:
            if nxt["level"] <= h["level"]:
                end_line = nxt["line_start"] - 1
                end_offset = nxt["char_offset"]
                break
        h["line_end"] = end_line
        h["char_length"] = max(0, end_offset - h["char_offset"])

    return headings


def slice_section(markdown: str, section_query: str) -> dict[str, Any] | None:
    """Find a heading by slug, exact title, or case-insensitive substring and return its full section."""
    query = (section_query or "").strip()
    if not query or not markdown:
        return None

    headings = extract_outline(markdown)
    if not headings:
        return None

    q_lower = query.lower()
    q_slug = slugify_heading(query)

    matched: dict[str, Any] | None = None
    # 1. Exact slug match
    for h in headings:
        if h["slug"] == q_lower or h["slug"] == q_slug:
            matched = h
            break
    # 2. Exact case-insensitive title match
    if matched is None:
        for h in headings:
            if h["title"].lower() == q_lower:
                matched = h
                break
    # 3. Case-insensitive substring match in title or slug
    if matched is None:
        for h in headings:
            if q_lower in h["title"].lower() or q_lower in h["slug"]:
                matched = h
                break

    if matched is None:
        return None

    start = matched["char_offset"]
    end = start + matched["char_length"]
    return {
        "level": matched["level"],
        "title": matched["title"],
        "slug": matched["slug"],
        "line_start": matched["line_start"],
        "line_end": matched["line_end"],
        "char_offset": start,
        "char_length": matched["char_length"],
        "content": markdown[start:end].rstrip("\n"),
    }


def slice_lines(text: str, *, start_line: int = 1, end_line: int = 0) -> dict[str, Any]:
    """Slice 1-indexed inclusive line range [start_line, end_line] from text."""
    if not text:
        return {"line_start": 1, "line_end": 0, "total_lines": 0, "content": ""}
    lines = text.splitlines()
    total = len(lines)
    start = max(1, int(start_line or 1))
    end = total if not end_line or int(end_line) <= 0 else min(total, int(end_line))
    if start > total or end < start:
        return {"line_start": start, "line_end": end, "total_lines": total, "content": ""}
    sliced = "\n".join(lines[start - 1 : end])
    return {"line_start": start, "line_end": end, "total_lines": total, "content": sliced}


def _has_unsafe_nested_quantifier(pat: str) -> bool:
    """Detect ReDoS triggers: nested quantifiers, quantified alternations/backrefs, wildcard chains."""
    # Each group frame stores [has_inner_quantifier_or_opt, has_alternation, has_backref].
    stack: list[list[bool]] = []
    in_class = False
    class_first = False
    unbounded_dot_wildcards = 0
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "\\" and i + 1 < n:
            nxt = pat[i + 1]
            if not in_class and nxt.isdigit() and nxt != "0":
                j = i + 2
                while j < n and pat[j].isdigit():
                    j += 1
                if j < n and pat[j] in "*+{?":
                    return True
                if stack:
                    stack[-1][2] = True
                i = j
                continue
            i += 2
            class_first = False
            continue
        if ch == "[" and not in_class:
            in_class = True
            class_first = True
            i += 1
            if i < n and pat[i] == "^":
                i += 1
            continue
        if ch == "]" and in_class:
            if class_first:
                class_first = False
                i += 1
                continue
            in_class = False
            i += 1
            continue
        if in_class:
            class_first = False
            i += 1
            continue
        if ch == "(":
            stack.append([False, False, False])
            i += 1
            # Skip group extension prefix `(?...` so `?` is not misread as an inner quantifier.
            if i < n and pat[i] == "?":
                i += 1
                if i < n and pat[i] == "P":
                    i += 1
                    if i < n and pat[i] == "<":
                        end_name = pat.find(">", i + 1)
                        i = end_name + 1 if end_name != -1 else n
                elif i < n and pat[i] == "<" and i + 1 < n and pat[i + 1] in "=!":
                    i += 2
                elif i < n and pat[i] in ":!=#":
                    i += 1
                else:
                    # Inline flags like `(?i:...)` or `(?im)`
                    while i < n and pat[i] in "aiLmsux-":
                        i += 1
                    if i < n and pat[i] == ":":
                        i += 1
            continue
        if ch == ")":
            frame = stack.pop() if stack else [False, False, False]
            inner_q, has_alt, has_backref = frame
            outer_q = i + 1 < n and pat[i + 1] in "*+{"
            if outer_q and (inner_q or has_alt or has_backref):
                return True
            if stack:
                if inner_q or outer_q or (i + 1 < n and pat[i + 1] == "?"):
                    stack[-1][0] = True
                if has_backref:
                    stack[-1][2] = True
            i += 1
            continue
        if ch == "|":
            if stack:
                stack[-1][1] = True
            i += 1
            continue
        if ch == "." and i + 1 < n and pat[i + 1] in "*+":
            unbounded_dot_wildcards += 1
            if unbounded_dot_wildcards >= 3:
                return True
            if stack:
                stack[-1][0] = True
            i += 2
            continue
        if ch in "*+{":
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        if ch == "?":
            # Non-greedy modifier right after `*`/`+`/`}`/`?` already flagged above;
            # standalone `?` optional quantifier inside a quantified group is also exponential.
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        i += 1
    return False


def grep_markdown(
    text: str,
    pattern: str,
    *,
    regex: bool = False,
    case_sensitive: bool = False,
    context_lines: int = 2,
    max_matches: int = 20,
    line_offset: int = 0,
) -> dict[str, Any]:
    """Search text lines by substring or bounded regex and return matches with context."""
    pat = str(pattern or "")
    if not pat:
        raise ValueError("Search pattern must not be empty")
    if len(pat) > 200:
        raise ValueError("Search pattern exceeds 200-character safety cap")

    ctx = max(0, min(int(context_lines if context_lines is not None else 2), 5))
    cap = max(1, min(int(max_matches or 20), 50))
    lines = text.splitlines() if text else []

    compiled = None
    if regex:
        if _has_unsafe_nested_quantifier(pat):
            raise ValueError("Potentially unsafe nested-quantifier regex pattern")
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            compiled = re.compile(pat, flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern: {exc}") from exc
    needle = pat if case_sensitive else pat.lower()

    matched_indices: list[int] = []
    for idx, line in enumerate(lines):
        hit = bool(compiled.search(line)) if compiled is not None else (needle in (line if case_sensitive else line.lower()))
        if hit:
            matched_indices.append(idx)

    truncated = len(matched_indices) > cap
    matches: list[dict[str, Any]] = []
    for idx in matched_indices[:cap]:
        c_start = max(0, idx - ctx)
        c_end = min(len(lines) - 1, idx + ctx)
        context = [
            {"line": c_idx + 1 + line_offset, "text": lines[c_idx]}
            for c_idx in range(c_start, c_end + 1)
        ]
        matches.append(
            {
                "line": idx + 1 + line_offset,
                "text": lines[idx],
                "context": context,
            }
        )

    return {
        "pattern": pat,
        "regex": bool(regex),
        "case_sensitive": bool(case_sensitive),
        "total_matches": len(matched_indices),
        "truncated": truncated,
        "matches": matches,
    }
