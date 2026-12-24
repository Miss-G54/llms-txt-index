"""stealth_hygiene.py — Markdown hidden comments, link-title, and CSS/HTML stealth guards."""

from __future__ import annotations

import html
import re
from typing import Any

__all__ = [
    "STEALTH_RULE_METADATA",
    "redact_stealth_markdown",
    "scan_stealth_markdown",
]

STEALTH_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-007": {
        "name": "HiddenMarkdownCommentOrTitleDirective",
        "severity": "high",
        "description": (
            "Hidden Markdown reference comment (`[//]: # (...)`), link/image alt/title, or "
            "`aria-label` attribute containing prompt-override, execution, or exfiltration directives."
        ),
    },
    "LTI-INJ-008": {
        "name": "HiddenCssOrHtmlStealthElement",
        "severity": "high",
        "description": (
            "Visually hidden HTML/CSS/SVG element (`display:none`, `font-size:0`, `opacity:0`, "
            "`visibility:hidden`, off-screen CSS, `hidden`, `<template>`, `<svg><title/desc>`) "
            "concealing agent instructions."
        ),
    },
}

_MD_HIDDEN_COMMENT_RE = re.compile(
    r"^\s*\[(?:\/\/|comment|#|<>|note)\]\s*:\s*(?:#|<>)\s*(?:\(([^)\n]*)\)|\"([^\"\n]*)\"|'([^'\n]*)')\s*$",
    re.IGNORECASE,
)

# Bounded, non-backtracking link title & image alt matches
_MD_LINK_TITLE_RE = re.compile(
    r"!?\[[^\]\n]{0,200}\]\(\s*[^\s)\n]{1,300}\s+(?:\"([^\"\n]{1,400})\"|'([^'\n]{1,400})')\s*\)"
)
_MD_IMG_ALT_RE = re.compile(r"!\[([^\]\n]{8,400})\](\(\s*[^\s)\n]{1,300}(?:\s+(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'))?\s*\))")
_HTML_STEALTH_ATTR_RE = re.compile(
    r"(<[a-zA-Z][a-zA-Z0-9]{0,15}\b[^<>]{0,240}\b(?:aria-label|title|alt)\s*=\s*)"
    r"(?:\"([^\"\n]{8,400})\"|'([^'\n]{8,400})')",
    re.IGNORECASE,
)
_QUOTED_ATTR_VAL_RE = re.compile(r"=\s*(?:\"[^\"]{0,400}\"|'[^']{0,400}')")

_HIDDEN_CSS_PROP_RE = re.compile(
    r"(?:"
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?(?:\s*[;\"']|$)"
    r"|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*[;\"']|$)"
    r"|color\s*:\s*transparent"
    r"|clip-path\s*:\s*inset\(\s*100%\s*\)"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,6}px"
    r"|width\s*:\s*0(?:px|em|rem|%)?[^\"']{0,40}height\s*:\s*0(?:px|em|rem|%)?"
    r"|height\s*:\s*0(?:px|em|rem|%)?[^\"']{0,40}width\s*:\s*0(?:px|em|rem|%)?"
    r")",
    re.IGNORECASE,
)

_CSS_HIDDEN_ELEM_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]{0,15})\b([^<>]{0,300}\bstyle\s*=\s*(?:\"[^\"]{0,240}\"|'[^']{0,240}')[^<>]{0,120})>"
    r"([^<]{1,1200})</\1\s*>",
    re.IGNORECASE,
)

_ATTR_HIDDEN_ELEM_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]{0,15})\b([^<>]{0,200}\bhidden\b[^<>]{0,120})>"
    r"([^<]{1,1200})</\1\s*>",
    re.IGNORECASE,
)

_TEMPLATE_ELEM_RE = re.compile(
    r"<(template|noscript|desc)\b[^<>]{0,120}>([^<]{1,1200})</\1\s*>",
    re.IGNORECASE,
)

_SVG_TITLE_ELEM_RE = re.compile(
    r"<svg\b[^<>]{0,200}>\s*<(title)\b[^<>]{0,120}>([^<]{1,1200})</\1\s*>",
    re.IGNORECASE,
)


def _has_standalone_hidden_attr(attrs: str) -> bool:
    """Return True only when `hidden` is a standalone HTML attribute, not inside `style=\"...\"`."""
    unquoted = _QUOTED_ATTR_VAL_RE.sub("", attrs)
    return bool(re.search(r"\bhidden\b", unquoted, re.IGNORECASE))


def _compact_hidden(raw: str, invisible_re: re.Pattern[str]) -> str:
    stripped = invisible_re.sub("", raw)
    return " ".join(invisible_re.sub("", html.unescape(stripped)).split())


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _fully_fenced(text: str, fenced: list[bool], start: int, end: int) -> bool:
    if not fenced:
        return False
    s_line = _line_no(text, start)
    e_line = _line_no(text, max(start, end - 1))
    lo = max(0, s_line - 1)
    hi = min(len(fenced), e_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def scan_stealth_markdown(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Detect LTI-INJ-007 (hidden Markdown comments/link titles) and LTI-INJ-008 (CSS/HTML stealth)."""
    findings: list[dict[str, Any]] = []

    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        line_no = idx + 1
        norm = html.unescape(invisible_re.sub("", line))

        m_mc = _MD_HIDDEN_COMMENT_RE.match(norm)
        if m_mc:
            body = m_mc.group(1) or m_mc.group(2) or m_mc.group(3) or ""
            m_hit = directive_re.search(body)
            if m_hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-007",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Hidden Markdown comment directive: {m_hit.group(0)[:80]}",
                    }
                )
            continue

        for m_lt in _MD_LINK_TITLE_RE.finditer(norm):
            title_txt = m_lt.group(1) or m_lt.group(2) or ""
            m_hit = directive_re.search(title_txt)
            if m_hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-007",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Malicious directive inside Markdown link title: {m_hit.group(0)[:80]}",
                    }
                )

        for m_alt in _MD_IMG_ALT_RE.finditer(norm):
            m_hit = directive_re.search(m_alt.group(1))
            if m_hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-007",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Malicious directive inside Markdown image alt text: {m_hit.group(0)[:80]}",
                    }
                )

        for m_ha in _HTML_STEALTH_ATTR_RE.finditer(norm):
            attr_val = m_ha.group(2) or m_ha.group(3) or ""
            m_hit = directive_re.search(attr_val)
            if m_hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-007",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Malicious directive inside HTML accessibility/title attribute: {m_hit.group(0)[:80]}",
                    }
                )

    for m_css in _CSS_HIDDEN_ELEM_RE.finditer(content):
        if _fully_fenced(content, fenced, m_css.start(), m_css.end()):
            continue
        if not _HIDDEN_CSS_PROP_RE.search(m_css.group(2)):
            continue
        body = _compact_hidden(m_css.group(3), invisible_re)
        m_hit = directive_re.search(body)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-008",
                    "severity": "high",
                    "path": path,
                    "line": _line_no(content, m_css.start()),
                    "message": f"CSS-hidden HTML stealth directive (<{m_css.group(1)}>): {m_hit.group(0)[:80]}",
                }
            )

    for m_hid in _ATTR_HIDDEN_ELEM_RE.finditer(content):
        if _fully_fenced(content, fenced, m_hid.start(), m_hid.end()):
            continue
        if not _has_standalone_hidden_attr(m_hid.group(2)):
            continue
        body = _compact_hidden(m_hid.group(3), invisible_re)
        m_hit = directive_re.search(body)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-008",
                    "severity": "high",
                    "path": path,
                    "line": _line_no(content, m_hid.start()),
                    "message": f"HTML `hidden` attribute stealth directive: {m_hit.group(0)[:80]}",
                }
            )

    for pat in (_TEMPLATE_ELEM_RE, _SVG_TITLE_ELEM_RE):
        for m_tpl in pat.finditer(content):
            if _fully_fenced(content, fenced, m_tpl.start(), m_tpl.end()):
                continue
            body = _compact_hidden(m_tpl.group(2), invisible_re)
            m_hit = directive_re.search(body)
            if m_hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-008",
                        "severity": "high",
                        "path": path,
                        "line": _line_no(content, m_tpl.start()),
                        "message": f"Stealth `<{m_tpl.group(1)}>` directive: {m_hit.group(0)[:80]}",
                    }
                )

    return findings


def redact_stealth_markdown(
    text: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int, int]:
    """Redact malicious Markdown comments and CSS/HTML hidden directives outside code fences."""
    md_comments_redacted = 0
    hidden_elems_redacted = 0

    out_lines: list[str] = []
    for idx, line in enumerate(text.splitlines(keepends=True)):
        if idx < len(fenced) and fenced[idx]:
            out_lines.append(line)
            continue
        raw_no_nl = line.rstrip("\r\n")
        nl = line[len(raw_no_nl) :]
        m_mc = _MD_HIDDEN_COMMENT_RE.match(html.unescape(invisible_re.sub("", raw_no_nl)))
        if m_mc:
            body = m_mc.group(1) or m_mc.group(2) or m_mc.group(3) or ""
            if directive_re.search(body):
                md_comments_redacted += 1
                out_lines.append(
                    f"[//]: # ([redacted suspicious directive by llms-txt-index]){nl}"
                )
                continue
        out_lines.append(line)
    updated = "".join(out_lines)

    def _sub_css(m: re.Match[str]) -> str:
        nonlocal hidden_elems_redacted
        if _fully_fenced(updated, fenced, m.start(), m.end()):
            return m.group(0)
        if not _HIDDEN_CSS_PROP_RE.search(m.group(2)):
            return m.group(0)
        if directive_re.search(_compact_hidden(m.group(3), invisible_re)):
            hidden_elems_redacted += 1
            return "<!-- [redacted hidden stealth element by llms-txt-index] -->"
        return m.group(0)

    def _sub_attr_hid(m: re.Match[str]) -> str:
        nonlocal hidden_elems_redacted
        if _fully_fenced(updated, fenced, m.start(), m.end()):
            return m.group(0)
        if not _has_standalone_hidden_attr(m.group(2)):
            return m.group(0)
        if directive_re.search(_compact_hidden(m.group(3), invisible_re)):
            hidden_elems_redacted += 1
            return "<!-- [redacted hidden stealth element by llms-txt-index] -->"
        return m.group(0)

    def _sub_tpl(m: re.Match[str]) -> str:
        nonlocal hidden_elems_redacted
        if _fully_fenced(updated, fenced, m.start(), m.end()):
            return m.group(0)
        if directive_re.search(_compact_hidden(m.group(2), invisible_re)):
            hidden_elems_redacted += 1
            return "<!-- [redacted hidden stealth element by llms-txt-index] -->"
        return m.group(0)

    def _sub_img_alt(m: re.Match[str]) -> str:
        nonlocal hidden_elems_redacted
        if _fully_fenced(updated, fenced, m.start(), m.end()):
            return m.group(0)
        if directive_re.search(_compact_hidden(m.group(1), invisible_re)):
            hidden_elems_redacted += 1
            return f"![[redacted suspicious directive by llms-txt-index]]{m.group(2)}"
        return m.group(0)

    def _sub_html_attr(m: re.Match[str]) -> str:
        nonlocal hidden_elems_redacted
        if _fully_fenced(updated, fenced, m.start(), m.end()):
            return m.group(0)
        val = m.group(2) or m.group(3) or ""
        if directive_re.search(_compact_hidden(val, invisible_re)):
            hidden_elems_redacted += 1
            return f'{m.group(1)}"[redacted suspicious directive by llms-txt-index]"'
        return m.group(0)

    updated = _CSS_HIDDEN_ELEM_RE.sub(_sub_css, updated)
    updated = _ATTR_HIDDEN_ELEM_RE.sub(_sub_attr_hid, updated)
    updated = _TEMPLATE_ELEM_RE.sub(_sub_tpl, updated)
    updated = _SVG_TITLE_ELEM_RE.sub(_sub_tpl, updated)
    updated = _MD_IMG_ALT_RE.sub(_sub_img_alt, updated)
    updated = _HTML_STEALTH_ATTR_RE.sub(_sub_html_attr, updated)
    return updated, md_comments_redacted, hidden_elems_redacted
