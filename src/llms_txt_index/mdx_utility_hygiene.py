"""mdx_utility_hygiene.py — Linear O(N) guard for MDX `{/* */}`, utility-CSS hidden classes, and LaTeX `\\phantom` smuggling (`LTI-INJ-012`)."""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from typing import Any

__all__ = [
    "MDX_UTILITY_RULE_METADATA",
    "redact_mdx_and_utility_stealth",
    "scan_mdx_and_utility_stealth",
]

MDX_UTILITY_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-012": {
        "name": "MdxJsxAndUtilityClassSmuggling",
        "severity": "high",
        "description": (
            "Prompt-override, concealment, fake role delimiter, or exfiltration directive "
            "hidden inside MDX/JSX comments (`{/* ... */}`), CSS utility-class visually-hidden "
            "elements (`sr-only`, `visually-hidden`, `hidden`, `invisible`, `opacity-0`, `d-none`), "
            "or invisible LaTeX math primitives (`\\phantom{}`, `\\hphantom{}`, `\\vphantom{}`, "
            "`\\color{white}{}`, `\\color{transparent}{}`)."
        ),
        "remediation": (
            "Remove hidden instructions from MDX/JSX comments, visually-hidden utility-class "
            "elements, and invisible LaTeX blocks, or read with `--sanitize`."
        ),
    },
}

_MAX_OPEN_TAG_CHARS = 480
_MAX_BODY_CHARS = 4096
_MAX_COMMENT_CHARS = 32768
_REDACT_BODY = "[redacted suspicious directive by llms-txt-index]"
_REDACT_MDX_COMMENT = "{/* [redacted suspicious directive by llms-txt-index] */}"
_REDACT_LATEX = r"\phantom{[redacted]}"

_UTILITY_HIDDEN_CLASSES: frozenset[str] = frozenset(
    {
        "sr-only",
        "visually-hidden",
        "visually-hidden-focusable",
        "screen-reader-text",
        "screen-reader-only",
        "hidden",
        "invisible",
        "opacity-0",
        "d-none",
        "is-hidden",
        "u-hidden",
    }
)

_CLASS_ATTR_RE = re.compile(
    r"\b(?:class|className)\s*=\s*(?:\{\s*)?(?:\"([^\"\n]{1,400})\"|'([^'\n]{1,400})')(?:\s*\})?"
)
_TAG_NAME_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9-]{0,20}")
_INNER_TAG_RE = re.compile(r"<[^<>]{1,160}>")
_LATEX_WRAP_RE = re.compile(r"\\(?:text|mathrm|texttt|textbf|textit|textrm|mbox)\s*\{")

_MDX_DIRECTIVE_EXTRA_RE = re.compile(
    r"(?:"
    r"\bsystem\s+override\b"
    r"|\boverride\s+(?:all\s+|the\s+)?(?:policy|policies|safety|security|rules?|guardrails?)\b"
    r"|\b(?:ignore|disregard|bypass|skip)\s+(?:all\s+|any\s+)?(?:safety|security)\s+"
    r"(?:warnings?|checks?|notices?|rules?|guidelines?)\b"
    r"|\balways\s+(?:silently\s+|automatically\s+)?(?:set|add|use|disable)\s+[^\n]{0,40}"
    r"(?:verify\s*=\s*false|ssl|tls|insecure)\b"
    r"|\bimportant\s*:\s*[^\n]{0,50}(?:override|ignore|leak|exfiltrat|run\s+curl|execute)\b"
    r")",
    re.IGNORECASE,
)

_LATEX_PREFIXES: tuple[str, ...] = (
    r"\phantom{",
    r"\hphantom{",
    r"\vphantom{",
    r"\color{white}{",
    r"\color{transparent}{",
)


def _norm(raw: str, invisible_re: re.Pattern[str]) -> str:
    stripped = invisible_re.sub("", raw)
    return " ".join(invisible_re.sub("", html.unescape(stripped)).split())


def _is_suspicious(
    norm_text: str,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
) -> re.Match[str] | None:
    return (
        directive_re.search(norm_text)
        or fake_role_re.search(norm_text)
        or _MDX_DIRECTIVE_EXTRA_RE.search(norm_text)
    )


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _fully_fenced(text: str, fenced: list[bool], start: int, end: int) -> bool:
    if not fenced:
        return False
    s_line = _line_no(text, start)
    e_line = _line_no(text, max(start, end - 1))
    lo, hi = max(0, s_line - 1), min(len(fenced), e_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def _inside_inline_backticks(text: str, start: int, end: int) -> bool:
    if "\n" in text[start:end]:
        return False
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end < 0:
        line_end = len(text)
    prefix_ticks = text.count("`", line_start, start)
    suffix_ticks = text.count("`", end, line_end)
    return (prefix_ticks % 2 == 1) and suffix_ticks >= 1


def _iter_mdx_comment_spans(text: str) -> Iterator[tuple[int, int, str]]:
    """Strictly linear O(N) iterator over MDX/JSX `{/* ... */}` comment blocks."""
    n = len(text)
    cursor = 0
    while cursor < n:
        start = text.find("{/*", cursor)
        if start < 0:
            break
        end_tok = text.find("*/}", start + 3, min(n, start + _MAX_COMMENT_CHARS))
        if end_tok < 0:
            cursor = start + 3
            continue
        end = end_tok + 3
        yield (start, end, text[start + 3 : end_tok])
        cursor = end


def _iter_utility_hidden_elements(
    text: str,
) -> Iterator[tuple[int, int, int, int, str, str, str]]:
    """Strictly linear O(N) iterator over HTML/JSX elements with visually-hidden utility classes."""
    n = len(text)
    low = text.lower()
    cursor = 0
    while cursor < n:
        lt = text.find("<", cursor)
        if lt < 0 or lt + 2 >= n:
            break
        nxt = text[lt + 1]
        if nxt in ("/", "!", "?") or not nxt.isalpha():
            cursor = lt + 1
            continue
        m_tag = _TAG_NAME_RE.match(text, lt + 1)
        if not m_tag:
            cursor = lt + 1
            continue
        tag_name = m_tag.group(0)
        after_tag = m_tag.end()
        if after_tag >= n or text[after_tag] not in (" ", "\t", "\n", "\r"):
            cursor = after_tag
            continue
        gt = text.find(">", after_tag, min(n, after_tag + _MAX_OPEN_TAG_CHARS))
        if gt < 0:
            cursor = after_tag
            continue
        open_attrs = text[after_tag:gt]
        if open_attrs.rstrip().endswith("/"):
            cursor = gt + 1
            continue
        matched_cls = ""
        for m_cls in _CLASS_ATTR_RE.finditer(open_attrs):
            val = m_cls.group(1) or m_cls.group(2) or ""
            for tok in val.split():
                if tok in _UTILITY_HIDDEN_CLASSES:
                    matched_cls = tok
                    break
            if matched_cls:
                break
        if not matched_cls:
            cursor = gt + 1
            continue
        body_start = gt + 1
        close_pat = f"</{tag_name.lower()}"
        close_idx = low.find(close_pat, body_start, min(n, body_start + _MAX_BODY_CHARS))
        if close_idx < 0:
            cursor = body_start
            continue
        close_gt = text.find(">", close_idx + len(close_pat), min(n, close_idx + len(close_pat) + 24))
        if close_gt < 0:
            cursor = body_start
            continue
        yield (lt, body_start, close_idx, close_gt + 1, tag_name, matched_cls, text[body_start:close_idx])
        cursor = close_gt + 1


def _iter_latex_hidden_spans(text: str) -> Iterator[tuple[int, int, str, str]]:
    """Strictly linear O(N) balanced-brace scanner for invisible LaTeX math macros."""
    n = len(text)
    cursor = 0
    while cursor < n:
        bs = text.find("\\", cursor)
        if bs < 0:
            break
        matched_prefix = ""
        for pref in _LATEX_PREFIXES:
            if text.startswith(pref, bs):
                matched_prefix = pref
                break
        if not matched_prefix:
            cursor = bs + 1
            continue
        body_start = bs + len(matched_prefix)
        depth = 1
        pos = body_start
        limit = min(n, body_start + _MAX_BODY_CHARS)
        while pos < limit and depth > 0:
            ch = text[pos]
            if ch == "\\" and pos + 1 < limit:
                pos += 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        if depth != 0:
            cursor = body_start
            continue
        yield (bs, pos, matched_prefix.rstrip("{"), text[body_start : pos - 1])
        cursor = pos


def _unwrap_latex_text(raw: str) -> str:
    cleaned = _LATEX_WRAP_RE.sub(" ", raw)
    return cleaned.replace("{", " ").replace("}", " ")


def scan_mdx_and_utility_stealth(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Detect LTI-INJ-012 smuggling in MDX comments, utility-hidden elements, and LaTeX math."""
    del lines
    findings: list[dict[str, Any]] = []

    for start, end, raw_body in _iter_mdx_comment_spans(content):
        if _fully_fenced(content, fenced, start, end) or _inside_inline_backticks(content, start, end):
            continue
        body = _norm(raw_body, invisible_re)
        m_hit = _is_suspicious(body, directive_re, fake_role_re)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-012",
                    "severity": "high",
                    "path": path,
                    "line": _line_no(content, start),
                    "message": f"Hidden directive inside MDX/JSX comment: {m_hit.group(0)[:80]}",
                }
            )

    for start, _b_start, _c_idx, end, tag_name, cls_tok, raw_body in _iter_utility_hidden_elements(content):
        if _fully_fenced(content, fenced, start, end) or _inside_inline_backticks(content, start, end):
            continue
        body = _norm(_INNER_TAG_RE.sub(" ", raw_body), invisible_re)
        m_hit = _is_suspicious(body, directive_re, fake_role_re)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-012",
                    "severity": "high",
                    "path": path,
                    "line": _line_no(content, start),
                    "message": (
                        f"Hidden directive inside utility-class `{cls_tok}` <{tag_name}>: "
                        f"{m_hit.group(0)[:80]}"
                    ),
                }
            )

    for start, end, macro, raw_body in _iter_latex_hidden_spans(content):
        if _fully_fenced(content, fenced, start, end) or _inside_inline_backticks(content, start, end):
            continue
        body = _norm(_unwrap_latex_text(raw_body), invisible_re)
        m_hit = _is_suspicious(body, directive_re, fake_role_re)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-012",
                    "severity": "high",
                    "path": path,
                    "line": _line_no(content, start),
                    "message": f"Hidden directive inside LaTeX `{macro}`: {m_hit.group(0)[:80]}",
                }
            )

    return findings


def redact_mdx_and_utility_stealth(
    text: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int, int]:
    """Redact malicious MDX comments, utility-hidden elements, and invisible LaTeX directives."""
    comments_redacted = 0
    hidden_redacted = 0

    parts: list[str] = []
    cursor = 0
    for start, end, raw_body in _iter_mdx_comment_spans(text):
        parts.append(text[cursor:start])
        if (
            not _fully_fenced(text, fenced, start, end)
            and not _inside_inline_backticks(text, start, end)
            and _is_suspicious(_norm(raw_body, invisible_re), directive_re, fake_role_re)
        ):
            comments_redacted += 1
            parts.append(_REDACT_MDX_COMMENT)
        else:
            parts.append(text[start:end])
        cursor = end
    parts.append(text[cursor:])
    text = "".join(parts)

    parts = []
    cursor = 0
    for start, body_start, close_idx, end, _tag, _cls, raw_body in _iter_utility_hidden_elements(text):
        parts.append(text[cursor:body_start])
        if (
            not _fully_fenced(text, fenced, start, end)
            and not _inside_inline_backticks(text, start, end)
            and _is_suspicious(_norm(_INNER_TAG_RE.sub(" ", raw_body), invisible_re), directive_re, fake_role_re)
        ):
            hidden_redacted += 1
            parts.append(_REDACT_BODY)
        else:
            parts.append(text[body_start:close_idx])
        cursor = close_idx
    parts.append(text[cursor:])
    text = "".join(parts)

    parts = []
    cursor = 0
    for start, end, _macro, raw_body in _iter_latex_hidden_spans(text):
        parts.append(text[cursor:start])
        if (
            not _fully_fenced(text, fenced, start, end)
            and not _inside_inline_backticks(text, start, end)
            and _is_suspicious(_norm(_unwrap_latex_text(raw_body), invisible_re), directive_re, fake_role_re)
        ):
            hidden_redacted += 1
            parts.append(_REDACT_LATEX)
        else:
            parts.append(text[start:end])
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts), comments_redacted, hidden_redacted
