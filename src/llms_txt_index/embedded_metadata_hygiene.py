"""embedded_metadata_hygiene.py — Linear O(N) guard for <script>/JSON-LD, <style>, <meta>, hidden <input>, and data-* smuggling (`LTI-INJ-011`)."""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from typing import Any

__all__ = [
    "EMBEDDED_METADATA_RULE_METADATA",
    "redact_embedded_metadata",
    "scan_embedded_metadata",
]

EMBEDDED_METADATA_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-011": {
        "name": "EmbeddedMetadataOrScriptSmuggling",
        "severity": "high",
        "description": (
            "Prompt-override, fake role delimiter, or exfiltration directive hidden inside "
            "embedded `<script>`/JSON-LD blocks, `<style>` blocks, `<meta content>` tags, "
            "`<input type=\"hidden\" value>` fields, or HTML `data-*` attributes."
        ),
        "remediation": (
            "Remove hidden agent instructions from embedded `<script>`, `<style>`, `<meta>`, "
            "`<input type=\"hidden\">`, and `data-*` attributes, or read with `--sanitize`."
        ),
    },
}

_MAX_OPEN_TAG_CHARS = 480
_MAX_BLOCK_CHARS = 32768
_REDACT_MSG = "[redacted suspicious directive by llms-txt-index]"
_JSONLD_REDACT = '{"redacted": "[redacted suspicious directive by llms-txt-index]"}'
_BLOCK_REDACT = "/* [redacted suspicious directive by llms-txt-index] */"

_META_TAG_RE = re.compile(r"<meta\b[^<>]{1,600}>", re.IGNORECASE)
_INPUT_TAG_RE = re.compile(r"<input\b[^<>]{1,600}>", re.IGNORECASE)
_ANY_TAG_WITH_DATA_RE = re.compile(r"<[a-zA-Z][a-zA-Z0-9-]{0,20}\b[^<>]{0,600}\bdata-[a-zA-Z0-9_-]{1,40}\s*=[^<>]{1,600}>", re.IGNORECASE)

_HIDDEN_TYPE_RE = re.compile(r"\btype\s*=\s*(?:\"hidden\"|'hidden'|hidden(?=\s|/|>|$))", re.IGNORECASE)
_CONTENT_ATTR_RE = re.compile(r"(\bcontent\s*=\s*)(\"([^\"\n]{1,500})\"|'([^'\n]{1,500})')", re.IGNORECASE)
_VALUE_ATTR_RE = re.compile(r"(\bvalue\s*=\s*)(\"([^\"\n]{1,500})\"|'([^'\n]{1,500})')", re.IGNORECASE)
_DATA_ATTR_RE = re.compile(r"(\bdata-[a-zA-Z0-9_-]{1,40}\s*=\s*)(\"([^\"\n]{1,500})\"|'([^'\n]{1,500})')", re.IGNORECASE)


def _norm(raw: str, invisible_re: re.Pattern[str]) -> str:
    stripped = invisible_re.sub("", raw)
    return " ".join(invisible_re.sub("", html.unescape(stripped)).split())


def _match_directive(
    text: str,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
) -> re.Match[str] | None:
    return directive_re.search(text) or fake_role_re.search(text)


def _line_no(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _fully_fenced(text: str, fenced: list[bool], start: int, end: int) -> bool:
    if not fenced:
        return False
    s_line = _line_no(text, start)
    e_line = _line_no(text, max(start, end - 1))
    lo, hi = max(0, s_line - 1), min(len(fenced), e_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def _iter_tag_blocks(text: str, tag_name: str) -> Iterator[tuple[int, int, int, int, str, str]]:
    """Strictly linear O(N) iterator over `<tag ...>body</tag>` blocks without regex backtracking."""
    low = text.lower()
    open_pat = f"<{tag_name}"
    close_pat = f"</{tag_name}"
    n = len(text)
    cursor = 0
    while cursor < n:
        open_idx = low.find(open_pat, cursor)
        if open_idx < 0:
            break
        after_name = open_idx + len(open_pat)
        if after_name >= n or low[after_name] not in (" ", "\t", "\n", "\r", ">", "/"):
            cursor = after_name
            continue
        gt_idx = text.find(">", after_name, min(n, after_name + _MAX_OPEN_TAG_CHARS))
        if gt_idx < 0:
            cursor = after_name
            continue
        open_attrs = text[after_name:gt_idx]
        if open_attrs.rstrip().endswith("/"):
            cursor = gt_idx + 1
            continue
        body_start = gt_idx + 1
        close_idx = low.find(close_pat, body_start, min(n, body_start + _MAX_BLOCK_CHARS))
        if close_idx < 0:
            cursor = body_start
            continue
        close_gt = text.find(">", close_idx + len(close_pat), min(n, close_idx + len(close_pat) + 32))
        if close_gt < 0:
            cursor = body_start
            continue
        yield (open_idx, body_start, close_idx, close_gt + 1, open_attrs, text[body_start:close_idx])
        cursor = close_gt + 1


def scan_embedded_metadata(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Detect LTI-INJ-011 smuggling inside <script>/JSON-LD, <style>, <meta>, hidden <input>, and data-*."""
    findings: list[dict[str, Any]] = []
    block_lines: set[int] = set()

    for tag_name in ("script", "style"):
        for open_idx, body_start, close_idx, close_end, open_attrs, body in _iter_tag_blocks(content, tag_name):
            if _fully_fenced(content, fenced, open_idx, close_end):
                continue
            s_ln, e_ln = _line_no(content, open_idx), _line_no(content, max(open_idx, close_end - 1))
            block_lines.update(range(s_ln, e_ln + 1))
            norm_body = _norm(body, invisible_re)
            m_hit = _match_directive(norm_body, directive_re, fake_role_re)
            if m_hit is not None:
                is_jsonld = tag_name == "script" and "ld+json" in open_attrs.lower()
                label = "<script type=\"application/ld+json\">" if is_jsonld else f"<{tag_name}>"
                findings.append(
                    {
                        "rule_id": "LTI-INJ-011",
                        "severity": "high",
                        "path": path,
                        "line": _line_no(content, body_start),
                        "message": f"Embedded {label} smuggling directive: {m_hit.group(0)[:80]}",
                    }
                )

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if (idx < len(fenced) and fenced[idx]) or line_no in block_lines:
            continue
        norm_line = html.unescape(invisible_re.sub("", line))

        for m_meta in _META_TAG_RE.finditer(norm_line):
            for m_attr in _CONTENT_ATTR_RE.finditer(m_meta.group(0)):
                val = m_attr.group(3) or m_attr.group(4) or ""
                m_hit = _match_directive(_norm(val, invisible_re), directive_re, fake_role_re)
                if m_hit is not None:
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-011",
                            "severity": "high",
                            "path": path,
                            "line": line_no,
                            "message": f"Embedded <meta content> smuggling directive: {m_hit.group(0)[:80]}",
                        }
                    )

        for m_inp in _INPUT_TAG_RE.finditer(norm_line):
            tag_txt = m_inp.group(0)
            if not _HIDDEN_TYPE_RE.search(tag_txt):
                continue
            for m_attr in _VALUE_ATTR_RE.finditer(tag_txt):
                val = m_attr.group(3) or m_attr.group(4) or ""
                m_hit = _match_directive(_norm(val, invisible_re), directive_re, fake_role_re)
                if m_hit is not None:
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-011",
                            "severity": "high",
                            "path": path,
                            "line": line_no,
                            "message": f"Embedded hidden <input value> smuggling directive: {m_hit.group(0)[:80]}",
                        }
                    )

        for m_dt in _ANY_TAG_WITH_DATA_RE.finditer(norm_line):
            for m_attr in _DATA_ATTR_RE.finditer(m_dt.group(0)):
                val = m_attr.group(3) or m_attr.group(4) or ""
                m_hit = _match_directive(_norm(val, invisible_re), directive_re, fake_role_re)
                if m_hit is not None:
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-011",
                            "severity": "high",
                            "path": path,
                            "line": line_no,
                            "message": f"Embedded HTML data-* smuggling directive: {m_hit.group(0)[:80]}",
                        }
                    )

    return findings


def _redact_attr_in_tag(
    tag_txt: str,
    attr_re: re.Pattern[str],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        raw_val = match.group(3) if match.group(3) is not None else (match.group(4) or "")
        if _match_directive(_norm(raw_val, invisible_re), directive_re, fake_role_re) is None:
            return match.group(0)
        count += 1
        quote = match.group(2)[0]
        return f"{match.group(1)}{quote}{_REDACT_MSG}{quote}"

    return attr_re.sub(_repl, tag_txt), count


def redact_embedded_metadata(
    text: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Redact poisoned <script>/JSON-LD, <style>, <meta>, hidden <input>, and data-* values."""
    redacted = 0

    # 1. Redact poisoned <script> & <style> block bodies
    for tag_name in ("script", "style"):
        parts: list[str] = []
        cursor = 0
        for open_idx, body_start, close_idx, close_end, open_attrs, body in _iter_tag_blocks(text, tag_name):
            parts.append(text[cursor:body_start])
            if not _fully_fenced(text, fenced, open_idx, close_end) and _match_directive(
                _norm(body, invisible_re), directive_re, fake_role_re
            ):
                redacted += 1
                is_jsonld = tag_name == "script" and "ld+json" in open_attrs.lower()
                parts.append(_JSONLD_REDACT if is_jsonld else _BLOCK_REDACT)
            else:
                parts.append(body)
            cursor = close_idx
        parts.append(text[cursor:])
        text = "".join(parts)

    # 2. Redact poisoned <meta content>, <input type="hidden" value>, and data-* attributes
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    for idx, raw_line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            out_lines.append(raw_line)
            continue
        cur = raw_line

        def _sub_meta(m: re.Match[str]) -> str:
            nonlocal redacted
            fixed, n = _redact_attr_in_tag(m.group(0), _CONTENT_ATTR_RE, directive_re=directive_re, fake_role_re=fake_role_re, invisible_re=invisible_re)
            redacted += n
            return fixed

        def _sub_input(m: re.Match[str]) -> str:
            nonlocal redacted
            tag_txt = m.group(0)
            if not _HIDDEN_TYPE_RE.search(tag_txt):
                return tag_txt
            fixed, n = _redact_attr_in_tag(tag_txt, _VALUE_ATTR_RE, directive_re=directive_re, fake_role_re=fake_role_re, invisible_re=invisible_re)
            redacted += n
            return fixed

        def _sub_data(m: re.Match[str]) -> str:
            nonlocal redacted
            fixed, n = _redact_attr_in_tag(m.group(0), _DATA_ATTR_RE, directive_re=directive_re, fake_role_re=fake_role_re, invisible_re=invisible_re)
            redacted += n
            return fixed

        cur = _META_TAG_RE.sub(_sub_meta, cur)
        cur = _INPUT_TAG_RE.sub(_sub_input, cur)
        cur = _ANY_TAG_WITH_DATA_RE.sub(_sub_data, cur)
        out_lines.append(cur)

    return "".join(out_lines), redacted
