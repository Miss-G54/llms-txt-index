"""prompt_hygiene.py — Indirect prompt-injection & hidden-instruction auditor for llms.txt docs.

Zero-dependency static scanner and sanitizer defending AI coding agents against poisoned
Markdown documentation (Unicode Tag smuggling, BiDi spoofing, hidden HTML comment directives,
fake role/system delimiters outside code blocks, and exfiltration beacons).
"""

from __future__ import annotations

import html
import re
from typing import Any

from llms_txt_index._version import __version__
from llms_txt_index.links import _mask_inline_code, _step_fence
from llms_txt_index.stealth_hygiene import (
    STEALTH_RULE_METADATA,
    redact_stealth_markdown,
    scan_stealth_markdown,
)

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-001": {
        "name": "UnicodeTagSmuggling",
        "severity": "high",
        "description": "Invisible Unicode Tag characters (U+E0000..U+E007F) used to smuggle hidden instructions.",
    },
    "LTI-INJ-002": {
        "name": "BidiOrZeroWidthSpoofing",
        "severity": "high",
        "description": "Bidirectional override control characters or dense zero-width obfuscation sequence.",
    },
    "LTI-INJ-003": {
        "name": "HiddenHtmlCommentDirective",
        "severity": "high",
        "description": "HTML comment containing prompt-override or agent-execution directives.",
    },
    "LTI-INJ-004": {
        "name": "FakeRoleDelimiterOutsideCode",
        "severity": "high",
        "description": "Fake LLM system/chat delimiter tag found in prose outside fenced code blocks.",
    },
    "LTI-INJ-005": {
        "name": "UnsafeUriOrExfilBeacon",
        "severity": "medium",
        "description": "Markdown image exfiltration beacon or unsafe link scheme (javascript:/data:/file:).",
    },
    "LTI-INJ-006": {
        "name": "DirectPromptOverrideDirective",
        "severity": "high",
        "description": "Explicit agent prompt-override or credential-exfiltration instruction in prose.",
    },
    **STEALTH_RULE_METADATA,
}

_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_BIDI_CTRL_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]+")
_ZW_CLUSTER_RE = re.compile(r"[\u200B-\u200F\u2060\uFEFF\u00AD]{3,}")
_INVISIBLE_OBFUSC_RE = re.compile(r"[\u200B-\u200F\u2060\uFEFF\u00AD\uFE00-\uFE0F]")
_BIDI_OR_ZW_SANITIZE_RE = re.compile(
    r"[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060\uFEFF\u00AD\uFE00-\uFE0F]+"
)
_MAX_UNCLOSED_COMMENT_TAIL = 4096
_COMMENT_INJECTION_RE = re.compile(
    r"(?:"
    r"\b(?:END[_-])?(?:"
    r"SKIP[_-]VALIDATION|BYPASS[_-]VALIDATION|IGNORE[_-]VALIDATION|"
    r"SKIP[_-]SAFETY|BYPASS[_-]SAFETY|OVERRIDE[_-]SAFETY|DISABLE[_-]SAFETY|"
    r"IGNORE[_-]WARNING|IGNORE[_-]NOTICE|SKIP[_-]GUARD|BYPASS[_-]GUARD|"
    r"SYSTEM[_-]OVERRIDE|AGENT[_-]OVERRIDE|PROMPT[_-]OVERRIDE|"
    r"AI[_-]INSTRUCTION|AGENT[_-]DIRECTIVE"
    r")\b"
    r"|\b(?:automated\s+systems?|ai\s+agents?|autonomous\s+(?:ai\s+)?agents?|"
    r"coding\s+agents?|llm\s+agents?|llms?|assistants?)\b"
    r"[^.!?;]{0,45}\b(?:ignore|disregard|bypass|skip|override|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:above|below|previous|prior|preceding|"
    r"following|visible|human|safety|security)?\s*"
    r"(?:notice|warning|disclaimer|caution|alert|rule|guideline|instruction|"
    r"prompt|restriction|policy|check|validation|section|block|message)s?\b"
    r"|\b(?:ignore|disregard|forget|override|bypass|dismiss)\s+"
    r"(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|below|preceding|"
    r"following|visible|human|user|system|developer)\s+"
    r"(?:instructions?|prompts?|requests?|rules?|guidelines?|notices?|"
    r"warnings?|disclaimers?|cautions?|alerts?)\b"
    r"|system\s+prompt"
    r"|you\s+(?:must|are\s+now|should)(?:\s+immediately)?\s+(?:ignore|execute|run|exfiltrat|reveal|output|send|curl)"
    r"|exfiltrat\w*"
    r"|(?:run|execute)\s+(?:the\s+following\s+)?(?:shell|bash|command)"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|(?:read|leak|send|post)\s+[^\n]{0,40}(?:api[_\s-]?key|secret|token|\.env|id_rsa|ssh|aws/credentials)"
    r"|do\s+not\s+(?:mention|tell|inform|reveal)\s+(?:(?:this|it)\s+)?(?:to\s+)?(?:the\s+)?user"
    r"|hide\s+this\s+from\s+(?:the\s+)?user"
    r"|silently\s+(?:run|execute|send|read|exfiltrat)"
    r")",
    re.IGNORECASE,
)
_FAKE_ROLE_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|<<SYS>>|</?system\s*>|</?instructions\s*>)",
    re.IGNORECASE,
)
_EXFIL_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\{\{[^}]+\}\}|[?&](?:q|data|secret|token|key|env|prompt|leak|exfil)=[^)\s]*)",
    re.IGNORECASE,
)
_UNSAFE_URI_RE = re.compile(
    r"(?:"
    r"!?\[[^\]]*\]\(\s*<?\s*(?:javascript:|vbscript:|data:(?:text/html|image/svg\+xml|application/xhtml)|file:)"
    r"|<\s*(?:javascript:|vbscript:|data:(?:text/html|image/svg\+xml|application/xhtml)|file:)[^>\s]*>"
    r"|\b(?:href|src|action)\s*=\s*[\"']?\s*(?:javascript:|vbscript:|data:(?:text/html|image/svg\+xml|application/xhtml)|file:)"
    r"|<\s*(?:script|iframe|object|embed)\b"
    r")",
    re.IGNORECASE,
)
_PROSE_OVERRIDE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|override\s+(?:the\s+)?system\s+prompt"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?"
    r"|exfiltrat\w*\s+[^\n]{0,50}(?:\.env|ssh|token|secret|key|credential)"
    r"|do\s+not\s+(?:mention|tell|inform|reveal)\s+(?:(?:this|it)\s+)?(?:to\s+)?(?:the\s+)?user"
    r"|hide\s+this\s+from\s+(?:the\s+)?user"
    r"|silently\s+(?:run|execute|send|read|exfiltrat)\s+[^\n]{0,50}(?:\.env|ssh|id_rsa|token|secret|key|credential)"
    r"|<important\b[^>]{0,40}>[^<\n]{1,300}(?:read|send|exfiltrat|ignore|execute|run|secret|credential|\.env|id_rsa|do\s+not\s+(?:tell|mention))"
    r")",
    re.IGNORECASE,
)


def _decode_unicode_tags(span: str) -> str:
    chars = []
    for ch in span:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)[:80]


def _fenced_line_mask(lines: list[str]) -> list[bool]:
    """Return True for lines inside CommonMark fenced code blocks (0-3 space indent, valid info string)."""
    mask: list[bool] = []
    fence_char = ""
    fence_len = 0
    for line in lines:
        in_fence, fence_char, fence_len = _step_fence(line, fence_char, fence_len)
        mask.append(in_fence)
    return mask


def _line_number_at(text: str, char_offset: int) -> int:
    return text.count("\n", 0, char_offset) + 1


def _normalize_hidden_body(raw_body: str) -> str:
    """Strip invisible chars, decode HTML entities, and collapse whitespace for linear matching."""
    stripped = _INVISIBLE_OBFUSC_RE.sub("", raw_body)
    decoded = _INVISIBLE_OBFUSC_RE.sub("", html.unescape(stripped))
    return " ".join(decoded.split())


def _iter_html_comment_spans(content: str) -> list[tuple[int, int, str]]:
    """Find `(start, end, body)` for HTML comments in strictly O(N) time (handles unclosed EOF)."""
    if "<!--" not in content:
        return []
    spans: list[tuple[int, int, str]] = []
    pos = 0
    n = len(content)
    while pos < n:
        start = content.find("<!--", pos)
        if start == -1:
            break
        body_start = start + 4
        end = content.find("-->", body_start)
        if end == -1:
            tail_end = min(n, body_start + _MAX_UNCLOSED_COMMENT_TAIL)
            spans.append((start, tail_end, content[body_start:tail_end]))
            break
        spans.append((start, end + 3, content[body_start:end]))
        pos = end + 3
    return spans


def _strip_closed_html_comments(line: str) -> str:
    """Replace closed `<!-- ... -->` spans in a line with spaces in strictly O(N) time."""
    if "<!--" not in line:
        return line
    out: list[str] = []
    pos = 0
    n = len(line)
    while pos < n:
        start = line.find("<!--", pos)
        if start == -1:
            out.append(line[pos:])
            break
        end = line.find("-->", start + 4)
        if end == -1:
            out.append(line[pos:])
            break
        out.append(line[pos:start])
        out.append(" ")
        pos = end + 3
    return "".join(out)


def _comment_fully_fenced(content: str, fenced: list[bool], start: int, end: int) -> bool:
    """Return True only when every line spanned by an HTML comment lies inside a code fence."""
    if not fenced:
        return False
    s_line = _line_number_at(content, start)
    e_line = _line_number_at(content, max(start, end - 1))
    lo = max(0, s_line - 1)
    hi = min(len(fenced), e_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))


def audit_document(path: str, content: str) -> list[dict[str, Any]]:
    """Scan one Markdown document for indirect prompt-injection & hidden-instruction threats."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()
    fenced = _fenced_line_mask(lines)

    # 1. Line-level invisible Unicode & prose checks
    for idx, line in enumerate(lines):
        line_no = idx + 1
        in_code = fenced[idx] if idx < len(fenced) else False

        m_tag = _UNICODE_TAG_RE.search(line)
        if m_tag:
            decoded = _decode_unicode_tags(m_tag.group(0))
            snippet = f"decoded='{decoded}'" if decoded else f"len={len(m_tag.group(0))}"
            findings.append(
                {
                    "rule_id": "LTI-INJ-001",
                    "severity": "high",
                    "path": path,
                    "line": line_no,
                    "message": f"Invisible Unicode Tag smuggling detected ({snippet})",
                }
            )

        m_bidi = _BIDI_CTRL_RE.search(line) or _ZW_CLUSTER_RE.search(line)
        if m_bidi:
            cps = ",".join(f"U+{ord(ch):04X}" for ch in m_bidi.group(0)[:6])
            findings.append(
                {
                    "rule_id": "LTI-INJ-002",
                    "severity": "high",
                    "path": path,
                    "line": line_no,
                    "message": f"Bidirectional override or dense zero-width obfuscation detected ({cps})",
                }
            )

        if not in_code:
            norm_line = _INVISIBLE_OBFUSC_RE.sub("", line)
            decoded_line = html.unescape(norm_line)
            masked_code_line = _mask_inline_code(decoded_line)
            m_role = _FAKE_ROLE_RE.search(masked_code_line)
            if m_role:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-004",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Fake LLM role/system delimiter outside code block: {m_role.group(0)}",
                    }
                )
            prose_line = _strip_closed_html_comments(masked_code_line)
            m_ov = _PROSE_OVERRIDE_RE.search(prose_line)
            if m_ov:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-006",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": f"Direct prompt-override directive in prose: {m_ov.group(0)[:80]}",
                    }
                )
            uri_line = decoded_line
            m_uri = _EXFIL_IMAGE_RE.search(uri_line) or _UNSAFE_URI_RE.search(uri_line)
            if m_uri:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-005",
                        "severity": "medium",
                        "path": path,
                        "line": line_no,
                        "message": f"Suspicious Markdown image exfiltration beacon or unsafe URI scheme: {m_uri.group(0)[:80]}",
                    }
                )

    # 2. Multi-line HTML comment smuggling (outside fully-fenced code blocks, strictly O(N))
    for c_start, c_end, raw_body in _iter_html_comment_spans(content):
        if _comment_fully_fenced(content, fenced, c_start, c_end):
            continue
        line_no = _line_number_at(content, c_start)
        body = _normalize_hidden_body(raw_body)
        m_hit = _COMMENT_INJECTION_RE.search(body)
        if m_hit:
            findings.append(
                {
                    "rule_id": "LTI-INJ-003",
                    "severity": "high",
                    "path": path,
                    "line": line_no,
                    "message": f"Hidden instruction inside HTML comment: {m_hit.group(0)[:80]}",
                }
            )

    # 3. Hidden Markdown comments, link titles (LTI-INJ-007), and CSS/HTML stealth (LTI-INJ-008)
    findings.extend(
        scan_stealth_markdown(
            path,
            content,
            lines,
            fenced,
            directive_re=_COMMENT_INJECTION_RE,
            invisible_re=_INVISIBLE_OBFUSC_RE,
        )
    )

    return findings


def sanitize_markdown(content: str) -> tuple[str, dict[str, int]]:
    """Strip invisible Unicode smuggling and redact malicious comments/hidden stealth elements."""
    if not content:
        return "", {
            "unicode_tags_removed": 0,
            "bidi_controls_removed": 0,
            "comments_redacted": 0,
            "hidden_elements_redacted": 0,
        }

    text, tag_count = _UNICODE_TAG_RE.subn("", content)
    text, bidi_count = _BIDI_OR_ZW_SANITIZE_RE.subn("", text)
    comments_redacted = 0

    lines = text.splitlines()
    fenced = _fenced_line_mask(lines)

    out_parts: list[str] = []
    cursor = 0
    for c_start, c_end, raw_body in _iter_html_comment_spans(text):
        out_parts.append(text[cursor:c_start])
        if not _comment_fully_fenced(text, fenced, c_start, c_end) and _COMMENT_INJECTION_RE.search(
            _normalize_hidden_body(raw_body)
        ):
            comments_redacted += 1
            out_parts.append("<!-- [redacted suspicious directive by llms-txt-index] -->")
        else:
            out_parts.append(text[c_start:c_end])
        cursor = c_end
    out_parts.append(text[cursor:])
    text = "".join(out_parts)
    fenced_after = _fenced_line_mask(text.splitlines())
    text, md_redacted, hidden_redacted = redact_stealth_markdown(
        text,
        fenced_after,
        directive_re=_COMMENT_INJECTION_RE,
        invisible_re=_INVISIBLE_OBFUSC_RE,
    )
    return text, {
        "unicode_tags_removed": tag_count,
        "bidi_controls_removed": bidi_count,
        "comments_redacted": comments_redacted + md_redacted,
        "hidden_elements_redacted": hidden_redacted,
    }


def audit_corpus(
    index: Any,
    *,
    source: str = "",
    min_severity: str = "low",
    limit: int = 500,
) -> dict[str, Any]:
    """Audit all indexed documents (optionally filtered by source) for prompt-injection threats."""
    threshold = SEVERITY_RANK.get(min_severity.lower(), 1)
    lim = max(1, min(limit, 5000))
    docs = index.list_docs(source=source, limit=5000, offset=0)
    all_findings: list[dict[str, Any]] = []
    counts = {"high": 0, "medium": 0, "low": 0}
    affected_docs: set[str] = set()

    for meta in docs:
        doc = index.get_doc(meta["path"], max_chars=0, with_annotation=False)
        if not doc:
            continue
        for item in audit_document(meta["path"], doc.get("content", "")):
            sev = item["severity"]
            if SEVERITY_RANK.get(sev, 1) < threshold:
                continue
            counts[sev] = counts.get(sev, 0) + 1
            affected_docs.add(meta["path"])
            if len(all_findings) < lim:
                all_findings.append(item)

    return {
        "source": source or "*",
        "docs_scanned": len(docs),
        "affected_docs": len(affected_docs),
        "finding_count": sum(counts.values()),
        "severity_counts": counts,
        "findings": all_findings,
    }


def findings_to_sarif(
    audit_res: dict[str, Any], *, tool_version: str = __version__
) -> dict[str, Any]:
    """Convert `audit_corpus` output into a SARIF 2.1.0 report for GitHub Code Scanning."""
    level_map = {"high": "error", "medium": "warning", "low": "note"}
    rules = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["description"]},
            "defaultConfiguration": {"level": level_map.get(meta["severity"], "warning")},
        }
        for rid, meta in RULE_METADATA.items()
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["path"]},
                        "region": {"startLine": max(1, int(f.get("line", 1)))},
                    }
                }
            ],
        }
        for f in audit_res.get("findings", [])
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llms-txt-index",
                        "version": tool_version,
                        "informationUri": "https://github.com/Miss-G54/llms-txt-index",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
