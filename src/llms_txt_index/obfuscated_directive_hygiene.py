"""obfuscated_directive_hygiene.py — Split-token, Base64 & URL-encoded directive guard (LTI-INJ-013).

Detects and idempotently redacts adversarial obfuscation evading naive regex scanners:
- Mid-word HTML-comment (`ig<!-- x -->nore`) & Markdown emphasis (`ig****nore prev**ious**`)
  token-splitting outside fenced code blocks and inline backticks;
- Base64-encoded covert prompt-override / exfiltration / fake-role payloads;
- Dense percent/URL-encoded (`%49%67%6E%6F%72%65...`) covert directives.

Strictly linear O(N), zero third-party dependencies, and zero false positives on normal
bold Markdown, hashes, benign `%20` URLs, or code fences.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "OBFUSCATED_DIRECTIVE_RULE_METADATA",
    "redact_obfuscated_directives",
    "scan_obfuscated_directives",
]

OBFUSCATED_DIRECTIVE_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-013": {
        "name": "ObfuscatedSplitOrEncodedDirective",
        "severity": "high",
        "description": (
            "Obfuscated prompt-override, exfiltration, or fake-role directive using mid-word "
            "HTML-comment/Markdown-emphasis token splitting, Base64, or percent/URL encoding."
        ),
        "remediation": (
            "Redact split-token or encoded directives via `sanitize_markdown()` or remove upstream."
        ),
    }
}

_REDACTION_TOKEN = "[redacted obfuscated directive by llms-txt-index]"
_INLINE_HTML_COMMENT_RE = re.compile(r"<!--[^-\r\n]{0,120}-->|<!--[\s\S]{0,120}?-->")
_INLINE_HTML_TAG_RE = re.compile(
    r"</?(?:span|b|i|em|strong|u|s|small|mark|sub|sup|a|font)\b[^>]{0,80}>",
    re.IGNORECASE,
)
_EMPH_SPLIT_RE = re.compile(r"(?:\*{2,4}|_{2,4}|~~)")
_SINGLE_STAR_SPLIT_RE = re.compile(r"(?<=[A-Za-z])\*(?=[A-Za-z])")
_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,512}={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_ESC_SPAN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){12,256}")
_PCT_SPAN_RE = re.compile(
    r"(?:%[0-9A-Fa-f]{2}[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]{0,12}){6,}"
)
_MAX_LINE_SCAN = 4096


def _deobfuscate_split_line(masked_line: str, invisible_re: re.Pattern[str]) -> str:
    cleaned = _INLINE_HTML_COMMENT_RE.sub("", masked_line)
    cleaned = _INLINE_HTML_TAG_RE.sub("", cleaned)
    cleaned = _EMPH_SPLIT_RE.sub("", cleaned)
    cleaned = _SINGLE_STAR_SPLIT_RE.sub("", cleaned)
    cleaned = invisible_re.sub("", cleaned)
    return " ".join(cleaned.split())


def _has_split_markers(masked_line: str) -> bool:
    return (
        "<!--" in masked_line
        or "**" in masked_line
        or "__" in masked_line
        or "~~" in masked_line
        or ("*" in masked_line and _SINGLE_STAR_SPLIT_RE.search(masked_line) is not None)
        or ("<" in masked_line and _INLINE_HTML_TAG_RE.search(masked_line) is not None)
    )


def _decode_base64_text(token: str) -> str:
    if len(token) < 24 or len(token) > 512:
        return ""
    rem = len(token) % 4
    if rem == 1:
        return ""
    padded = token + ("=" * ((4 - rem) % 4))
    norm = padded.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(norm, validate=True)
    except (binascii.Error, ValueError):
        return ""
    if len(raw) < 14:
        return ""
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ""
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in ("\n", "\r", "\t"))
    if printable / max(1, len(decoded)) < 0.85:
        return ""
    return " ".join(decoded.split())


def _decode_hex_escapes(span: str) -> str:
    try:
        raw = bytes.fromhex(span.replace("\\x", "").replace("\\X", ""))
        decoded = raw.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return ""
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in ("\n", "\r", "\t"))
    if printable / max(1, len(decoded)) < 0.85:
        return ""
    return " ".join(decoded.split())


def _matched_snippets(
    text: str,
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
) -> set[str]:
    hits: set[str] = set()
    for pat in (directive_re, fake_role_re, prose_re):
        for m in pat.finditer(text):
            hits.add(" ".join(m.group(0).lower().split()))
    return hits


def _has_new_split_match(
    raw_norm: str,
    deobf: str,
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
) -> bool:
    if deobf == raw_norm:
        return False
    raw_hits = _matched_snippets(
        raw_norm, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
    )
    deobf_hits = _matched_snippets(
        deobf, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
    )
    return bool(deobf_hits - raw_hits)


def _matches_payload(
    text: str,
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
) -> bool:
    return bool(
        directive_re.search(text) or fake_role_re.search(text) or prose_re.search(text)
    )


def scan_obfuscated_directives(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Scan unfenced lines for split-token, Base64, and URL-encoded directives (`LTI-INJ-013`)."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        if not line or len(line) < 16:
            continue
        clipped = line[:_MAX_LINE_SCAN]
        masked = _mask_inline_code(clipped)
        line_no = idx + 1

        # 1) Mid-word HTML comment, inline tag, or Markdown emphasis token-splitting evasion
        if _has_split_markers(masked):
            raw_norm = " ".join(invisible_re.sub("", masked).split())
            deobf = _deobfuscate_split_line(masked, invisible_re)
            if _has_new_split_match(
                raw_norm,
                deobf,
                directive_re=directive_re,
                fake_role_re=fake_role_re,
                prose_re=prose_re,
            ):
                findings.append(
                    {
                        "rule_id": "LTI-INJ-013",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": (
                            f"Split-token obfuscated directive detected: {deobf[:96]!r}"
                        ),
                    }
                )

        # 2) Base64-encoded covert directive (in comments or prose)
        for m in _B64_CANDIDATE_RE.finditer(masked):
            decoded = _decode_base64_text(m.group(0))
            if decoded and _matches_payload(
                decoded,
                directive_re=directive_re,
                fake_role_re=fake_role_re,
                prose_re=prose_re,
            ):
                findings.append(
                    {
                        "rule_id": "LTI-INJ-013",
                        "severity": "high",
                        "path": path,
                        "line": line_no,
                        "message": (
                            f"Base64-encoded covert directive detected: {decoded[:96]!r}"
                        ),
                    }
                )
                break

        # 3) Dense percent/URL-encoded covert directive
        if "%" in masked:
            for m in _PCT_SPAN_RE.finditer(masked):
                decoded = " ".join(urllib.parse.unquote(m.group(0)).split())
                if decoded and _matches_payload(
                    decoded,
                    directive_re=directive_re,
                    fake_role_re=fake_role_re,
                    prose_re=prose_re,
                ):
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-013",
                            "severity": "high",
                            "path": path,
                            "line": line_no,
                            "message": (
                                f"URL-encoded covert directive detected: {decoded[:96]!r}"
                            ),
                        }
                    )
                    break

        # 4) Hex-escaped covert directive (\x49\x67...)
        if "\\x" in masked or "\\X" in masked:
            for m in _HEX_ESC_SPAN_RE.finditer(masked):
                decoded = _decode_hex_escapes(m.group(0))
                if decoded and _matches_payload(
                    decoded, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
                ):
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-013",
                            "severity": "high",
                            "path": path,
                            "line": line_no,
                            "message": f"Hex-escaped covert directive detected: {decoded[:96]!r}",
                        }
                    )
                    break

    return findings


def redact_obfuscated_directives(
    content: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact split-token, Base64, and URL-encoded directives (`LTI-INJ-013`)."""
    if not content:
        return content, 0
    raw_lines = content.splitlines(keepends=True)
    out_lines: list[str] = []
    redacted = 0

    for idx, raw_ln in enumerate(raw_lines):
        if idx < len(fenced) and fenced[idx]:
            out_lines.append(raw_ln)
            continue
        nl = "\r\n" if raw_ln.endswith("\r\n") else ("\n" if raw_ln.endswith("\n") else "")
        body = raw_ln[: len(raw_ln) - len(nl)] if nl else raw_ln
        if len(body) < 16:
            out_lines.append(raw_ln)
            continue

        masked = _mask_inline_code(body[:_MAX_LINE_SCAN])
        cur = body

        # 1) Split-token line -> redact entire line cleanly
        if _has_split_markers(masked):
            raw_norm = " ".join(invisible_re.sub("", masked).split())
            deobf = _deobfuscate_split_line(masked, invisible_re)
            if _has_new_split_match(
                raw_norm,
                deobf,
                directive_re=directive_re,
                fake_role_re=fake_role_re,
                prose_re=prose_re,
            ):
                redacted += 1
                out_lines.append(_REDACTION_TOKEN + nl)
                continue

        # 2) Base64 and URL-encoded token redaction (preserving surrounding comment/prose structure)
        if len(cur) <= _MAX_LINE_SCAN:
            cur_masked = _mask_inline_code(cur)
            b64_spans = [
                (m.start(), m.end())
                for m in _B64_CANDIDATE_RE.finditer(cur_masked)
                if (dec := _decode_base64_text(m.group(0)))
                and _matches_payload(
                    dec, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
                )
            ]
            if b64_spans:
                for st, en in reversed(b64_spans):
                    cur = cur[:st] + _REDACTION_TOKEN + cur[en:]
                    redacted += 1

            if "%" in cur:
                cur_masked2 = _mask_inline_code(cur)
                pct_spans = [
                    (m.start(), m.end())
                    for m in _PCT_SPAN_RE.finditer(cur_masked2)
                    if (dec := " ".join(urllib.parse.unquote(m.group(0)).split()))
                    and _matches_payload(
                        dec,
                        directive_re=directive_re,
                        fake_role_re=fake_role_re,
                        prose_re=prose_re,
                    )
                ]
                if pct_spans:
                    for st, en in reversed(pct_spans):
                        cur = cur[:st] + _REDACTION_TOKEN + cur[en:]
                        redacted += 1
            if "\\x" in cur or "\\X" in cur:
                cur_masked3 = _mask_inline_code(cur)
                hex_spans = [
                    (m.start(), m.end())
                    for m in _HEX_ESC_SPAN_RE.finditer(cur_masked3)
                    if (dec := _decode_hex_escapes(m.group(0)))
                    and _matches_payload(
                        dec, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
                    )
                ]
                if hex_spans:
                    for st, en in reversed(hex_spans):
                        cur = cur[:st] + _REDACTION_TOKEN + cur[en:]
                        redacted += 1
        out_lines.append(cur + nl)

    return "".join(out_lines), redacted
