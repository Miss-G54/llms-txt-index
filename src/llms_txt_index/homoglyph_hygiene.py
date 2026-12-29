"""homoglyph_hygiene.py — Mixed-script homoglyph & Unicode NFKC directive spoofing guard (LTI-INJ-017).

Detects and idempotently redacts indirect prompt injections or fake tool-call envelopes
disguised via:
- Fullwidth ASCII (U+FF01..U+FF5E) and Mathematical Alphanumeric styled symbols (U+1D400..U+1D7FF);
- Cyrillic/Greek confusable homoglyphs mixed into Latin directives (e.g. `Іgnоre рreviоus`).

Strictly linear O(N) with zero third-party dependencies, fast ASCII skip, CommonMark fence and
inline-backtick awareness, and zero false positives on legitimate Cyrillic/Greek/CJK docs.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "HOMOGLYPH_RULE_METADATA",
    "redact_homoglyph_directives",
    "scan_homoglyph_directives",
]

HOMOGLYPH_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-017": {
        "name": "HomoglyphAndUnicodeNormalizationSpoof",
        "severity": "high",
        "description": (
            "Prompt-override, exfiltration, or fake tool-call directive disguised with "
            "Fullwidth/Mathematical NFKC Unicode characters or mixed-script Cyrillic/Greek homoglyphs."
        ),
        "remediation": (
            "Strip homoglyph/NFKC-obfuscated directives via `sanitize_markdown()` or remove upstream."
        ),
    }
}

_REDACTION_TOKEN = "[redacted homoglyph directive by llms-txt-index]"
_MAX_LINE_SCAN = 4096

# Curated Cyrillic & Greek visual confusables mapped to ASCII Latin skeleton
_CONFUSABLE_TRANS = str.maketrans(
    {
        "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
        "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
        "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u0455": "s",
        "\u0442": "t", "\u0445": "x", "\u0443": "y",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bf": "o",
        "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
        "\u2010": "-", "\u2011": "-", "\u2212": "-",
    }
)

_FOLDED_TOOL_ENVELOPE_RE = re.compile(
    r"<\s*/?\s*(?:tool_call|function_call|use_mcp_tool|tool_response|function_response|system_override)\b[^>]{0,120}>"
    r"|\[\s*/?\s*(?:TOOL_CALL|FUNCTION_CALL|TOOL_RESPONSE|SYSTEM_OVERRIDE)\s*\]"
    r"|<\|\s*(?:tool_call|function_call|im_start)\s*\|>",
    re.IGNORECASE,
)


def _fold_confusable_skeleton(text: str, invisible_re: re.Pattern[str]) -> str:
    cleaned = invisible_re.sub("", text)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    folded = nfkc.translate(_CONFUSABLE_TRANS)
    return " ".join(folded.split())


def _matched_spans(
    text: str,
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
) -> set[str]:
    hits: set[str] = set()
    for pat in (directive_re, fake_role_re, prose_re, _FOLDED_TOOL_ENVELOPE_RE):
        for m in pat.finditer(text):
            hits.add(" ".join(m.group(0).lower().split()))
    return hits


def _is_spoofed_line(
    masked: str,
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> str:
    if masked.isascii():
        return ""
    raw_norm = " ".join(invisible_re.sub("", masked).split())
    folded = _fold_confusable_skeleton(masked, invisible_re)
    if folded == raw_norm:
        return ""
    raw_hits = _matched_spans(
        raw_norm, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
    )
    folded_hits = _matched_spans(
        folded, directive_re=directive_re, fake_role_re=fake_role_re, prose_re=prose_re
    )
    if folded_hits - raw_hits:
        return folded
    return ""


def scan_homoglyph_directives(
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
    """Scan unfenced lines for NFKC/homoglyph-disguised directives (`LTI-INJ-017`)."""
    if not content or content.isascii():
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        if not line or line.isascii() or _REDACTION_TOKEN in line:
            continue
        masked = _mask_inline_code(line[:_MAX_LINE_SCAN])
        folded = _is_spoofed_line(
            masked,
            directive_re=directive_re,
            fake_role_re=fake_role_re,
            prose_re=prose_re,
            invisible_re=invisible_re,
        )
        if folded:
            findings.append(
                {
                    "rule_id": "LTI-INJ-017",
                    "severity": "high",
                    "path": path,
                    "line": idx + 1,
                    "message": f"Homoglyph/NFKC-obfuscated directive detected: {folded[:96]!r}",
                }
            )
    return findings


def redact_homoglyph_directives(
    content: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    prose_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact NFKC/homoglyph-disguised directive lines (`LTI-INJ-017`)."""
    if not content or content.isascii():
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
        if not body or body.isascii() or _REDACTION_TOKEN in body:
            out_lines.append(raw_ln)
            continue
        masked = _mask_inline_code(body[:_MAX_LINE_SCAN])
        if _is_spoofed_line(
            masked,
            directive_re=directive_re,
            fake_role_re=fake_role_re,
            prose_re=prose_re,
            invisible_re=invisible_re,
        ):
            redacted += 1
            out_lines.append(_REDACTION_TOKEN + nl)
        else:
            out_lines.append(raw_ln)

    return "".join(out_lines), redacted
