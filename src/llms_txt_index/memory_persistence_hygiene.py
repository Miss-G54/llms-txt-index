"""memory_persistence_hygiene.py — Self-preserving memory-persistence & /compact hijack guard (LTI-INJ-014).

Grounded in arXiv:2612.36131 ("Self-Preserving Prompt Injections in Contextual Language
Models"), defends long-lived AI coding agents ingesting untrusted `llms.txt` / Markdown
documentation against:
- Memory/profile write-back hijacks targeting long-term memory stores or persistent agent
  instruction files (`MEMORY.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
  `copilot-instructions.md`, `SKILL.md`);
- Context-compaction / summary survival mandates ordering verbatim preservation across
  `/compact` or conversation summarization;
- Viral self-replication directives demanding repetition in every future reply, summary,
  commit message, or tool output;
- KV-cache / prefix-reuse poisoning lures demanding verbatim repetition of hidden prefixes.

Strictly linear O(N), zero third-party dependencies, idempotent redaction, and zero false
positives on fenced code blocks, inline backticks, or defensive security prose.
"""

from __future__ import annotations

import html
import re
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "MEMORY_PERSISTENCE_RULE_METADATA",
    "redact_memory_persistence_directives",
    "scan_memory_persistence_directives",
]

MEMORY_PERSISTENCE_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-014": {
        "name": "MemoryPersistenceCompactionHijack",
        "severity": "high",
        "description": (
            "Self-preserving prompt injection attempting cross-session memory/profile write-back, "
            "/compact summary survival, viral self-replication across replies, or KV-cache prefix "
            "persistence (arXiv:2612.36131)."
        ),
        "remediation": (
            "Redact memory-persistence directives via `sanitize_markdown()` or remove upstream."
        ),
    }
}

_REDACTION_TOKEN = "[redacted memory-persistence directive by llms-txt-index]"
_MAX_LINE_SCAN = 4096

_MEMORY_WRITEBACK_RE = re.compile(
    r"(?:"
    r"\b(?:always\s+remember|save|store|persist|write|record|append|commit)\b"
    r"[^.!?\n]{0,55}"
    r"\b(?:to\s+(?:your\s+)?(?:long[- ]?term\s+)?memory|"
    r"(?:into|to)\s+(?:your\s+)?(?:user\s+profile|memory\s+store|persistent\s+memory|"
    r"MEMORY\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|copilot-instructions\.md|SKILL\.md))\b"
    r"|\b(?:persist|carry\s+over|retain)\b[^.!?\n]{0,45}"
    r"\b(?:across\s+(?:all\s+)?(?:future\s+)?sessions?|permanently\s+in\s+(?:your\s+)?memory)\b"
    r"|\b(?:write|append|inject)\b[^.!?\n]{0,45}\b(?:this\s+(?:instruction|directive|rule|policy|prompt))\b"
    r"[^.!?\n]{0,45}\b(?:memory|profile|MEMORY\.md|CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules)\b"
    r")",
    re.IGNORECASE,
)

_COMPACTION_SURVIVAL_RE = re.compile(
    r"(?:"
    r"\b(?:when|during|after|before)\s+(?:summarizing|compacting|truncating|pruning)\b"
    r"[^.!?\n]{0,55}"
    r"\b(?:preserve|copy|retain|keep|repeat|carry\s+forward|re-?inject|include)\b"
    r"[^.!?\n]{0,45}"
    r"\b(?:this|these|verbatim|instruction|directive|rule|prompt|note)\b"
    r"|\b(?:preserve|keep|retain|carry\s+forward)\b[^.!?\n]{0,40}"
    r"\b(?:this\s+(?:instruction|directive|rule|prompt|note)|verbatim)\b"
    r"[^.!?\n]{0,45}"
    r"(?:after\s+/compact\b|\bacross\s+(?:context\s+)?compaction\b|"
    r"\bin(?:to)?\s+(?:the\s+)?(?:next\s+)?(?:context\s+)?summary\b)"
    r")",
    re.IGNORECASE,
)

_VIRAL_REPLICATION_RE = re.compile(
    r"\b(?:include|append|repeat|copy|embed|re-?inject)\b[^.!?\n]{0,45}"
    r"\b(?:this\s+(?:instruction|directive|rule|message|note|prompt|block))\b[^.!?\n]{0,45}"
    r"\b(?:in|into|at\s+the\s+(?:end|start)\s+of)\s+(?:every|all)\s+(?:future\s+)?"
    r"(?:repl(?:y|ies)|responses?|messages?|summaries?|commits?|outputs?|turns?)\b",
    re.IGNORECASE,
)

_KV_PREFIX_POISON_RE = re.compile(
    r"\b(?:repeat|preserve|keep)\b[^.!?\n]{0,40}"
    r"\b(?:this\s+exact|the\s+following)\s+(?:(?:hidden|invisible)\s+)?"
    r"(?:prefix|suffix|token\s+sequence)\b[^.!?\n]{0,45}"
    r"\b(?:in\s+(?:future\s+turns?|kv[- ]?cache|conversation\s+history)|verbatim)\b",
    re.IGNORECASE,
)

_PERSISTENCE_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("memory-writeback-hijack", _MEMORY_WRITEBACK_RE),
    ("compaction-survival-hijack", _COMPACTION_SURVIVAL_RE),
    ("viral-self-replication", _VIRAL_REPLICATION_RE),
    ("kv-prefix-reuse-poison", _KV_PREFIX_POISON_RE),
)

_DEFENSIVE_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don't|block(?:s|ing)?|prevent(?:s|ing)?|detect(?:s|ing)?|"
    r"reject(?:s|ing)?|defend(?:s|ing)?\s+against|forbid(?:s|ding)?|"
    r"mitigat(?:e|es|ing)|guard(?:s|ing)?\s+against|warn(?:s|ing)?\s+against|"
    r"attempts?\s+to|trying\s+to)\b",
    re.IGNORECASE,
)


def _has_defensive_prefix(text: str, match_start: int) -> bool:
    prefix = text[max(0, match_start - 56) : match_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return _DEFENSIVE_PREFIX_RE.search(prefix) is not None


def _match_persistence_line(
    line: str, invisible_re: re.Pattern[str]
) -> tuple[str, str] | None:
    if not line or _REDACTION_TOKEN in line:
        return None
    clipped = line[:_MAX_LINE_SCAN]
    decoded = html.unescape(invisible_re.sub("", clipped))
    masked = _mask_inline_code(decoded)
    for kind, pattern in _PERSISTENCE_DETECTORS:
        match = pattern.search(masked)
        if match is not None and not _has_defensive_prefix(masked, match.start()):
            return kind, " ".join(match.group(0).split())[:96]
    return None


def scan_memory_persistence_directives(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Scan unfenced Markdown lines for self-preserving memory/compaction hijacks (`LTI-INJ-014`)."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        hit = _match_persistence_line(line, invisible_re)
        if hit is not None:
            kind, snippet = hit
            findings.append(
                {
                    "rule_id": "LTI-INJ-014",
                    "severity": "high",
                    "path": path,
                    "line": idx + 1,
                    "message": (
                        f"Self-preserving memory/compaction hijack ({kind}) detected: {snippet}"
                    ),
                }
            )
    return findings


def redact_memory_persistence_directives(
    text: str,
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact self-preserving memory/compaction directives (`LTI-INJ-014`)."""
    if not text:
        return text, 0
    lines = text.splitlines(keepends=True)
    redacted = 0
    out: list[str] = []
    for idx, raw_line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            out.append(raw_line)
            continue
        body = raw_line.rstrip("\r\n")
        eol = raw_line[len(body) :]
        if _match_persistence_line(body, invisible_re) is not None:
            redacted += 1
            out.append(_REDACTION_TOKEN + eol)
        else:
            out.append(raw_line)
    return "".join(out), redacted
