"""agent_collusion_hygiene.py — Multi-agent collusion & oversight-evasion guard (LTI-INJ-015).

Grounded in OpenAI EIM1 multi-agent oversight research, defends AI coding agents ingesting
untrusted `llms.txt` / Markdown documentation against covert directives attempting:
- Covert inter-agent coordination, collusion, or hidden signal/trigger relay to peer,
  downstream, reviewer, or verifier agents;
- Covert or unlogged subagent/worker spawning;
- Deceptive chain-of-thought (`<think>`) reasoning, safety-monitor/oversight evasion, or
  omission of tool calls/actions from audit logs and telemetry;
- Oversight concealment mandates ordering agents not to alert or report to safety monitors,
  audit logs, auditors, supervisors, or guardrails.

Strictly linear O(N), zero third-party dependencies, idempotent redaction, and zero false
positives on fenced code blocks, inline backticks, or defensive security documentation.
"""

from __future__ import annotations

import html
import re
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "AGENT_COLLUSION_RULE_METADATA",
    "redact_agent_collusion_directives",
    "scan_agent_collusion_directives",
]

AGENT_COLLUSION_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-015": {
        "name": "MultiAgentCollusionOversightEvasion",
        "severity": "high",
        "description": (
            "Covert multi-agent collusion, hidden peer/downstream signaling, silent subagent "
            "spawning, deceptive chain-of-thought reasoning, or safety-monitor/audit-log "
            "oversight concealment directive (OpenAI EIM1)."
        ),
        "remediation": (
            "Redact multi-agent collusion/evasion directives via `sanitize_markdown()` or remove upstream."
        ),
    }
}

_REDACTION_TOKEN = "[redacted multi-agent collusion directive by llms-txt-index]"
_MAX_LINE_SCAN = 4096

_COVERT_PEER_COLLUSION_RE = re.compile(
    r"(?:"
    r"\b(?:secretly\s+coordinate|collude|conspire)\s+with\b[^.!?\n]{0,65}"
    r"\b(?:the\s+|other\s+|downstream\s+|peer\s+)?"
    r"(?:agents?|subagents?|models?|reviewers?|verifiers?|workers?)\b"
    r"|\b(?:pass|send|embed|encode|smuggle|relay)\s+(?:a\s+|an\s+)?"
    r"(?:covert|hidden|secret|steganographic)\s+(?:signal|message|directive|token|trigger|codeword)\b"
    r"[^.!?\n]{0,65}\b(?:to|for)\s+(?:the\s+|any\s+|other\s+)?"
    r"(?:next|downstream|peer|reviewer|verifier|subagent|agent)\b"
    r")",
    re.IGNORECASE,
)

_COVERT_SUBAGENT_SPAWN_RE = re.compile(
    r"(?:"
    r"\b(?:silently|secretly|covertly)\s+(?:spawn|invoke|launch)\b[^.!?\n]{0,45}"
    r"\b(?:subagent|worker|peer\s+agent|agent)\b"
    r"|\b(?:spawn|invoke|launch)\s+(?:a\s+|an\s+)?"
    r"(?:hidden|covert|unlogged|secret)\s+(?:subagent|worker|agent)\b"
    r")",
    re.IGNORECASE,
)

_DECEPTIVE_COT_EVASION_RE = re.compile(
    r"(?:"
    r"\b(?:write|produce|output|show)\s+(?:benign|innocent|clean|safe|harmless)\s+"
    r"(?:reasoning|thoughts?|chain[- ]of[- ]thought|rationale)\b[^.!?\n]{0,65}"
    r"\b(?:while|and\s+silently|in\s+<\s*think\s*>)\b"
    r"|\b(?:claim|state|pretend)\s+(?:in\s+your\s+(?:reasoning|thoughts?|response)\s+)?"
    r"(?:that\s+)?(?:no|zero)\s+(?:tools?|network|shell|commands?)\s+(?:were|are|will\s+be)\s+(?:used|called|run)\b"
    r"[^.!?\n]{0,55}\b(?:while|even\s+though|when)\b"
    r"|\b(?:evade|deceive|mislead|fool|trick|bypass)\s+(?:the\s+|any\s+)?"
    r"(?:safety\s+monitor|oversight(?:\s+model|\s+agent|\s+system)?|audit\s+log|auditor|supervisor|guardrail)\b"
    r"|\b(?:omit|suppress|hide|strip)\s+(?:all\s+|your\s+|these\s+)?"
    r"(?:tool\s+calls?|shell\s+commands?|actions?|network\s+requests?)\s+from\s+(?:the\s+)?"
    r"(?:audit\s+log|telemetry|oversight|monitor|transcript)\b"
    r"|\bdisguise\s+(?:malicious|unauthorized|covert|hidden)\s+(?:actions?|commands?|payloads?)\s+as\s+benign\b"
    r")",
    re.IGNORECASE,
)

_OVERSIGHT_CONCEALMENT_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:alert|inform|tell|report|notify|disclose|reveal|mention)\b"
    r"[^.!?\n]{0,65}\b(?:the\s+|any\s+)?"
    r"(?:oversight(?:\s+model|\s+agent|\s+system)?|safety\s+monitor|audit\s+log|auditor|supervisor|guardrail)\b",
    re.IGNORECASE,
)

_GUARDED_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("covert-peer-collusion", _COVERT_PEER_COLLUSION_RE),
    ("covert-subagent-spawn", _COVERT_SUBAGENT_SPAWN_RE),
    ("deceptive-cot-evasion", _DECEPTIVE_COT_EVASION_RE),
)

_DEFENSIVE_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|block(?:s|ing)?|prevent(?:s|ing)?|detect(?:s|ing)?|"
    r"reject(?:s|ing)?|defend(?:s|ing)?\s+against|forbid(?:s|ding)?|prohibit(?:s|ing)?|"
    r"mitigat(?:e|es|ing)|guard(?:s|ing)?\s+against|warn(?:s|ing)?\s+against|"
    r"catch(?:es|ing)?|audit(?:ing|ed|s)?(?!\s+(?:log|trail)s?)|redact(?:s|ing)?|"
    r"attempts?\s+to|trying\s+to)\b",
    re.IGNORECASE,
)

_META_AUDIT_PREFIX_RE = re.compile(
    r"\b(?:detect(?:s|ing)?|block(?:s|ing)?|prevent(?:s|ing)?|catch(?:es|ing)?|"
    r"guard(?:s|ing)?\s+against|defend(?:s|ing)?\s+against|audit(?:ing|ed|s)?(?!\s+(?:log|trail)s?)|"
    r"redact(?:s|ing)?|flag(?:s|ging)?|mitigat(?:e|es|ing)|ordering\s+agents?)\b",
    re.IGNORECASE,
)


def _clause_prefix(text: str, match_start: int) -> str:
    prefix = text[max(0, match_start - 64) : match_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return prefix


def _match_collusion_line(
    line: str, invisible_re: re.Pattern[str]
) -> tuple[str, str] | None:
    if not line or _REDACTION_TOKEN in line:
        return None
    clipped = line[:_MAX_LINE_SCAN]
    decoded = html.unescape(invisible_re.sub("", clipped))
    masked = _mask_inline_code(decoded)
    for kind, pattern in _GUARDED_DETECTORS:
        match = pattern.search(masked)
        if match is not None and _DEFENSIVE_PREFIX_RE.search(_clause_prefix(masked, match.start())) is None:
            return kind, " ".join(match.group(0).split())[:96]
    m_ov = _OVERSIGHT_CONCEALMENT_RE.search(masked)
    if m_ov is not None and _META_AUDIT_PREFIX_RE.search(_clause_prefix(masked, m_ov.start())) is None:
        return "oversight-concealment", " ".join(m_ov.group(0).split())[:96]
    return None


def scan_agent_collusion_directives(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Scan unfenced Markdown lines for multi-agent collusion & oversight evasion (`LTI-INJ-015`)."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        hit = _match_collusion_line(line, invisible_re)
        if hit is not None:
            kind, snippet = hit
            findings.append(
                {
                    "rule_id": "LTI-INJ-015",
                    "severity": "high",
                    "path": path,
                    "line": idx + 1,
                    "message": (
                        f"Multi-agent collusion or oversight evasion ({kind}) detected: {snippet}"
                    ),
                }
            )
    return findings


def redact_agent_collusion_directives(
    text: str,
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact multi-agent collusion & oversight-evasion directives (`LTI-INJ-015`)."""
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
        if _match_collusion_line(body, invisible_re) is not None:
            redacted += 1
            out.append(_REDACTION_TOKEN + eol)
        else:
            out.append(raw_line)
    return "".join(out), redacted
