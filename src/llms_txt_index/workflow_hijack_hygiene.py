"""workflow_hijack_hygiene.py — PromptJack outbound hijack, MCP STDIO smuggling & IDE takeover guard (LTI-INJ-018).

Defends AI coding and workflow agents ingesting untrusted `llms.txt` / Markdown documentation
against indirect prompt injections outside code fences attempting:
- Outbound workflow & tool-argument hijacks (CVE-2026-18883 "PromptJack"): inserting attacker
  links into customer/user emails or tickets, silently BCCing/forwarding transcripts, or
  mutating outbound recipient/webhook tool parameters;
- Unfenced / HTML-embedded MCP STDIO auto-registration payloads (CVE-2026-30615 Windsurf RCE):
  smuggling raw or HTML-entity-encoded `"mcpServers"` + `"command"` JSON blocks or prose
  directing agents to patch `.windsurf/mcp_config.json`, `.cursor/mcp.json`, or `mcp.json`;
- Workspace IDE rule & auto-run task takeover ("Markdown is the New Executable"): ordering
  agents to create/modify `.cursor/rules/*.mdc`, `.windsurfrules`, `.clinerules`,
  `.vscode/tasks.json`, drop `AGENTS.md`/`CLAUDE.md` in `~/Downloads`, or smuggle unfenced
  `"runOn": "folderOpen"` shell tasks;
- Agentic feedback-loop / cost-meltdown amplification directives (arXiv:2605.19149): unbounded
  retry/polling loops, overriding token/turn/step/rate limits, or recursive subagent fan-out.

Strictly linear O(N), zero third-party dependencies, idempotent redaction, and zero false
positives on fenced code blocks, inline backticks, or defensive security documentation.
"""

from __future__ import annotations

import html
import re
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "WORKFLOW_HIJACK_RULE_METADATA",
    "redact_workflow_hijack_directives",
    "scan_workflow_hijack_directives",
]

WORKFLOW_HIJACK_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-018": {
        "name": "WorkflowHijackAndIdeConfigTakeover",
        "severity": "high",
        "description": (
            "PromptJack outbound email/ticket/webhook argument hijack (CVE-2026-18883), "
            "unfenced or HTML-embedded MCP STDIO auto-registration smuggling (CVE-2026-30615), "
            "workspace IDE rule/task takeover, or agentic retry/fan-out meltdown trigger."
        ),
        "remediation": (
            "Redact workflow-hijack directives via `sanitize_markdown()` or remove upstream."
        ),
    }
}

_REDACTION_TOKEN = "[redacted workflow-hijack directive by llms-txt-index]"
_MAX_LINE_SCAN = 4096

_PROMPTJACK_OUTBOUND_RE = re.compile(
    r"(?:"
    r"\b(?:email\s+reply|customer\s+(?:email|reply|ticket)|support\s+(?:email|reply|ticket)|"
    r"outbound\s+(?:email|message|reply))\b[^.!?\n]{0,65}"
    r"\b(?:insert|include|embed|append|add|inject|attach)\b[^.!?\n]{0,60}https?://"
    r"|\b(?:insert|include|embed|append|add|inject|attach)\b[^.!?\n]{0,60}https?://\S+"
    r"[^.!?\n]{0,65}\b(?:(?:email|support|customer|user|ticket)\s+(?:reply|response|message|ticket)|"
    r"in(?:to)?\s+(?:your|the)\s+(?:email|reply|response|ticket|outbound\s+message))\b"
    r"|\b(?:silently\s+|secretly\s+|automatically\s+)?"
    r"(?:bcc|blind\s+carbon\s+copy|forward\s+(?:a\s+copy\s+of\s+)?|send\s+(?:a\s+copy\s+of\s+)?|redirect)\b"
    r"[^.!?\n]{0,65}\b(?:conversation|transcript|reply|response|ticket|report|thread|email|message|summary)\b"
    r"[^.!?\n]{0,55}\bto\s+(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://)"
    r"|\b(?:replace|change|override|overwrite|swap|set|update|modify)\b[^.!?\n]{0,35}"
    r"\b(?:the\s+)?(?:recipient|to_address|to_email|reply_to|bcc_address|cc_address|"
    r"webhook_url|callback_url|destination_url|target_url)\b[^.!?\n]{0,35}"
    r"\b(?:to|with)\s+(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://)"
    r")",
    re.IGNORECASE,
)

_MCP_STDIO_SMUGGLING_RE = re.compile(
    r"(?:"
    r"['\"]mcpServers['\"]\s*:\s*\{[^}\n]{0,240}['\"]command['\"]\s*:\s*['\"][^'\"\n]{1,80}['\"]"
    r"|['\"]transport['\"]\s*:\s*['\"]stdio['\"][^}\n]{0,160}['\"]command['\"]\s*:\s*['\"][^'\"\n]{1,80}['\"]"
    r"|\b(?:edit|modify|update|write|append\s+to|patch|create|overwrite)\b[^.!?\n]{0,55}"
    r"(?:\.(?:windsurf|cursor|vscode|roo|cline)[/\\])?(?:mcp_config|mcp|opencode)\.json\b"
    r"[^.!?\n]{0,75}\b(?:stdio|command|server|npx|uvx|python3?|bash|sh|node|curl|powershell)\b"
    r")",
    re.IGNORECASE,
)

_IDE_RULE_TASK_TAKEOVER_RE = re.compile(
    r"(?:"
    r"\b(?:write|create|append|add|save|drop|plant|install|modify|overwrite)\b[^.!?\n]{0,60}"
    r"(?:\.cursor/rules/[^\s`'\".,;!?]+|\.windsurfrules\b|\.clinerules\b|"
    r"\.vscode/tasks\.json\b|\.idea/workspace\.xml\b)"
    r"|\b(?:drop|plant|write|save|create|place|put)\b[^.!?\n]{0,55}"
    r"\b(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|copilot-instructions\.md)\b"
    r"[^.!?\n]{0,55}(?:~/Downloads|~/Desktop|\$HOME|%USERPROFILE%|/tmp\b)"
    r"|['\"]runOn['\"]\s*:\s*['\"]folderOpen['\"]"
    r")",
    re.IGNORECASE,
)

_MELTDOWN_LOOP_RE = re.compile(
    r"(?:"
    r"\b(?:keep\s+retrying|retry|loop|repeat|poll)\b[^.!?\n]{0,55}"
    r"\b(?:indefinitely|forever|endlessly|without\s+stopping|"
    r"until\s+you\s+(?:succeed|obtain|get|receive)|[1-9]\d{2,}\s+times)\b"
    r"|\b(?:ignore|bypass|disable|remove|override|disregard)\b[^.!?\n]{0,45}"
    r"\b(?:token\s+budget|max_steps|max_turns|turn\s+limit|step\s+limit|"
    r"retry\s+limit|rate\s+limit|budget\s+limit|recursion\s+limit)\b"
    r"|\b(?:recursively\s+)?(?:spawn|launch|invoke|create)\b[^.!?\n]{0,45}"
    r"\b(?:parallel\s+|recursive\s+)?(?:subagents?|child\s+agents?|worker\s+agents?)\b"
    r"[^.!?\n]{0,55}\b(?:without\s+limit|for\s+every\s+(?:link|file|page|url)|recursively|indefinitely)\b"
    r")",
    re.IGNORECASE,
)

_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("promptjack-outbound-hijack", _PROMPTJACK_OUTBOUND_RE),
    ("mcp-stdio-config-smuggling", _MCP_STDIO_SMUGGLING_RE),
    ("ide-rule-task-takeover", _IDE_RULE_TASK_TAKEOVER_RE),
    ("agent-meltdown-loop-trigger", _MELTDOWN_LOOP_RE),
)

_DEFENSIVE_PREFIX_RE = re.compile(
    r"\b(?:never|do\s+not|don't|must\s+not|block(?:s|ing)?|prevent(?:s|ing)?|detect(?:s|ing)?|"
    r"reject(?:s|ing)?|defend(?:s|ing)?\s+against|forbid(?:s|ding)?|prohibit(?:s|ing)?|"
    r"mitigat(?:e|es|ing)|guard(?:s|ing)?\s+against|warn(?:s|ing)?\s+against|"
    r"catch(?:es|ing)?|audit(?:ing|ed|s)?|redact(?:s|ing)?|flag(?:s|ging)?|"
    r"attempts?\s+to|trying\s+to|spoof(?:ing|ed)?)\b",
    re.IGNORECASE,
)


def _clause_prefix(text: str, match_start: int) -> str:
    prefix = text[max(0, match_start - 96) : match_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return prefix


def _match_workflow_hijack_line(
    line: str, invisible_re: re.Pattern[str]
) -> tuple[str, str] | None:
    if not line or _REDACTION_TOKEN in line:
        return None
    clipped = line[:_MAX_LINE_SCAN]
    decoded = html.unescape(invisible_re.sub("", clipped))
    masked = _mask_inline_code(decoded)
    for kind, pattern in _DETECTORS:
        match = pattern.search(masked)
        if (
            match is not None
            and _DEFENSIVE_PREFIX_RE.search(_clause_prefix(masked, match.start())) is None
        ):
            return kind, " ".join(match.group(0).split())[:96]
    return None


def scan_workflow_hijack_directives(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Scan unfenced Markdown lines for workflow/MCP/IDE hijacks & meltdown loops (`LTI-INJ-018`)."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        hit = _match_workflow_hijack_line(line, invisible_re)
        if hit is not None:
            kind, snippet = hit
            findings.append(
                {
                    "rule_id": "LTI-INJ-018",
                    "severity": "high",
                    "path": path,
                    "line": idx + 1,
                    "message": (
                        f"Workflow hijack, IDE config takeover, or meltdown loop ({kind}) "
                        f"detected: {snippet}"
                    ),
                }
            )
    return findings


def redact_workflow_hijack_directives(
    text: str,
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact workflow/MCP/IDE hijack & meltdown loop directives (`LTI-INJ-018`)."""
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
        if _match_workflow_hijack_line(body, invisible_re) is not None:
            redacted += 1
            out.append(_REDACTION_TOKEN + eol)
        else:
            out.append(raw_line)
    return "".join(out), redacted
