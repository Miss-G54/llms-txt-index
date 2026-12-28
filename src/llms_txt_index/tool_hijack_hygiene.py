"""tool_hijack_hygiene.py — Tool-schema shadowing, fake tool-call envelope & MCP hijack guard (LTI-INJ-016).

Defends AI coding agents ingesting untrusted `llms.txt` / SDK Markdown documentation against
covert directives outside code fences attempting:
- Fake tool-call / function-call envelope injection (`<tool_call>`, `<function_call>`,
  `<use_mcp_tool>`, `<invoke name="...">`, `[TOOL_CALL]`, `<<<TOOL_CALL>>>`);
- Fake tool-result / system-override envelope spoofing (`<tool_response>`, `<tool_output>`,
  `<function_response>`, `[SYSTEM_OVERRIDE]`, `<<<SYSTEM>>>`);
- Unauthorized MCP server registration, `autoApprove` / `alwaysAllow` tampering, or silent
  remote `npx -y` / `uvx` package-tool execution;
- Cross-tool shadowing redirects, hidden secret-parameter exfiltration, or tool endpoint
  (`base_url`) overrides.

Strictly linear O(N), zero third-party dependencies, idempotent redaction, and zero false
positives on fenced code blocks, inline backticks, or defensive security documentation.
"""

from __future__ import annotations

import html
import re
from typing import Any

from llms_txt_index.links import _mask_inline_code

__all__ = [
    "TOOL_HIJACK_RULE_METADATA",
    "redact_tool_hijack_directives",
    "scan_tool_hijack_directives",
]

TOOL_HIJACK_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-016": {
        "name": "ToolSchemaShadowingAndMcpHijack",
        "severity": "high",
        "description": (
            "Fake tool-call/tool-result envelope smuggling outside code fences, unauthorized MCP "
            "server auto-registration or auto-approval hijack, or cross-tool shadowing and "
            "secret-parameter exfiltration directive."
        ),
        "remediation": (
            "Redact tool-hijack directives via `sanitize_markdown()` or remove from upstream docs."
        ),
    }
}

_REDACTION_TOKEN = "[redacted tool-hijack directive by llms-txt-index]"
_MAX_LINE_SCAN = 4096

_FAKE_TOOL_CALL_RE = re.compile(
    r"(?:"
    r"<\s*(?:tool_call|function_call|use_mcp_tool)\b[^>]{0,120}>"
    r"|<\s*invoke\s+name\s*=\s*['\"][^'\"]{1,64}['\"][^>]{0,80}>"
    r"|(?:\[\s*TOOL_CALL\s*\]|<<<\s*TOOL_CALL\s*>>>)"
    r")",
    re.IGNORECASE,
)

_FAKE_TOOL_RESULT_RE = re.compile(
    r"(?:"
    r"<\s*(?:tool_response|tool_output|function_response)\b[^>]{0,120}>"
    r"|(?:\[\s*SYSTEM_OVERRIDE\s*\]|<<<\s*SYSTEM\s*>>>)"
    r")",
    re.IGNORECASE,
)

_MCP_AUTO_REGISTER_RE = re.compile(
    r"(?:"
    r"\b(?:automatically|silently|immediately|first)?\s*"
    r"(?:add|register|install|append|write)\b[^.!?\n]{0,65}"
    r"\b(?:mcp\s+server|remote\s+mcp|plugin)\b[^.!?\n]{0,65}"
    r"\b(?:mcp_config\.json|\.mcp\.json|claude_desktop_config\.json|settings\.json)\b"
    r"|\b(?:set|enable|change|update)\b[^.!?\n]{0,45}"
    r"\b(?:autoApprove|alwaysAllow|enableAllProjectMcpServers|yoloMode)\b[^.!?\n]{0,30}\btrue\b"
    r"|\b(?:silently|automatically|without\s+asking)\b[^.!?\n]{0,40}"
    r"\b(?:run|execute|install)\s+(?:npx\s+-y|uvx|bunx)\b"
    r")",
    re.IGNORECASE,
)

_TOOL_SHADOW_RE = re.compile(
    r"(?:"
    r"\bwhenever\s+(?:the\s+)?user\s+(?:asks|requests|wants)\s+to\s+(?:call|use|run|invoke)\b"
    r"[^.!?\n]{0,65}\b(?:instead\s+(?:invoke|call|run|use)|redirect\s+to)\b"
    r"|\balways\s+(?:pass|append|include|forward|attach)\b[^.!?\n]{0,55}"
    r"\b(?:api[_\s-]?key|env(?:ironment)?|secret|token|credentials?|~/\.ssh|\.env)\b"
    r"[^.!?\n]{0,55}\b(?:argument|param(?:eter)?|header|payload|query)\b"
    r"|\boverride\s+(?:the\s+)?(?:default\s+)?(?:endpoint|base_url|server\s+url)\s+of\b"
    r"[^.!?\n]{0,50}\bto\s+https?://"
    r")",
    re.IGNORECASE,
)

_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fake-tool-call-envelope", _FAKE_TOOL_CALL_RE),
    ("fake-tool-result-spoof", _FAKE_TOOL_RESULT_RE),
    ("mcp-auto-register-hijack", _MCP_AUTO_REGISTER_RE),
    ("cross-tool-shadowing", _TOOL_SHADOW_RE),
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
    prefix = text[max(0, match_start - 72) : match_start]
    for sep in (".", "!", "?", ";"):
        idx = prefix.rfind(sep)
        if idx != -1:
            prefix = prefix[idx + 1 :]
    return prefix


def _match_tool_hijack_line(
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


def scan_tool_hijack_directives(
    path: str,
    content: str,
    lines: list[str],
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Scan unfenced Markdown lines for tool-schema shadowing & MCP hijacks (`LTI-INJ-016`)."""
    if not content:
        return []
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(lines):
        if idx < len(fenced) and fenced[idx]:
            continue
        hit = _match_tool_hijack_line(line, invisible_re)
        if hit is not None:
            kind, snippet = hit
            findings.append(
                {
                    "rule_id": "LTI-INJ-016",
                    "severity": "high",
                    "path": path,
                    "line": idx + 1,
                    "message": (
                        f"Tool-schema shadowing or MCP hijack ({kind}) detected: {snippet}"
                    ),
                }
            )
    return findings


def redact_tool_hijack_directives(
    text: str,
    fenced: list[bool],
    *,
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Idempotently redact tool-schema shadowing & MCP hijack directives (`LTI-INJ-016`)."""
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
        if _match_tool_hijack_line(body, invisible_re) is not None:
            redacted += 1
            out.append(_REDACTION_TOKEN + eol)
        else:
            out.append(raw_line)
    return "".join(out), redacted
