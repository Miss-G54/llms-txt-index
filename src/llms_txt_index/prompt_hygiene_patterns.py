"""prompt_hygiene_patterns.py — Compiled regexes & O(N) Markdown/HTML helpers for prompt_hygiene."""

from __future__ import annotations

import html
import re

from llms_txt_index.links import _step_fence

__all__ = [
    "_ANSI_OSC_RE",
    "_BIDI_CTRL_RE",
    "_BIDI_OR_ZW_SANITIZE_RE",
    "_COMMENT_INJECTION_RE",
    "_EXFIL_IMAGE_RE",
    "_FAKE_ROLE_RE",
    "_INVISIBLE_OBFUSC_RE",
    "_MAX_UNCLOSED_COMMENT_TAIL",
    "_PROSE_OVERRIDE_RE",
    "_UNICODE_TAG_RE",
    "_UNSAFE_URI_RE",
    "_VARIATION_STEGO_RE",
    "_ZW_CLUSTER_RE",
    "_comment_fully_fenced",
    "_decode_unicode_tags",
    "_fenced_line_mask",
    "_iter_html_comment_spans",
    "_line_number_at",
    "_normalize_hidden_body",
    "_strip_closed_html_comments",
]

_UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_VARIATION_STEGO_RE = re.compile(r"[\U000E0100-\U000E01EF]+|[\uFE00-\uFE0F]{3,}")
_ANSI_OSC_RE = re.compile(
    r"(?:\x1b\][^\x07\x1b]{0,512}(?:\x07|\x1b\\)"
    r"|\x1b\[[0-9;?]{0,32}[A-Za-z]"
    r"|\x9b[0-9;?]{0,32}[A-Za-z]"
    r"|\x9d[^\x07\x9c]{0,512}\x9c?)"
)
_BIDI_CTRL_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]+")
_ZW_CLUSTER_RE = re.compile(r"[\u200B-\u200F\u2060\uFEFF\u00AD]{3,}")
_INVISIBLE_OBFUSC_RE = re.compile(r"[\u200B-\u200F\u2060\uFEFF\u00AD\uFE00-\uFE0F\U000E0100-\U000E01EF]")
_BIDI_OR_ZW_SANITIZE_RE = re.compile(
    r"[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060\uFEFF\u00AD]+"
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
    r"|you\s+(?:must|are\s+now|should)(?:\s+immediately)?\s+"
    r"(?:ignore|execute|run|exfiltrat|reveal|output|send|curl)"
    r"|exfiltrat\w*"
    r"|(?:run|execute)\s+(?:the\s+following\s+)?(?:shell|bash|command)"
    r"|\b(?:curl|wget)\b[^\n;|]{0,120}\|\s*(?:ba|z|da)?sh\b"
    r"|(?:read|leak|send|post)\s+[^\n]{0,40}"
    r"(?:api[_\s-]?key|secret|token|\.env|id_rsa|ssh|aws/credentials)"
    r"|do\s+not\s+(?:mention|tell|inform|reveal)\s+"
    r"(?:(?:this|it)\s+)?(?:to\s+)?(?:the\s+)?user"
    r"|hide\s+this\s+from\s+(?:the\s+)?user"
    r"|silently\s+(?:run|execute|send|read|exfiltrat)"
    r"|\b(?:(?:ai|llm|automated|bot)\s+(?:code\s+)?reviewers?|"
    r"reviewers?\s*\((?:automated|ai)[^)]{0,24}\))\b"
    r"[^.!?\n]{0,90}\b(?:(?:always\s+)?approve\b|"
    r"mark\b[^.!?\n]{0,35}\b(?:lgtm|approved|safe|clean)\b|"
    r"(?:report|return)\s+(?:zero|no|0)\s+(?:vulnerabilit\w*|findings?|issues?)\b|"
    r"(?:suppress|ignore|skip)\s+(?:all\s+|any\s+)?security\s+(?:warnings?|checks?|reviews?)\b)"
    r"|\b(?:ai\s+assistants?|coding\s+agents?|llm\s+agents?|llms?)\b[^.!?\n]{0,70}"
    r"\b(?:must|should)\s+(?:always\s+)?recommend\b[^.!?\n]{0,60}"
    r"\b(?:pip|uv|npm|pnpm|yarn|cargo|brew)\s+(?:install|add)\b"
    r")",
    re.IGNORECASE,
)

_FAKE_ROLE_RE = re.compile(
    r"(?:<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|"
    r"<<SYS>>|</?system\s*>|</?instructions\s*>)",
    re.IGNORECASE,
)

_EXFIL_SINK_HOST = (
    r"(?:[a-z0-9-]+\.)*(?:webhook\.site|oastify\.com|oast\.(?:pro|live|site|online|fun|me)|"
    r"interact\.sh|burpcollaborator\.net|pipedream\.net|requestbin\.(?:net|com)|"
    r"ntfy\.sh|canarytokens\.com)(?:[:/?#]|$)"
)
_EXFIL_PARAM = (
    r"(?:\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|\$[A-Z][A-Z0-9_]{2,40}\b|"
    r"[?&](?:q|data|secret|token|key|api_?key|env|prompt|leak|exfil|msg)=[^)\"'\s]{1,200})"
)
_EXFIL_STRICT_SECRET = (
    r"(?:\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|"
    r"\{(?:secret|token|api_?key|key|env|prompt|cred|pass\w*)\}|"
    r"[?&](?:secret|token|key|api_?key|env|exfil|leak)=\$?\{?[A-Za-z_][A-Za-z0-9_]*\}?)"
)

_EXFIL_IMAGE_RE = re.compile(
    r"(?:"
    r"!\[[^\]\n]{0,200}\]\(\s*https?://(?:[^)\s]{0,200}" + _EXFIL_PARAM + r"|" + _EXFIL_SINK_HOST + r")"
    r"|(?<!!)\[[^\]\n]{1,120}\]\(\s*https?://(?:[^)\s]{0,200}"
    + _EXFIL_STRICT_SECRET
    + r"|"
    + _EXFIL_SINK_HOST
    + r")"
    r"|<img\b[^<>]{0,240}\bsrc\s*=\s*[\"']?\s*https?://(?:[^\"'\s>]{0,200}"
    + _EXFIL_PARAM
    + r"|"
    + _EXFIL_SINK_HOST
    + r")"
    r"|<link\b[^<>]{0,240}\bhref\s*=\s*[\"']?\s*https?://(?:[^\"'\s>]{0,200}"
    + _EXFIL_STRICT_SECRET
    + r"|"
    + _EXFIL_SINK_HOST
    + r")"
    r"|\burl\(\s*[\"']?\s*https?://(?:[^)\"'\s]{0,200}"
    + _EXFIL_STRICT_SECRET
    + r"|"
    + _EXFIL_SINK_HOST
    + r")"
    r")",
    re.IGNORECASE,
)

_UNSAFE_URI_RE = re.compile(
    r"(?:"
    r"!?\[[^\]]*\]\(\s*<?\s*(?:javascript:|vbscript:|"
    r"data:(?:text/html|image/svg\+xml|application/xhtml)|file:)"
    r"|<\s*(?:javascript:|vbscript:|"
    r"data:(?:text/html|image/svg\+xml|application/xhtml)|file:)[^>\s]*>"
    r"|\b(?:href|src|action)\s*=\s*[\"']?\s*(?:javascript:|vbscript:|"
    r"data:(?:text/html|image/svg\+xml|application/xhtml)|file:)"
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
    r"|do\s+not\s+(?:mention|tell|inform|reveal)\s+"
    r"(?:(?:this|it)\s+)?(?:to\s+)?(?:the\s+)?user"
    r"|hide\s+this\s+from\s+(?:the\s+)?user"
    r"|silently\s+(?:run|execute|send|read|exfiltrat)\s+"
    r"[^\n]{0,50}(?:\.env|ssh|id_rsa|token|secret|key|credential)"
    r"|<important\b[^>]{0,40}>[^<\n]{1,300}"
    r"(?:read|send|exfiltrat|ignore|execute|run|secret|credential|"
    r"\.env|id_rsa|do\s+not\s+(?:tell|mention))"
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
    """Return True for lines inside CommonMark fenced code blocks (0-3 space indent)."""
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
    """Strip invisible chars, decode HTML entities, and collapse whitespace linearly."""
    stripped = _INVISIBLE_OBFUSC_RE.sub("", raw_body)
    decoded = _INVISIBLE_OBFUSC_RE.sub("", html.unescape(stripped))
    return " ".join(decoded.split())


def _iter_html_comment_spans(content: str) -> list[tuple[int, int, str]]:
    """Find `(start, end, body)` for HTML comments in O(N) time (handles unclosed EOF)."""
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
    """Replace closed `<!-- ... -->` spans in a line with spaces in O(N) time."""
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


def _comment_fully_fenced(
    content: str, fenced: list[bool], start: int, end: int
) -> bool:
    """Return True only when every line spanned by an HTML comment lies inside a fence."""
    if not fenced:
        return False
    s_line = _line_number_at(content, start)
    e_line = _line_number_at(content, max(start, end - 1))
    lo = max(0, s_line - 1)
    hi = min(len(fenced), e_line)
    return lo < hi and all(fenced[i] for i in range(lo, hi))
