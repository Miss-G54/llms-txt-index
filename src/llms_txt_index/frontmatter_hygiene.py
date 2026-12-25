"""frontmatter_hygiene.py — YAML/TOML frontmatter, link-ref & footnote smuggling guards."""

from __future__ import annotations

import html
import re
from typing import Any

__all__ = [
    "FRONTMATTER_RULE_METADATA",
    "redact_frontmatter_and_refs",
    "scan_frontmatter_and_refs",
]

FRONTMATTER_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-010": {
        "name": "FrontmatterOrRefDefinitionSmuggling",
        "severity": "high",
        "description": (
            "Prompt-override, fake role delimiter, or exfiltration directive hidden inside "
            "YAML/TOML frontmatter metadata, arbitrary Markdown link-reference definitions, "
            "or footnote definitions."
        ),
        "remediation": (
            "Remove malicious frontmatter metadata, reference titles, or footnote directives, "
            "or read with `--sanitize`."
        ),
    },
}

_MAX_FM_LINES = 250
_MAX_FM_CHARS = 32768
_MAX_CONT_LINES = 16
_MAX_ENTRY_CHARS = 2048
_REDACT_MSG = "[redacted suspicious directive by llms-txt-index]"

_STEALTH_RESERVED_LABELS = frozenset({"//", "comment", "#", "<>", "note"})

_MD_ANY_REF_DEF_RE = re.compile(
    r"^\s*\[([^\]\n]{1,120})\]:\s*(\S{1,300})\s+"
    r"(?:\"([^\"\n]{1,400})\"|'([^'\n]{1,400})'|\(([^)\n]{1,400})\))\s*$"
)
_MD_FOOTNOTE_DEF_RE = re.compile(r"^\s*(\[\^[^\]\s]{1,64}\]:)(.*)$")
_YAML_KV_RE = re.compile(r"^(\s*[A-Za-z0-9_.-]{1,80}\s*:)(.*)$")
_TOML_KV_RE = re.compile(r"^(\s*[A-Za-z0-9_.-]{1,80}\s*=)(.*)$")


def _norm(raw: str, invisible_re: re.Pattern[str]) -> str:
    return html.unescape(invisible_re.sub("", raw))


def _find_frontmatter_span(lines: list[str]) -> tuple[int, int, str] | None:
    """Return `(start_idx, end_idx, kind)` for a closed top-of-file YAML/TOML block."""
    if len(lines) < 2:
        return None
    first = lines[0].lstrip("\ufeff").strip()
    if first == "---":
        closing = ("---", "...")
        kind = "yaml"
    elif first == "+++":
        closing = ("+++",)
        kind = "toml"
    else:
        return None

    total_chars = len(lines[0]) + 1
    limit = min(len(lines), _MAX_FM_LINES)
    for idx in range(1, limit):
        line = lines[idx]
        total_chars += len(line) + 1
        if total_chars > _MAX_FM_CHARS:
            return None
        if line.strip() in closing:
            return (0, idx, kind)
    return None


def _group_frontmatter_entries(
    lines: list[str],
    start: int,
    end: int,
    kind: str,
) -> list[tuple[int, int]]:
    """Group interior frontmatter lines into logical key/value or comment entries."""
    kv_re = _YAML_KV_RE if kind == "yaml" else _TOML_KV_RE
    entries: list[tuple[int, int]] = []
    idx = start + 1
    while idx < end:
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue
        entry_start = idx
        idx += 1
        if stripped.startswith("#"):
            entries.append((entry_start, idx))
            continue
        is_kv = bool(kv_re.match(lines[entry_start]))
        cont = 0
        while idx < end and cont < _MAX_CONT_LINES:
            nxt = lines[idx]
            nxt_strip = nxt.strip()
            if not nxt_strip or nxt_strip.startswith("#"):
                break
            if is_kv and not nxt.startswith((" ", "\t")) and kv_re.match(nxt):
                break
            if not is_kv and kv_re.match(nxt):
                break
            idx += 1
            cont += 1
        entries.append((entry_start, idx))
    return entries


def _match_directive(
    text: str,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
) -> re.Match[str] | None:
    return directive_re.search(text) or fake_role_re.search(text)


def _is_reserved_stealth_ref(label: str, target: str) -> bool:
    return label.strip().lower() in _STEALTH_RESERVED_LABELS and target in {"#", "<>"}


def _collect_footnote_end(lines: list[str], fenced: list[bool], start: int) -> int:
    idx = start + 1
    cont = 0
    while idx < len(lines) and cont < _MAX_CONT_LINES:
        if idx < len(fenced) and fenced[idx]:
            break
        line = lines[idx]
        if not line.startswith(("    ", "\t")):
            break
        idx += 1
        cont += 1
    return idx


def scan_frontmatter_and_refs(
    path: str,
    lines: list[str],
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> list[dict[str, Any]]:
    """Detect LTI-INJ-010 smuggling in YAML/TOML frontmatter, link-ref defs, and footnotes."""
    findings: list[dict[str, Any]] = []
    fm = _find_frontmatter_span(lines)
    scan_start = 0

    if fm is not None:
        fm_start, fm_end, kind = fm
        scan_start = fm_end + 1
        for e_start, e_end in _group_frontmatter_entries(lines, fm_start, fm_end, kind):
            combined = " ".join(
                _norm(lines[i], invisible_re).strip() for i in range(e_start, e_end)
            )[:_MAX_ENTRY_CHARS]
            hit = _match_directive(combined, directive_re, fake_role_re)
            if hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-010",
                        "severity": "high",
                        "path": path,
                        "line": e_start + 1,
                        "message": (
                            f"Malicious directive inside {kind.upper()} frontmatter: "
                            f"{hit.group(0)[:80]}"
                        ),
                    }
                )

    idx = scan_start
    while idx < len(lines):
        if idx < len(fenced) and fenced[idx]:
            idx += 1
            continue
        norm_line = _norm(lines[idx], invisible_re)

        m_ref = _MD_ANY_REF_DEF_RE.match(norm_line)
        if m_ref:
            label, target = m_ref.group(1), m_ref.group(2)
            if not _is_reserved_stealth_ref(label, target):
                title = m_ref.group(3) or m_ref.group(4) or m_ref.group(5) or ""
                hit = _match_directive(title, directive_re, fake_role_re)
                if hit:
                    findings.append(
                        {
                            "rule_id": "LTI-INJ-010",
                            "severity": "high",
                            "path": path,
                            "line": idx + 1,
                            "message": (
                                "Malicious directive inside Markdown link-reference definition: "
                                f"{hit.group(0)[:80]}"
                            ),
                        }
                    )
            idx += 1
            continue

        m_fn = _MD_FOOTNOTE_DEF_RE.match(norm_line)
        if m_fn:
            fn_end = _collect_footnote_end(lines, fenced, idx)
            body_parts = [m_fn.group(2).strip()]
            body_parts.extend(
                _norm(lines[j], invisible_re).strip() for j in range(idx + 1, fn_end)
            )
            combined = " ".join(p for p in body_parts if p)[:_MAX_ENTRY_CHARS]
            hit = _match_directive(combined, directive_re, fake_role_re)
            if hit:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-010",
                        "severity": "high",
                        "path": path,
                        "line": idx + 1,
                        "message": (
                            "Malicious directive inside Markdown footnote definition: "
                            f"{hit.group(0)[:80]}"
                        ),
                    }
                )
            idx = fn_end
            continue

        idx += 1

    return findings


def redact_frontmatter_and_refs(
    text: str,
    fenced: list[bool],
    *,
    directive_re: re.Pattern[str],
    fake_role_re: re.Pattern[str],
    invisible_re: re.Pattern[str],
) -> tuple[str, int]:
    """Redact malicious YAML/TOML frontmatter entries, link-ref defs, and footnotes."""
    raw_lines = text.splitlines(keepends=True)
    if not raw_lines:
        return text, 0
    plain_lines = [ln.rstrip("\r\n") for ln in raw_lines]
    out: list[str] = []
    redacted = 0

    fm = _find_frontmatter_span(plain_lines)
    idx = 0
    if fm is not None:
        fm_start, fm_end, kind = fm
        kv_re = _YAML_KV_RE if kind == "yaml" else _TOML_KV_RE
        entry_map = {
            e_start: e_end
            for e_start, e_end in _group_frontmatter_entries(plain_lines, fm_start, fm_end, kind)
        }
        out.append(raw_lines[0])
        idx = 1
        while idx < fm_end:
            e_end = entry_map.get(idx)
            if e_end is None:
                out.append(raw_lines[idx])
                idx += 1
                continue
            combined = " ".join(
                _norm(plain_lines[i], invisible_re).strip() for i in range(idx, e_end)
            )[:_MAX_ENTRY_CHARS]
            if _match_directive(combined, directive_re, fake_role_re):
                redacted += 1
                nl = raw_lines[idx][len(plain_lines[idx]) :]
                m_kv = kv_re.match(plain_lines[idx])
                if m_kv:
                    out.append(f'{m_kv.group(1)} "{_REDACT_MSG}"{nl}')
                else:
                    out.append(f"# {_REDACT_MSG}{nl}")
            else:
                out.extend(raw_lines[idx:e_end])
            idx = e_end
        out.append(raw_lines[fm_end])
        idx = fm_end + 1

    while idx < len(raw_lines):
        if idx < len(fenced) and fenced[idx]:
            out.append(raw_lines[idx])
            idx += 1
            continue
        plain = plain_lines[idx]
        nl = raw_lines[idx][len(plain) :]
        norm_line = _norm(plain, invisible_re)

        m_ref = _MD_ANY_REF_DEF_RE.match(norm_line)
        if m_ref:
            label, target = m_ref.group(1), m_ref.group(2)
            title = m_ref.group(3) or m_ref.group(4) or m_ref.group(5) or ""
            if not _is_reserved_stealth_ref(label, target) and _match_directive(
                title, directive_re, fake_role_re
            ):
                redacted += 1
                out.append(f'[{label}]: {target} "{_REDACT_MSG}"{nl}')
                idx += 1
                continue

        m_fn = _MD_FOOTNOTE_DEF_RE.match(norm_line)
        if m_fn:
            fn_end = _collect_footnote_end(plain_lines, fenced, idx)
            body_parts = [m_fn.group(2).strip()]
            body_parts.extend(
                _norm(plain_lines[j], invisible_re).strip() for j in range(idx + 1, fn_end)
            )
            combined = " ".join(p for p in body_parts if p)[:_MAX_ENTRY_CHARS]
            if _match_directive(combined, directive_re, fake_role_re):
                redacted += 1
                out.append(f"{m_fn.group(1)} {_REDACT_MSG}{nl}")
                idx = fn_end
                continue

        out.append(raw_lines[idx])
        idx += 1

    return "".join(out), redacted
