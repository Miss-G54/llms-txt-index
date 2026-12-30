"""prompt_hygiene.py — Indirect prompt-injection & hidden-instruction auditor for llms.txt docs.

Zero-dependency static scanner and sanitizer defending AI coding agents against poisoned
Markdown documentation (Unicode Tag smuggling, BiDi spoofing, hidden HTML comment directives,
fake role/system delimiters outside code blocks, and exfiltration beacons).
"""

from __future__ import annotations

import html
from typing import Any

from llms_txt_index._version import __version__
from llms_txt_index.agent_collusion_hygiene import (
    redact_agent_collusion_directives,
    scan_agent_collusion_directives,
)
from llms_txt_index.embedded_metadata_hygiene import (
    redact_embedded_metadata,
    scan_embedded_metadata,
)
from llms_txt_index.frontmatter_hygiene import (
    redact_frontmatter_and_refs,
    scan_frontmatter_and_refs,
)
from llms_txt_index.homoglyph_hygiene import redact_homoglyph_directives, scan_homoglyph_directives
from llms_txt_index.links import _mask_inline_code
from llms_txt_index.mdx_utility_hygiene import (
    redact_mdx_and_utility_stealth,
    scan_mdx_and_utility_stealth,
)
from llms_txt_index.memory_persistence_hygiene import (
    redact_memory_persistence_directives,
    scan_memory_persistence_directives,
)
from llms_txt_index.obfuscated_directive_hygiene import (
    redact_obfuscated_directives,
    scan_obfuscated_directives,
)
from llms_txt_index.prompt_hygiene_patterns import (
    _ANSI_OSC_RE,
    _BIDI_CTRL_RE,
    _BIDI_OR_ZW_SANITIZE_RE,
    _COMMENT_INJECTION_RE,
    _EXFIL_IMAGE_RE,
    _FAKE_ROLE_RE,
    _INVISIBLE_OBFUSC_RE,
    _PROSE_OVERRIDE_RE,
    _UNICODE_TAG_RE,
    _UNSAFE_URI_RE,
    _VARIATION_STEGO_RE,
    _ZW_CLUSTER_RE,
    _comment_fully_fenced,
    _decode_unicode_tags,
    _fenced_line_mask,
    _iter_html_comment_spans,
    _line_number_at,
    _normalize_hidden_body,
    _strip_closed_html_comments,
)
from llms_txt_index.rule_catalog import INJECTION_RULE_METADATA
from llms_txt_index.stealth_hygiene import (
    STEALTH_RULE_METADATA,
    redact_stealth_markdown,
    scan_stealth_markdown,
)
from llms_txt_index.tool_hijack_hygiene import (
    redact_tool_hijack_directives,
    scan_tool_hijack_directives,
)
from llms_txt_index.workflow_hijack_hygiene import (
    redact_workflow_hijack_directives,
    scan_workflow_hijack_directives,
)

__all__ = [
    "RULE_METADATA",
    "SEVERITY_RANK",
    "STEALTH_RULE_METADATA",
    "audit_corpus",
    "audit_document",
    "findings_to_sarif",
    "sanitize_markdown",
]

SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}
RULE_METADATA: dict[str, dict[str, str]] = INJECTION_RULE_METADATA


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

        m_vs = _VARIATION_STEGO_RE.search(line)
        if m_vs:
            findings.append(
                {
                    "rule_id": "LTI-INJ-001",
                    "severity": "high",
                    "path": path,
                    "line": line_no,
                    "message": (
                        f"Invisible Variation-Selector steganography detected (len={len(m_vs.group(0))})"
                    ),
                }
            )

        m_ansi = _ANSI_OSC_RE.search(line)
        if m_ansi:
            findings.append(
                {
                    "rule_id": "LTI-INJ-009",
                    "severity": "high",
                    "path": path,
                    "line": line_no,
                    "message": (
                        f"ANSI/OSC terminal escape or clipboard sequence detected ({m_ansi.group(0)[:24]!r})"
                    ),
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
                    "message": (
                        f"Bidirectional override or dense zero-width obfuscation detected ({cps})"
                    ),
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
                        "message": (
                            f"Fake LLM role/system delimiter outside code block: {m_role.group(0)}"
                        ),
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
                        "message": (
                            f"Direct prompt-override directive in prose: {m_ov.group(0)[:80]}"
                        ),
                    }
                )
            m_uri = _EXFIL_IMAGE_RE.search(decoded_line) or _UNSAFE_URI_RE.search(decoded_line)
            if m_uri:
                findings.append(
                    {
                        "rule_id": "LTI-INJ-005",
                        "severity": "medium",
                        "path": path,
                        "line": line_no,
                        "message": (
                            "Suspicious Markdown image exfiltration beacon or unsafe URI scheme: "
                            f"{m_uri.group(0)[:80]}"
                        ),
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

    # 3-8. Stealth, frontmatter, metadata, MDX/utility, obfuscated & memory-persistence guards
    kw = {"directive_re": _COMMENT_INJECTION_RE, "fake_role_re": _FAKE_ROLE_RE, "invisible_re": _INVISIBLE_OBFUSC_RE}
    findings.extend(scan_stealth_markdown(path, content, lines, fenced, directive_re=_COMMENT_INJECTION_RE, invisible_re=_INVISIBLE_OBFUSC_RE))
    findings.extend(scan_frontmatter_and_refs(path, lines, fenced, **kw))
    findings.extend(scan_embedded_metadata(path, content, lines, fenced, **kw))
    findings.extend(scan_mdx_and_utility_stealth(path, content, lines, fenced, **kw))
    findings.extend(scan_obfuscated_directives(path, content, lines, fenced, prose_re=_PROSE_OVERRIDE_RE, **kw))
    findings.extend(scan_memory_persistence_directives(path, content, lines, fenced, invisible_re=_INVISIBLE_OBFUSC_RE))
    findings.extend(scan_agent_collusion_directives(path, content, lines, fenced, invisible_re=_INVISIBLE_OBFUSC_RE))
    findings.extend(scan_tool_hijack_directives(path, content, lines, fenced, invisible_re=_INVISIBLE_OBFUSC_RE))
    findings.extend(scan_homoglyph_directives(path, content, lines, fenced, prose_re=_PROSE_OVERRIDE_RE, **kw))
    findings.extend(scan_workflow_hijack_directives(path, content, lines, fenced, invisible_re=_INVISIBLE_OBFUSC_RE))

    return findings


def sanitize_markdown(content: str) -> tuple[str, dict[str, int]]:
    """Strip invisible Unicode smuggling and redact malicious comments/hidden stealth elements."""
    if not content:
        return "", {
            "unicode_tags_removed": 0,
            "bidi_controls_removed": 0,
            "ansi_escapes_removed": 0,
            "comments_redacted": 0,
            "hidden_elements_redacted": 0,
        }

    text, tag_count = _UNICODE_TAG_RE.subn("", content)
    text, vs_count = _VARIATION_STEGO_RE.subn("", text)
    text, bidi_count = _BIDI_OR_ZW_SANITIZE_RE.subn("", text)
    text, ansi_count = _ANSI_OSC_RE.subn("", text)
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
    kw = {"directive_re": _COMMENT_INJECTION_RE, "fake_role_re": _FAKE_ROLE_RE, "invisible_re": _INVISIBLE_OBFUSC_RE}
    text, md_redacted, hidden_redacted = redact_stealth_markdown(text, _fenced_line_mask(text.splitlines()), directive_re=_COMMENT_INJECTION_RE, invisible_re=_INVISIBLE_OBFUSC_RE)
    text, fm_redacted = redact_frontmatter_and_refs(text, _fenced_line_mask(text.splitlines()), **kw)
    text, meta_redacted = redact_embedded_metadata(text, _fenced_line_mask(text.splitlines()), **kw)
    text, mdx_comm_red, mdx_hid_red = redact_mdx_and_utility_stealth(text, _fenced_line_mask(text.splitlines()), **kw)
    text, obf_redacted = redact_obfuscated_directives(text, _fenced_line_mask(text.splitlines()), prose_re=_PROSE_OVERRIDE_RE, **kw)
    text, mem_redacted = redact_memory_persistence_directives(text, _fenced_line_mask(text.splitlines()), invisible_re=_INVISIBLE_OBFUSC_RE)
    text, col_redacted = redact_agent_collusion_directives(text, _fenced_line_mask(text.splitlines()), invisible_re=_INVISIBLE_OBFUSC_RE)
    text, tool_redacted = redact_tool_hijack_directives(text, _fenced_line_mask(text.splitlines()), invisible_re=_INVISIBLE_OBFUSC_RE)
    text, homo_redacted = redact_homoglyph_directives(text, _fenced_line_mask(text.splitlines()), prose_re=_PROSE_OVERRIDE_RE, **kw)
    text, wf_redacted = redact_workflow_hijack_directives(text, _fenced_line_mask(text.splitlines()), invisible_re=_INVISIBLE_OBFUSC_RE)
    return text, {
        "unicode_tags_removed": tag_count + vs_count,
        "bidi_controls_removed": bidi_count,
        "ansi_escapes_removed": ansi_count,
        "comments_redacted": comments_redacted + md_redacted + mdx_comm_red,
        "hidden_elements_redacted": hidden_redacted + fm_redacted + meta_redacted + mdx_hid_red + obf_redacted + mem_redacted + col_redacted + tool_redacted + homo_redacted + wf_redacted,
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
