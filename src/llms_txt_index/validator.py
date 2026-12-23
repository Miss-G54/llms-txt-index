"""validator.py — llmstxt.org manifest spec linter & security gate (SARIF 2.1.0, stdlib)."""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import quote, urlparse

from llms_txt_index._version import __version__
from llms_txt_index.links import _step_fence, collect_reference_defs
from llms_txt_index.prompt_hygiene import RULE_METADATA, audit_document
from llms_txt_index.rule_catalog import VALIDATOR_RULE_METADATA
from llms_txt_index.validator_urls import (
    _BULLET_PREFIX_RE,
    _decode_markdown_url,
    check_link_url_safety,
    extract_extra_line_urls,
    parse_manifest_bullet,
)
from llms_txt_index.verdict_axioms import derive_manifest_axioms

__all__ = [
    "VALIDATOR_RULE_METADATA",
    "check_link_url_safety",
    "extract_extra_line_urls",
    "parse_manifest_bullet",
    "validate_manifest",
    "validation_to_sarif",
]

logger = logging.getLogger(__name__)
_HEADING_LINE_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")


def _map_hygiene_severity(raw_sev: str) -> str:
    low = str(raw_sev or "").lower()
    if low in ("high", "error"):
        return "error"
    return "note" if low == "low" else "warning"


def _classify_link_shape(cleaned_href: str) -> tuple[bool, bool]:
    """Return `(is_relative, is_markdown_target)` for a decoded manifest link target."""
    if not cleaned_href:
        return False, False
    if not cleaned_href.startswith("//"):
        try:
            parsed_href = urlparse(cleaned_href)
            is_rel = not parsed_href.scheme
            is_md = parsed_href.path.lower().endswith((".md", ".mdx", ".txt"))
            return is_rel, is_md
        except ValueError as exc:
            logger.debug("Ignoring unparseable manifest link %r: %s", cleaned_href[:80], exc)
            return False, False
    try:
        is_md = urlparse(f"https:{cleaned_href}").path.lower().endswith((".md", ".mdx", ".txt"))
        return False, is_md
    except ValueError as exc:
        logger.debug("Ignoring unparseable protocol-relative link %r: %s", cleaned_href[:80], exc)
        return False, False


def validate_manifest(
    text: str,
    *,
    path: str = "llms.txt",
    base_url: str = "",
    strict: bool = False,
    allow_private: bool = False,
    include_hygiene: bool = True,
) -> dict[str, Any]:
    """Validate an llms.txt manifest against llmstxt.org structure & security gates."""
    findings: list[dict[str, Any]] = []
    lines = text.splitlines()
    ref_defs = collect_reference_defs(text)
    fence_char = ""
    fence_len = 0

    h1_titles: list[tuple[int, str]] = []
    has_summary = False
    seen_h2 = False
    current_section: str | None = None
    current_section_line = 0
    current_section_links = 0
    sections_count = 0
    links_count = 0
    markdown_links = 0
    relative_links = 0
    optional_links = 0
    seen_urls: dict[str, int] = {}

    def _add(
        rule_id: str, severity: str, line_no: int, message: str, url: str | None = None
    ) -> None:
        item: dict[str, Any] = {
            "rule_id": rule_id,
            "severity": severity,
            "path": path,
            "line": line_no,
            "message": message,
        }
        if url is not None:
            item["url"] = url
        findings.append(item)

    def _close_section() -> None:
        if current_section is not None and current_section_links == 0:
            _add(
                "LTI-VAL-003",
                "warning",
                current_section_line,
                f"Empty section `## {current_section}` has no documentation links.",
            )

    def _audit_extra_urls(raw_line: str, line_no: int, *, skip_href: str = "") -> None:
        extra_urls, bad_tags = extract_extra_line_urls(
            raw_line, ref_defs, skip_first_bullet_href=skip_href
        )
        for tag in bad_tags:
            _add(
                "LTI-VAL-006",
                "error",
                line_no,
                f"Disallowed raw HTML `<{tag}>` tag in manifest.",
                url=f"<{tag}>",
            )
        for u in extra_urls:
            _, u_err = check_link_url_safety(u, base_url=base_url, allow_private=allow_private)
            if u_err:
                _add("LTI-VAL-006", "error", line_no, u_err, url=u)

    for line_no, raw in enumerate(lines, start=1):
        in_fence, fence_char, fence_len = _step_fence(raw, fence_char, fence_len)
        if in_fence:
            continue
        stripped = raw.strip()
        if not stripped:
            continue

        m_head = _HEADING_LINE_RE.match(stripped)
        if m_head:
            level, heading_txt = len(m_head.group(1)), m_head.group(2).strip()
            if level == 1:
                h1_titles.append((line_no, heading_txt))
                if len(h1_titles) > 1:
                    _add(
                        "LTI-VAL-001",
                        "error",
                        line_no,
                        f"Duplicate H1 heading `# {heading_txt}` "
                        f"(first H1 at line {h1_titles[0][0]}).",
                    )
            elif level == 2:
                _close_section()
                seen_h2 = True
                sections_count += 1
                current_section, current_section_line, current_section_links = (
                    heading_txt,
                    line_no,
                    0,
                )
            elif level >= 3 and not seen_h2:
                _add(
                    "LTI-VAL-003",
                    "warning",
                    line_no,
                    f"Orphan H{level} heading `{heading_txt}` appears before any H2 section.",
                )
            _audit_extra_urls(raw, line_no)
            continue

        if stripped.startswith(">") and not seen_h2 and links_count == 0:
            if stripped.lstrip(">").strip():
                has_summary = True
            _audit_extra_urls(raw, line_no)
            continue

        if _BULLET_PREFIX_RE.match(raw):
            parsed_b = parse_manifest_bullet(raw)
            if not parsed_b:
                _add(
                    "LTI-VAL-004",
                    "error",
                    line_no,
                    "Malformed manifest list item (expected `- [Title](URL): desc`): "
                    f"`{stripped[:80]}`",
                )
                _audit_extra_urls(raw, line_no)
                continue
            _title, href, _desc = parsed_b
            if not seen_h2:
                _add(
                    "LTI-VAL-003",
                    "warning",
                    line_no,
                    "Documentation link appears before any `## Section` heading.",
                )
            links_count += 1
            is_rel, is_md = _classify_link_shape(_decode_markdown_url(href))
            if is_rel:
                relative_links += 1
            if is_md:
                markdown_links += 1
            if current_section is not None:
                current_section_links += 1
                if current_section.lower() == "optional":
                    optional_links += 1
            resolved, url_err = check_link_url_safety(
                href, base_url=base_url, allow_private=allow_private
            )
            if url_err:
                _add("LTI-VAL-006", "error", line_no, url_err, url=href)
            norm_url = resolved or href
            if norm_url in seen_urls:
                _add(
                    "LTI-VAL-005",
                    "warning",
                    line_no,
                    f"Duplicate URL `{norm_url}` (first seen at line {seen_urls[norm_url]}).",
                    url=norm_url,
                )
            else:
                seen_urls[norm_url] = line_no
            _audit_extra_urls(raw, line_no, skip_href=href)
            continue

        _audit_extra_urls(raw, line_no)

    _close_section()
    if not h1_titles:
        _add("LTI-VAL-001", "error", 1, "Missing required top-level H1 (`# Project Title`) heading.")
    if not has_summary:
        _add(
            "LTI-VAL-002",
            "warning",
            h1_titles[0][0] if h1_titles else 1,
            "Missing blockquote summary (`> One-line project overview`) before sections.",
        )

    if include_hygiene:
        for item in audit_document(path, text):
            findings.append({**item, "severity": _map_hygiene_severity(item.get("severity", ""))})

    findings.sort(
        key=lambda f: (
            0 if f["severity"] == "error" else (1 if f["severity"] == "warning" else 2),
            int(f.get("line", 1)),
            f["rule_id"],
        )
    )
    error_count = sum(1 for f in findings if f["severity"] == "error")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    valid = (error_count == 0) and (not strict or warning_count == 0)
    axioms = derive_manifest_axioms(
        links_count=links_count,
        relative_links=relative_links,
        base_url=base_url,
        allow_private=allow_private,
        include_hygiene=include_hygiene,
        strict=strict,
        warning_count=warning_count,
    )
    return {
        "path": path,
        "valid": valid,
        "strict": strict,
        "summary": {
            "title": h1_titles[0][1] if h1_titles else "",
            "has_summary": has_summary,
            "sections": sections_count,
            "links": links_count,
            "markdown_links": markdown_links,
            "optional_links": optional_links,
            "error_count": error_count,
            "warning_count": warning_count,
        },
        "findings": findings,
        "axiom_count": len(axioms),
        "unchecked_assumptions": axioms,
    }


def _sarif_artifact_uri(raw_path: str) -> str:
    return quote(str(raw_path or "llms.txt").replace("\\", "/"), safe="/:@-._~!$&'()*+,;=")


def validation_to_sarif(
    report: dict[str, Any], *, tool_version: str = __version__
) -> dict[str, Any]:
    """Convert `validate_manifest` output into a SARIF 2.1.0 report."""
    level_map = {
        "error": "error",
        "high": "error",
        "warning": "warning",
        "medium": "warning",
        "note": "note",
        "low": "note",
    }
    merged_rules = {**VALIDATOR_RULE_METADATA, **RULE_METADATA}
    rules = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["description"]},
            "defaultConfiguration": {"level": level_map.get(meta["severity"], "warning")},
        }
        for rid, meta in merged_rules.items()
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": level_map.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": _sarif_artifact_uri(
                                f.get("path", report.get("path", "llms.txt"))
                            )
                        },
                        "region": {"startLine": max(1, int(f.get("line", 1)))},
                    }
                }
            ],
        }
        for f in report.get("findings", [])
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
