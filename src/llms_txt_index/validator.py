"""validator.py — llmstxt.org manifest spec linter & security gate (SARIF 2.1.0, zero external deps)."""

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlparse

from llms_txt_index._version import __version__
from llms_txt_index.links import (
    _REF_DEF_RE,
    _find_closing_bracket,
    _iter_line_links,
    _mask_inline_code,
    _parse_inline_dest,
    _step_fence,
    collect_reference_defs,
)
from llms_txt_index.prompt_hygiene import RULE_METADATA, audit_document
from llms_txt_index.ssrf_guard import FetchSecurityError, _has_control_chars, validate_url
from llms_txt_index.verdict_axioms import derive_manifest_axioms

VALIDATOR_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-VAL-001": {
        "name": "ManifestH1Structure",
        "severity": "error",
        "description": "llms.txt manifest must contain exactly one top-level H1 (# Title) heading.",
    },
    "LTI-VAL-002": {
        "name": "ManifestBlockquoteSummary",
        "severity": "warning",
        "description": "llms.txt should provide a > blockquote summary immediately after the H1 title.",
    },
    "LTI-VAL-003": {
        "name": "ManifestSectionHierarchy",
        "severity": "warning",
        "description": "Links should reside under non-empty H2 (## Section) headings without orphan H3 headings.",
    },
    "LTI-VAL-004": {
        "name": "ManifestMalformedLinkItem",
        "severity": "error",
        "description": "Bullet list entries in llms.txt sections must follow `- [Title](URL): description` syntax.",
    },
    "LTI-VAL-005": {
        "name": "ManifestDuplicateUrl",
        "severity": "warning",
        "description": "Duplicate resolved link URLs detected across llms.txt manifest.",
    },
    "LTI-VAL-006": {
        "name": "ManifestUnsafeOrPrivateUrl",
        "severity": "error",
        "description": "Manifest link uses an unsafe scheme (javascript:/data:/file:), raw HTML injection, or private/SSRF host.",
    },
}

_ALLOWED_LINK_SCHEMES = frozenset({"http", "https"})
_HEADING_LINE_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
_BULLET_PREFIX_RE = re.compile(r"^\s*[-*+]\s+")
_AUTOLINK_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9+.\-]{1,31}:[^<>\s]+|//[^<>\s]+)>")
_HTML_ATTR_URL_RE = re.compile(r"""\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.IGNORECASE)
_HTML_DANGEROUS_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed|svg)\b", re.IGNORECASE)
_CM_BACKSLASH_ESC_RE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")


def parse_manifest_bullet(line: str) -> tuple[str, str, str] | None:
    """Linear O(N) CommonMark bullet parser: `- [Title](URL "opt title"): description`."""
    m = _BULLET_PREFIX_RE.match(line)
    if not m:
        return None
    pos = m.end()
    if pos >= len(line) or line[pos] != "[":
        return None
    close_b = _find_closing_bracket(line, pos + 1)
    if close_b == -1:
        return None
    title = line[pos + 1 : close_b].strip()
    if not title or close_b + 1 >= len(line) or line[close_b + 1] != "(":
        return None
    parsed = _parse_inline_dest(line, close_b + 1)
    if parsed is None:
        return None
    raw_target, after = parsed
    href = raw_target.strip()
    if href.startswith("<") and href.endswith(">") and len(href) >= 2:
        href = href[1:-1].strip()
    if not href:
        return None
    rest = line[after:].strip()
    if not rest:
        return title, href, ""
    if rest.startswith(":"):
        return title, href, rest[1:].strip()
    return None


def _decode_markdown_url(raw_url: str) -> str:
    """Unwrap <...> and decode CommonMark backslash escapes + HTML entities before URL checks."""
    cleaned = raw_url.strip()
    if cleaned.startswith("<") and cleaned.endswith(">") and len(cleaned) >= 2:
        cleaned = cleaned[1:-1].strip()
    return _CM_BACKSLASH_ESC_RE.sub(r"\1", html.unescape(cleaned)).strip()


def _iter_unquote(path: str, rounds: int = 5) -> str:
    cur = path
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def check_link_url_safety(raw_url: str, *, base_url: str = "", allow_private: bool = False) -> tuple[str, str | None]:
    """Validate URL scheme and static SSRF host rules (zero DNS/network calls, fail-closed)."""
    cleaned = _decode_markdown_url(raw_url)
    if not cleaned:
        return "", "Empty link target URL."
    if _has_control_chars(cleaned):
        return cleaned, "Control characters inside link URL."
    if "\\" in cleaned or "\\" in _iter_unquote(cleaned):
        return cleaned, f"Backslash escape inside link URL `{cleaned[:80]}`."

    try:
        parsed_raw = urlparse(cleaned)
    except ValueError as exc:
        return cleaned, f"Malformed link URL `{cleaned[:80]}`: {exc}"

    scheme = parsed_raw.scheme.lower()
    if scheme and scheme not in _ALLOWED_LINK_SCHEMES:
        return cleaned, f"Disallowed URL scheme `{scheme}:` (only http/https permitted)."

    try:
        resolved = urljoin(base_url, cleaned) if (not scheme and base_url) else cleaned
        parsed = urlparse(resolved)
    except ValueError as exc:
        return cleaned, f"Malformed resolved link URL `{cleaned[:80]}`: {exc}"

    eff_scheme = parsed.scheme.lower()
    if eff_scheme and eff_scheme not in _ALLOWED_LINK_SCHEMES:
        return resolved, f"Disallowed resolved URL scheme `{eff_scheme}:`."

    if not eff_scheme and (cleaned.startswith("//") or parsed.netloc):
        synthetic = f"https:{cleaned}" if cleaned.startswith("//") else f"https://{parsed.netloc}{parsed.path}"
        try:
            validate_url(synthetic, allow_private=allow_private, via_proxy=True)
        except (FetchSecurityError, ValueError) as exc:
            return resolved, f"Unsafe protocol-relative URL `{cleaned[:80]}`: {exc}"
        return resolved, None

    if not eff_scheme:
        decoded_path = _iter_unquote(parsed.path)
        if _has_control_chars(decoded_path) or "\\" in decoded_path or ".." in decoded_path.split("/"):
            return resolved, f"Suspicious relative link path `{cleaned[:80]}`."
        return resolved, None

    try:
        validate_url(resolved, allow_private=allow_private, via_proxy=True)
    except (FetchSecurityError, ValueError) as exc:
        return resolved, str(exc)
    return resolved, None


def extract_extra_line_urls(line: str, ref_defs: dict[str, str], *, skip_first_bullet_href: str = "") -> tuple[list[str], list[str]]:
    """Extract all inline/ref/autolink/HTML URLs and dangerous raw HTML tags from a line outside code."""
    masked = _mask_inline_code(line)
    urls: list[str] = []
    skipped_once = False

    for _is_img, _lbl, target in _iter_line_links(masked, ref_defs, orig_line=line):
        if skip_first_bullet_href and not skipped_once:
            t_clean = target.strip()
            if t_clean.startswith("<") and t_clean.endswith(">") and len(t_clean) >= 2:
                t_clean = t_clean[1:-1].strip()
            if t_clean == skip_first_bullet_href:
                skipped_once = True
                continue
        urls.append(target)

    urls.extend(m.group(1) for m in _AUTOLINK_RE.finditer(masked))
    for m_attr in _HTML_ATTR_URL_RE.finditer(masked):
        u = m_attr.group(1) or m_attr.group(2) or m_attr.group(3) or ""
        if u:
            urls.append(u)

    m_ref = _REF_DEF_RE.match(line)
    if m_ref:
        ref_t = (m_ref.group(2) if m_ref.group(2) is not None else m_ref.group(3) or "").strip()
        if ref_t:
            urls.append(ref_t)

    return urls, [m.group(1).lower() for m in _HTML_DANGEROUS_TAG_RE.finditer(masked)]


def _map_hygiene_severity(raw_sev: str) -> str:
    low = str(raw_sev or "").lower()
    if low in ("high", "error"):
        return "error"
    return "note" if low == "low" else "warning"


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

    def _add(rule_id: str, severity: str, line_no: int, message: str, url: str | None = None) -> None:
        item: dict[str, Any] = {"rule_id": rule_id, "severity": severity, "path": path, "line": line_no, "message": message}
        if url is not None:
            item["url"] = url
        findings.append(item)

    def _close_section() -> None:
        if current_section is not None and current_section_links == 0:
            _add("LTI-VAL-003", "warning", current_section_line, f"Empty section `## {current_section}` has no documentation links.")

    def _audit_extra_urls(raw_line: str, line_no: int, *, skip_href: str = "") -> None:
        extra_urls, bad_tags = extract_extra_line_urls(raw_line, ref_defs, skip_first_bullet_href=skip_href)
        for tag in bad_tags:
            _add("LTI-VAL-006", "error", line_no, f"Disallowed raw HTML `<{tag}>` tag in manifest.", url=f"<{tag}>")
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
                    _add("LTI-VAL-001", "error", line_no, f"Duplicate H1 heading `# {heading_txt}` (first H1 at line {h1_titles[0][0]}).")
            elif level == 2:
                _close_section()
                seen_h2 = True
                sections_count += 1
                current_section, current_section_line, current_section_links = heading_txt, line_no, 0
            elif level >= 3 and not seen_h2:
                _add("LTI-VAL-003", "warning", line_no, f"Orphan H{level} heading `{heading_txt}` appears before any H2 section.")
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
                _add("LTI-VAL-004", "error", line_no, f"Malformed manifest list item (expected `- [Title](URL): desc`): `{stripped[:80]}`")
                _audit_extra_urls(raw, line_no)
                continue
            _title, href, _desc = parsed_b
            if not seen_h2:
                _add("LTI-VAL-003", "warning", line_no, "Documentation link appears before any `## Section` heading.")
            links_count += 1
            cleaned_href = _decode_markdown_url(href)
            if cleaned_href and not cleaned_href.startswith("//"):
                try:
                    parsed_href = urlparse(cleaned_href)
                    if not parsed_href.scheme:
                        relative_links += 1
                    if parsed_href.path.lower().endswith((".md", ".mdx", ".txt")):
                        markdown_links += 1
                except ValueError:
                    pass
            elif cleaned_href:
                try:
                    if urlparse(f"https:{cleaned_href}").path.lower().endswith((".md", ".mdx", ".txt")):
                        markdown_links += 1
                except ValueError:
                    pass
            if current_section is not None:
                current_section_links += 1
                if current_section.lower() == "optional":
                    optional_links += 1
            resolved, url_err = check_link_url_safety(href, base_url=base_url, allow_private=allow_private)
            if url_err:
                _add("LTI-VAL-006", "error", line_no, url_err, url=href)
            norm_url = resolved or href
            if norm_url in seen_urls:
                _add("LTI-VAL-005", "warning", line_no, f"Duplicate URL `{norm_url}` (first seen at line {seen_urls[norm_url]}).", url=norm_url)
            else:
                seen_urls[norm_url] = line_no
            _audit_extra_urls(raw, line_no, skip_href=href)
            continue

        _audit_extra_urls(raw, line_no)

    _close_section()
    if not h1_titles:
        _add("LTI-VAL-001", "error", 1, "Missing required top-level H1 (`# Project Title`) heading.")
    if not has_summary:
        _add("LTI-VAL-002", "warning", h1_titles[0][0] if h1_titles else 1, "Missing blockquote summary (`> One-line project overview`) before sections.")

    if include_hygiene:
        for item in audit_document(path, text):
            findings.append({**item, "severity": _map_hygiene_severity(item.get("severity", ""))})

    findings.sort(
        key=lambda f: (0 if f["severity"] == "error" else (1 if f["severity"] == "warning" else 2), int(f.get("line", 1)), f["rule_id"])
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


def validation_to_sarif(report: dict[str, Any], *, tool_version: str = __version__) -> dict[str, Any]:
    """Convert `validate_manifest` output into a SARIF 2.1.0 report."""
    level_map = {"error": "error", "high": "error", "warning": "warning", "medium": "warning", "note": "note", "low": "note"}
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
                        "artifactLocation": {"uri": _sarif_artifact_uri(f.get("path", report.get("path", "llms.txt")))},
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
