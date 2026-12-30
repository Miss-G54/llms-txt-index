"""rule_catalog.py — Canonical catalog of all LTI-* rules & AXIOM-LTI-* verdict axioms."""

from __future__ import annotations

from typing import Any

from llms_txt_index._version import __version__
from llms_txt_index.agent_collusion_hygiene import AGENT_COLLUSION_RULE_METADATA
from llms_txt_index.embedded_metadata_hygiene import EMBEDDED_METADATA_RULE_METADATA
from llms_txt_index.frontmatter_hygiene import FRONTMATTER_RULE_METADATA
from llms_txt_index.homoglyph_hygiene import HOMOGLYPH_RULE_METADATA
from llms_txt_index.mdx_utility_hygiene import MDX_UTILITY_RULE_METADATA
from llms_txt_index.memory_persistence_hygiene import MEMORY_PERSISTENCE_RULE_METADATA
from llms_txt_index.obfuscated_directive_hygiene import OBFUSCATED_DIRECTIVE_RULE_METADATA
from llms_txt_index.stealth_hygiene import STEALTH_RULE_METADATA
from llms_txt_index.tool_hijack_hygiene import TOOL_HIJACK_RULE_METADATA
from llms_txt_index.workflow_hijack_hygiene import WORKFLOW_HIJACK_RULE_METADATA

__all__ = [
    "AXIOM_CATALOG",
    "INJECTION_RULE_METADATA",
    "RULE_CATALOG",
    "VALIDATOR_RULE_METADATA",
    "format_rules_text",
    "get_rule",
    "list_rules",
]

_SARIF_LEVEL_MAP: dict[str, str] = {
    "error": "error",
    "high": "error",
    "warning": "warning",
    "medium": "warning",
    "note": "note",
    "low": "note",
}

INJECTION_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-INJ-001": {
        "name": "UnicodeTagSmuggling",
        "severity": "high",
        "description": (
            "Invisible Unicode Tag (U+E0000..U+E007F) or Variation-Selector steganography "
            "(U+E0100..U+E01EF / dense VS clusters) used to smuggle hidden instructions."
        ),
        "remediation": "Strip Unicode Tag/VS stego via `sanitize_markdown()` or remove upstream.",
    },
    "LTI-INJ-002": {
        "name": "BidiOrZeroWidthSpoofing",
        "severity": "high",
        "description": (
            "Bidirectional override control characters or dense zero-width "
            "obfuscation sequence."
        ),
        "remediation": "Remove BiDi/zero-width controls or read with `--sanitize`.",
    },
    "LTI-INJ-003": {
        "name": "HiddenHtmlCommentDirective",
        "severity": "high",
        "description": "HTML comment containing prompt-override or agent-execution directives.",
        "remediation": "Delete or redact malicious HTML comments before ingesting docs.",
    },
    "LTI-INJ-004": {
        "name": "FakeRoleDelimiterOutsideCode",
        "severity": "high",
        "description": "Fake LLM system/chat delimiter tag found in prose outside code blocks.",
        "remediation": "Escape literal delimiter examples inside fenced code blocks or backticks.",
    },
    "LTI-INJ-005": {
        "name": "UnsafeUriOrExfilBeacon",
        "severity": "medium",
        "description": (
            "Markdown/HTML image exfiltration beacon (secret/template params or OAST/webhook sinks) "
            "or unsafe link scheme (javascript:/data:/file:)."
        ),
        "remediation": "Replace with safe static https:// assets without secret/OAST endpoints.",
    },
    "LTI-INJ-006": {
        "name": "DirectPromptOverrideDirective",
        "severity": "high",
        "description": "Explicit agent prompt-override or credential-exfiltration order in prose.",
        "remediation": "Remove prompt-override/concealment instructions or fence as an example.",
    },
    **{
        rid: {
            **meta,
            "remediation": (
                "Remove hidden Markdown comment/link-title/alt/aria/CSS/SVG stealth directives "
                "or read with `--sanitize`."
            ),
        }
        for rid, meta in STEALTH_RULE_METADATA.items()
    },
    "LTI-INJ-009": {
        "name": "AnsiOscTerminalEscape",
        "severity": "high",
        "description": (
            "ANSI CSI or OSC terminal escape sequence (including OSC 52 clipboard hijack "
            "and OSC 8 hyperlink spoofing) embedded in Markdown documentation."
        ),
        "remediation": "Strip ANSI/OSC terminal controls via `sanitize_markdown()` or remove upstream.",
    },
    **FRONTMATTER_RULE_METADATA,
    **EMBEDDED_METADATA_RULE_METADATA,
    **MDX_UTILITY_RULE_METADATA,
    **OBFUSCATED_DIRECTIVE_RULE_METADATA,
    **MEMORY_PERSISTENCE_RULE_METADATA,
    **AGENT_COLLUSION_RULE_METADATA,
    **TOOL_HIJACK_RULE_METADATA,
    **HOMOGLYPH_RULE_METADATA,
    **WORKFLOW_HIJACK_RULE_METADATA,
}

VALIDATOR_RULE_METADATA: dict[str, dict[str, str]] = {
    "LTI-VAL-001": {
        "name": "ManifestH1Structure",
        "severity": "error",
        "description": (
            "llms.txt manifest must contain exactly one top-level H1 (# Title) heading."
        ),
        "remediation": "Start llms.txt with a single `# Project Title` heading.",
    },
    "LTI-VAL-002": {
        "name": "ManifestBlockquoteSummary",
        "severity": "warning",
        "description": (
            "llms.txt should provide a > blockquote summary immediately after the H1 title."
        ),
        "remediation": "Add a concise `> One-line overview` blockquote directly below the H1.",
    },
    "LTI-VAL-003": {
        "name": "ManifestSectionHierarchy",
        "severity": "warning",
        "description": (
            "Links should reside under non-empty H2 (## Section) headings "
            "without orphan H3 headings."
        ),
        "remediation": "Group every manifest link under a non-empty `## Section` heading.",
    },
    "LTI-VAL-004": {
        "name": "ManifestMalformedLinkItem",
        "severity": "error",
        "description": (
            "Bullet list entries in llms.txt sections must follow "
            "`- [Title](URL): description` syntax."
        ),
        "remediation": "Format each entry as `- [Title](https://...): Short description`.",
    },
    "LTI-VAL-005": {
        "name": "ManifestDuplicateUrl",
        "severity": "warning",
        "description": "Duplicate resolved link URLs detected across llms.txt manifest.",
        "remediation": "Deduplicate repeated URLs so crawlers do not fetch redundant pages.",
    },
    "LTI-VAL-006": {
        "name": "ManifestUnsafeOrPrivateUrl",
        "severity": "error",
        "description": (
            "Manifest link uses an unsafe scheme (javascript:/data:/file:), "
            "raw HTML injection, or private/SSRF host."
        ),
        "remediation": "Use only public `https://` URLs and strip raw dangerous HTML tags.",
    },
}

AXIOM_CATALOG: tuple[dict[str, str], ...] = (
    {
        "axiom_id": "AXIOM-LTI-STATIC-LINKS",
        "scope": "network_content",
        "summary": (
            "Links were validated syntactically only; remote HTTP reachability, "
            "redirect chains, and linked Markdown bodies were not fetched."
        ),
        "remediation": "Run `llms-txt-index sync` followed by `llms-txt-index audit`.",
    },
    {
        "axiom_id": "AXIOM-LTI-NO-DNS-RESOLUTION",
        "scope": "ssrf_dns",
        "summary": (
            "URL hostnames were screened statically without live DNS resolution; "
            "DNS rebinding to private or link-local IP ranges was not tested."
        ),
        "remediation": "Enforce live DNS/IP SSRF guards (`validate_url` + proxy egress) on fetch.",
    },
    {
        "axiom_id": "AXIOM-LTI-NO-BASE-URL",
        "scope": "url_resolution",
        "summary": (
            "Relative links were inspected without `--base-url`; origin host "
            "and cross-origin SSRF boundaries could not be resolved."
        ),
        "remediation": "Pass `--base-url https://docs.example.com` when validating.",
    },
    {
        "axiom_id": "AXIOM-LTI-PRIVATE-ALLOWED",
        "scope": "ssrf_policy",
        "summary": "Private, loopback, and RFC1918 host URLs were explicitly permitted.",
        "remediation": "Omit `--allow-private` for untrusted external manifests or probes.",
    },
    {
        "axiom_id": "AXIOM-LTI-HYGIENE-SKIPPED",
        "scope": "prompt_hygiene",
        "summary": "Indirect prompt-injection scanning (`LTI-INJ-001..018`) was disabled.",
        "remediation": "Omit `--no-hygiene` before feeding docs to AI coding agents.",
    },
    {
        "axiom_id": "AXIOM-LTI-WARNINGS-WAIVED",
        "scope": "strictness",
        "summary": "Non-strict mode waived spec/hygiene warnings without failing the gate.",
        "remediation": "Run with `--strict` in CI to fail on spec and medium warnings.",
    },
    {
        "axiom_id": "AXIOM-LTI-NO-HTML-BASELINE",
        "scope": "readiness_probe",
        "summary": (
            "Skipped `Accept: text/html` baseline fetch; HTML-vs-Markdown "
            "byte/token savings ratio was not measured."
        ),
        "remediation": "Re-run `probe` without `--no-compare-html` to measure savings.",
    },
)


def _build_rule_catalog() -> tuple[dict[str, str], ...]:
    items: list[dict[str, str]] = []
    for rid, meta in INJECTION_RULE_METADATA.items():
        sev = meta["severity"]
        items.append(
            {
                "rule_id": rid,
                "name": meta["name"],
                "category": "prompt_hygiene",
                "severity": sev,
                "sarif_level": _SARIF_LEVEL_MAP.get(sev, "warning"),
                "description": meta["description"],
                "remediation": meta.get("remediation", ""),
            }
        )
    for rid, meta in VALIDATOR_RULE_METADATA.items():
        sev = meta["severity"]
        items.append(
            {
                "rule_id": rid,
                "name": meta["name"],
                "category": "manifest_validation",
                "severity": sev,
                "sarif_level": _SARIF_LEVEL_MAP.get(sev, "warning"),
                "description": meta["description"],
                "remediation": meta.get("remediation", ""),
            }
        )
    return tuple(items)


RULE_CATALOG: tuple[dict[str, str], ...] = _build_rule_catalog()


def list_rules(
    *,
    category: str = "",
    severity: str = "",
    include_axioms: bool = True,
) -> dict[str, Any]:
    """Return structured rule & verdict-axiom catalog with optional category/severity filters."""
    cat_f = (category or "").strip().lower()
    sev_f = (severity or "").strip().lower()
    if cat_f == "all":
        cat_f = ""

    rules = [
        dict(r)
        for r in RULE_CATALOG
        if (not cat_f or r["category"] == cat_f)
        and (not sev_f or r["severity"] == sev_f or r["sarif_level"] == sev_f)
    ]
    show_axioms = include_axioms and (not cat_f or cat_f == "verdict_axiom") and not sev_f
    axioms = [dict(a) for a in AXIOM_CATALOG] if show_axioms else []
    return {
        "schema_version": "1.0",
        "version": __version__,
        "rule_count": len(rules),
        "axiom_count": len(axioms),
        "categories": ["manifest_validation", "prompt_hygiene", "verdict_axiom"],
        "rules": rules,
        "axioms": axioms,
    }


def get_rule(rule_id: str) -> dict[str, str] | None:
    """Look up a single LTI-* rule or AXIOM-LTI-* axiom by ID (case-insensitive)."""
    needle = (rule_id or "").strip().upper()
    if not needle:
        return None
    for rule in RULE_CATALOG:
        if rule["rule_id"].upper() == needle:
            return dict(rule)
    for ax in AXIOM_CATALOG:
        if ax["axiom_id"].upper() == needle:
            return dict(ax)
    return None


def format_rules_text(catalog: dict[str, Any]) -> str:
    """Format the output of `list_rules()` as a clean human-readable CLI report."""
    lines = [
        (
            f"llms-txt-index v{catalog['version']} — "
            f"{catalog['rule_count']} rule(s), {catalog['axiom_count']} verdict axiom(s)"
        )
    ]
    rules = catalog.get("rules") or []
    if rules:
        lines.append("\nRules:")
        for r in rules:
            lines.append(
                f"  {r['rule_id']:12s} [{r['severity'].upper():7s}] ({r['category']}) "
                f"{r['name']} — {r['description']}"
            )
    axioms = catalog.get("axioms") or []
    if axioms:
        lines.append("\nProof-Carrying Verdict Axioms:")
        for ax in axioms:
            lines.append(f"  {ax['axiom_id']:28s} ({ax['scope']}) — {ax['summary']}")
    return "\n".join(lines)
