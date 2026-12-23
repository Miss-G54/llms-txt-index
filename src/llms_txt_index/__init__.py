"""llms-txt-index — Zero-dependency stdlib FTS5 indexer & MCP server for llms.txt docs."""

from __future__ import annotations

from llms_txt_index._version import __version__
from llms_txt_index.corpus_views import (
    check_broken_links,
    find_doc_backlinks,
    search_corpus_snippets,
)
from llms_txt_index.generator import generate_llms_txt
from llms_txt_index.http_client import (
    DEFAULT_MARKDOWN_ACCEPT,
    has_vary_accept,
    is_markdown_content_type,
    looks_like_html,
)
from llms_txt_index.manifest import export_manifest, import_manifest
from llms_txt_index.manifest_diff import diff_manifests
from llms_txt_index.outline import (
    extract_outline,
    grep_markdown,
    slice_lines,
    slice_section,
    slugify_heading,
)
from llms_txt_index.parser import ParsedDoc, TocEntry, parse_llms_txt, split_llms_full
from llms_txt_index.prompt_hygiene import (
    audit_corpus,
    audit_document,
    findings_to_sarif,
    sanitize_markdown,
)
from llms_txt_index.query_utils import expand_identifier_tokens, sanitize_fts5_query
from llms_txt_index.readiness import measure_markdown_savings, probe_site_readiness
from llms_txt_index.rule_catalog import AXIOM_CATALOG, RULE_CATALOG, get_rule, list_rules
from llms_txt_index.storage import DocsIndex
from llms_txt_index.validator import validate_manifest, validation_to_sarif
from llms_txt_index.verdict_axioms import derive_manifest_axioms

__all__ = [
    "AXIOM_CATALOG",
    "DEFAULT_MARKDOWN_ACCEPT",
    "RULE_CATALOG",
    "DocsIndex",
    "ParsedDoc",
    "TocEntry",
    "__version__",
    "audit_corpus",
    "audit_document",
    "check_broken_links",
    "derive_manifest_axioms",
    "diff_manifests",
    "expand_identifier_tokens",
    "export_manifest",
    "extract_outline",
    "find_doc_backlinks",
    "findings_to_sarif",
    "generate_llms_txt",
    "get_rule",
    "grep_markdown",
    "has_vary_accept",
    "import_manifest",
    "is_markdown_content_type",
    "list_rules",
    "looks_like_html",
    "measure_markdown_savings",
    "parse_llms_txt",
    "probe_site_readiness",
    "sanitize_fts5_query",
    "sanitize_markdown",
    "search_corpus_snippets",
    "slice_lines",
    "slice_section",
    "slugify_heading",
    "split_llms_full",
    "validate_manifest",
    "validation_to_sarif",
]
