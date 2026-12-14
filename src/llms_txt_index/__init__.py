"""llms-txt-index — Zero-dependency stdlib FTS5 indexer & MCP server for llms.txt docs."""

from __future__ import annotations

from llms_txt_index._version import __version__
from llms_txt_index.corpus_views import (
    check_broken_links,
    find_doc_backlinks,
    search_corpus_snippets,
)
from llms_txt_index.manifest import export_manifest, import_manifest
from llms_txt_index.outline import (
    extract_outline,
    grep_markdown,
    slice_lines,
    slice_section,
    slugify_heading,
)
from llms_txt_index.parser import ParsedDoc, TocEntry, parse_llms_txt, split_llms_full
from llms_txt_index.query_utils import expand_identifier_tokens, sanitize_fts5_query
from llms_txt_index.storage import DocsIndex

__all__ = [
    "DocsIndex",
    "ParsedDoc",
    "TocEntry",
    "__version__",
    "check_broken_links",
    "expand_identifier_tokens",
    "export_manifest",
    "extract_outline",
    "find_doc_backlinks",
    "grep_markdown",
    "import_manifest",
    "parse_llms_txt",
    "sanitize_fts5_query",
    "search_corpus_snippets",
    "slice_lines",
    "slice_section",
    "slugify_heading",
    "split_llms_full",
]
