"""llms-txt-index — Zero-dependency stdlib FTS5 indexer & MCP server for llms.txt docs."""

from __future__ import annotations

__version__ = "0.1.0"

from llms_txt_index.parser import ParsedDoc, TocEntry, parse_llms_txt, split_llms_full
from llms_txt_index.storage import DocsIndex, sanitize_fts5_query

__all__ = [
    "DocsIndex",
    "ParsedDoc",
    "TocEntry",
    "__version__",
    "parse_llms_txt",
    "sanitize_fts5_query",
    "split_llms_full",
]
