"""mcp_specs.py — JSON Schema tool definitions for the `llms-txt-index` MCP server."""

from __future__ import annotations

from typing import Any

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "search_docs",
        "description": "Search indexed llms.txt / llms-full.txt documentation with SQLite FTS5 BM25.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query text."},
                "source": {
                    "type": "string",
                    "description": "Optional source slug filter (e.g. 'transformers').",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max hits to return (1-50, default 5).",
                    "default": 5,
                },
                "match_mode": {
                    "type": "string",
                    "enum": ["auto", "and", "or", "hybrid"],
                    "description": "Matching mode: auto (BM25 cascade), and, or, or hybrid (RRF + phrase + trigram).",
                    "default": "auto",
                },
                "with_annotations": {
                    "type": "boolean",
                    "description": "Attach saved local agent annotations to matched docs (default true).",
                    "default": True,
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "read_doc",
        "description": "Read full markdown content of an indexed doc by path or URL (paginated).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {
                    "type": "string",
                    "description": "Relative doc path or original URL returned by search_docs.",
                },
                "section": {
                    "type": "string",
                    "description": "Optional heading slug, title, or substring (from outline_doc) to read only that section.",
                    "default": "",
                },
                "start_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed start line to slice.",
                    "default": 0,
                },
                "end_line": {
                    "type": "integer",
                    "description": "Optional 1-indexed inclusive end line (0 = until end).",
                    "default": 0,
                },
                "offset": {
                    "type": "integer",
                    "description": "Character offset for pagination (default 0).",
                    "default": 0,
                },
                "max_chars": {
                    "type": "integer",
                    "description": "Max characters to return (default 8000).",
                    "default": 8000,
                },
                "with_annotation": {
                    "type": "boolean",
                    "description": "Attach saved local agent annotation if present (default true).",
                    "default": True,
                },
                "sanitize": {
                    "type": "boolean",
                    "description": "Strip invisible Unicode Tag/BiDi smuggling and redact suspicious HTML comment directives (default false).",
                    "default": False,
                },
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "outline_doc",
        "description": "Return a fence-aware Markdown heading outline (slugs, levels, line ranges, char lengths) for an indexed doc.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {
                    "type": "string",
                    "description": "Relative doc path or original URL returned by search_docs.",
                },
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "grep_doc",
        "description": "Search lines inside an indexed doc (or section) by substring or bounded regex with surrounding context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Relative doc path or original URL."},
                "pattern": {"type": "string", "description": "Substring or regex pattern (<=200 chars)."},
                "section": {"type": "string", "description": "Optional heading slug/title filter.", "default": ""},
                "regex": {"type": "boolean", "description": "Treat pattern as regex (default false).", "default": False},
                "case_sensitive": {"type": "boolean", "default": False},
                "context_lines": {"type": "integer", "description": "Context lines around match (0-5, default 2).", "default": 2},
                "max_matches": {"type": "integer", "description": "Max matches (1-50, default 20).", "default": 20},
                "with_annotation": {"type": "boolean", "default": True},
            },
            "required": ["path_or_url", "pattern"],
        },
    },
    {
        "name": "tables_doc",
        "description": "Extract structured GFM Markdown tables (headers, rows, records, line ranges) from an indexed doc.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Relative doc path or original URL."},
                "section": {"type": "string", "description": "Optional heading slug/title filter.", "default": ""},
                "query": {"type": "string", "description": "Optional substring filter across headers/cells.", "default": ""},
                "max_tables": {"type": "integer", "description": "Max tables (1-50, default 20).", "default": 20},
                "with_annotation": {"type": "boolean", "default": True},
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "links_doc",
        "description": "Extract Markdown links (external, internal resolved paths, anchors) inside an indexed doc and check if internal targets exist in the index.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Relative doc path or original URL."},
                "section": {"type": "string", "description": "Optional heading slug/title filter.", "default": ""},
                "kind": {"type": "string", "description": "Optional filter: external, internal, anchor, other.", "default": ""},
                "query": {"type": "string", "description": "Optional substring filter across link label/target/domain.", "default": ""},
                "include_images": {"type": "boolean", "default": False},
                "max_links": {"type": "integer", "description": "Max links (1-500, default 100).", "default": 100},
                "with_annotation": {"type": "boolean", "default": True},
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "snippets_doc",
        "description": "Extract fenced code snippets from an indexed doc, filtered by section, language, or substring query.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Relative doc path or original URL."},
                "section": {"type": "string", "description": "Optional heading slug/title filter.", "default": ""},
                "lang": {"type": "string", "description": "Optional language filter (e.g., python, bash, rust).", "default": ""},
                "query": {"type": "string", "description": "Optional substring filter across snippet code, info, or section.", "default": ""},
                "max_snippets": {"type": "integer", "description": "Max snippets (1-200, default 50).", "default": 50},
                "with_annotation": {"type": "boolean", "default": True},
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "search_snippets",
        "description": "Search fenced code snippets across indexed docs by query, source, and language.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query across code blocks and sections."},
                "source": {"type": "string", "description": "Optional source slug filter.", "default": ""},
                "lang": {"type": "string", "description": "Optional language filter (e.g. python, bash).", "default": ""},
                "limit": {"type": "integer", "description": "Max snippets (1-100, default 10).", "default": 10},
                "max_code_chars": {"type": "integer", "description": "Max chars per snippet (default 4000).", "default": 4000},
            },
            "required": ["query"],
        },
    },
    {
        "name": "backlinks_doc",
        "description": "Find all other indexed documents in the same source that link to the given doc path/URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path_or_url": {"type": "string", "description": "Target relative doc path or original URL."},
                "limit": {"type": "integer", "description": "Max backlinks (1-500, default 100).", "default": 100},
            },
            "required": ["path_or_url"],
        },
    },
    {
        "name": "check_links",
        "description": "Audit internal Markdown links across indexed docs and report targets missing from the index.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Optional source slug filter.", "default": ""},
                "limit": {"type": "integer", "description": "Max broken links (1-1000, default 200).", "default": 200},
            },
        },
    },
    {
        "name": "audit_docs",
        "description": "Scan indexed Markdown docs for indirect prompt-injection, invisible Unicode Tag smuggling, BiDi spoofing, hidden HTML directives, and exfiltration beacons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Optional source slug filter.", "default": ""},
                "min_severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high"],
                    "description": "Minimum severity threshold (default 'low').",
                    "default": "low",
                },
                "limit": {"type": "integer", "description": "Max findings to return (1-2000, default 200).", "default": 200},
            },
        },
    },
    {
        "name": "pack_context",
        "description": "Pack top matching docs/sections into a token-budgeted, citation-anchored Markdown context bundle (sanitized by default).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional search query (empty = top indexed docs).", "default": ""},
                "source": {"type": "string", "description": "Optional source slug filter.", "default": ""},
                "section": {"type": "string", "description": "Optional heading slug/title filter.", "default": ""},
                "max_tokens": {"type": "integer", "description": "Token budget (100-64000, default 4000).", "default": 4000},
                "max_chars": {"type": "integer", "description": "Optional char cap (0 = disabled).", "default": 0},
                "limit": {"type": "integer", "description": "Max candidate docs (1-100, default 20).", "default": 20},
                "match_mode": {
                    "type": "string",
                    "enum": ["auto", "and", "or", "hybrid"],
                    "default": "auto",
                },
                "sanitize": {
                    "type": "boolean",
                    "description": "Strip Unicode Tag/BiDi smuggling & redact malicious HTML comments (default true).",
                    "default": True,
                },
            },
        },
    },
    {
        "name": "list_sources",
        "description": "List all indexed documentation sources with document counts and URLs.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_docs",
        "description": "List indexed document paths and titles, optionally filtered by source.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Optional source slug filter."},
                "limit": {"type": "integer", "default": 50},
                "offset": {"type": "integer", "default": 0},
            },
        },
    },
    {
        "name": "list_annotations",
        "description": "List saved local agent annotations, optionally filtered by source slug.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Optional source slug filter."},
            },
        },
    },
    {
        "name": "validate_manifest",
        "description": (
            "Validate an llms.txt manifest string against llmstxt.org spec, static SSRF rules, "
            "prompt-injection hygiene (LTI-INJ-001..008), and explicit unchecked assumptions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Raw llms.txt manifest text to validate (max 1 MiB).",
                },
                "path": {
                    "type": "string",
                    "description": "Logical manifest label for findings (default 'llms.txt').",
                    "default": "llms.txt",
                },
                "base_url": {
                    "type": "string",
                    "description": "Optional base URL to resolve relative links.",
                    "default": "",
                },
                "strict": {
                    "type": "boolean",
                    "description": "Fail on warnings as well as errors (default false).",
                    "default": False,
                },
                "allow_private": {
                    "type": "boolean",
                    "description": "Allow private/loopback URLs during validation (default false).",
                    "default": False,
                },
                "include_hygiene": {
                    "type": "boolean",
                    "description": "Run indirect prompt-injection checks (default true).",
                    "default": True,
                },
            },
            "required": ["content"],
        },
    },
]

ANNOTATE_TOOL_SPEC: dict[str, Any] = {
    "name": "annotate_doc",
    "description": "Save or clear a persistent local agent note on a doc path/URL (opt-in writable mode).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "doc_key": {"type": "string", "description": "Doc path, URL, or custom key."},
            "note": {"type": "string", "description": "Annotation text to save."},
            "tags": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional short tags (e.g. ['gotcha', 'auth']).",
            },
            "clear": {
                "type": "boolean",
                "description": "Set true to delete the annotation instead of saving.",
                "default": False,
            },
        },
        "required": ["doc_key"],
    },
}
