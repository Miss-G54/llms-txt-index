"""mcp_server.py — Zero-dependency JSON-RPC 2.0 stdio MCP server for `llms-txt-index`."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from llms_txt_index import __version__
from llms_txt_index.storage import DocsIndex

PROTOCOL_VERSION = "2024-11-05"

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


class StdioMCPServer:
    """Minimal MCP stdio server over JSON-RPC 2.0 (strictly read-only by default)."""

    def __init__(self, index: DocsIndex, *, allow_annotations: bool = False) -> None:
        self.index = index
        self.allow_annotations = bool(allow_annotations) and not index.read_only

    def _tools_spec(self) -> list[dict[str, Any]]:
        if self.allow_annotations:
            return [*TOOLS_SPEC, ANNOTATE_TOOL_SPEC]
        return list(TOOLS_SPEC)

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "search_docs":
            query = str(args.get("query", "")).strip()
            if not query:
                return _tool_error("Missing required argument: query")
            hits = self.index.search(
                query,
                source=str(args.get("source", "")),
                limit=int(args.get("limit", 5) or 5),
                with_annotations=bool(args.get("with_annotations", True)),
            )
            return _tool_json({"query": query, "count": len(hits), "hits": hits})

        if name == "read_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            doc = self.index.get_doc(
                key,
                offset=int(args.get("offset", 0) or 0),
                max_chars=int(args.get("max_chars", 8000) or 8000),
                section=str(args.get("section", "")),
                start_line=int(args.get("start_line", 0) or 0),
                end_line=int(args.get("end_line", 0) or 0),
                with_annotation=bool(args.get("with_annotation", True)),
            )
            if doc is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(doc)

        if name == "grep_doc":
            key = str(args.get("path_or_url", "")).strip()
            pattern = str(args.get("pattern", "")).strip()
            if not key or not pattern:
                return _tool_error("Missing required arguments: path_or_url and pattern")
            try:
                res = self.index.grep_doc(
                    key,
                    pattern,
                    section=str(args.get("section", "")),
                    regex=bool(args.get("regex", False)),
                    case_sensitive=bool(args.get("case_sensitive", False)),
                    context_lines=int(args.get("context_lines", 2) if args.get("context_lines") is not None else 2),
                    max_matches=int(args.get("max_matches", 20) or 20),
                    with_annotation=bool(args.get("with_annotation", True)),
                )
            except ValueError as exc:
                return _tool_error(str(exc))
            if res is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(res)

        if name == "tables_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            res = self.index.tables_doc(
                key,
                section=str(args.get("section", "")),
                query=str(args.get("query", "")),
                max_tables=int(args.get("max_tables", 20) or 20),
                with_annotation=bool(args.get("with_annotation", True)),
            )
            if res is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(res)

        if name == "links_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            res = self.index.links_doc(
                key,
                section=str(args.get("section", "")),
                kind=str(args.get("kind", "")),
                query=str(args.get("query", "")),
                include_images=bool(args.get("include_images", False)),
                max_links=int(args.get("max_links", 100) or 100),
                with_annotation=bool(args.get("with_annotation", True)),
            )
            if res is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(res)

        if name == "snippets_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            res = self.index.snippets_doc(
                key,
                section=str(args.get("section", "")),
                lang=str(args.get("lang", "")),
                query=str(args.get("query", "")),
                max_snippets=int(args.get("max_snippets", 50) or 50),
                with_annotation=bool(args.get("with_annotation", True)),
            )
            if res is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(res)

        if name == "outline_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            outline = self.index.get_outline(key)
            if outline is None:
                return _tool_error(f"Document not found: {key}")
            return _tool_json(outline)

        if name == "list_sources":
            sources = self.index.list_sources()
            return _tool_json({"count": len(sources), "sources": sources})

        if name == "list_docs":
            docs = self.index.list_docs(
                source=str(args.get("source", "")),
                limit=int(args.get("limit", 50) or 50),
                offset=int(args.get("offset", 0) or 0),
            )
            return _tool_json({"count": len(docs), "docs": docs})

        if name == "list_annotations":
            items = self.index.list_annotations(source=str(args.get("source", "")))
            return _tool_json({"count": len(items), "annotations": items})

        if name == "annotate_doc":
            if not self.allow_annotations:
                return _tool_error("Annotations write tool is disabled in read-only MCP mode.")
            doc_key = str(args.get("doc_key", "")).strip()
            if not doc_key:
                return _tool_error("Missing required argument: doc_key")
            if bool(args.get("clear", False)):
                cleared = self.index.clear_annotation(doc_key)
                return _tool_json({"doc_key": doc_key, "cleared": cleared})
            note = str(args.get("note", "")).strip()
            if not note:
                return _tool_error("Missing required argument: note")
            tags = args.get("tags")
            saved = self.index.set_annotation(doc_key, note, tags=tags)
            return _tool_json(saved)

        return _tool_error(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        # Notifications have no `id` and expect no reply.
        if req_id is None and method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or PROTOCOL_VERSION)
            return _ok(
                req_id,
                {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "llms-txt-index", "version": __version__},
                },
            )

        if method == "ping":
            return _ok(req_id, {})

        if method == "tools/list":
            return _ok(req_id, {"tools": self._tools_spec()})

        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return _err(req_id, -32602, "Tool arguments must be a JSON object")
            return _ok(req_id, self._call_tool(name, args))

        if method == "resources/list":
            docs = self.index.list_docs(limit=200)
            resources = [
                {
                    "uri": f"llms-doc:///{d['path']}",
                    "name": d["title"],
                    "description": d["summary"],
                    "mimeType": "text/markdown",
                }
                for d in docs
            ]
            return _ok(req_id, {"resources": resources})

        if method == "resources/read":
            uri = str(params.get("uri", ""))
            path = uri.removeprefix("llms-doc:///")
            doc = self.index.get_doc(path)
            if not doc:
                return _err(req_id, -32002, f"Resource not found: {uri}")
            return _ok(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "text/markdown", "text": doc["content"]}
                    ]
                },
            )

        if req_id is None:
            return None
        return _err(req_id, -32601, f"Method not found: {method}")

    def serve(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
        """Run stdio loop supporting both newline-delimited JSON and Content-Length framing."""
        inp = stdin or sys.stdin.buffer
        out = stdout or sys.stdout.buffer
        while True:
            msg, framed = _read_rpc_message(inp)
            if msg is None:
                break
            if "_parse_error" in msg:
                resp = _err(None, -32700, msg["_parse_error"])
            else:
                resp = self.handle_message(msg)
            if resp is not None:
                _write_rpc_message(out, resp, framed=framed)


def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_json(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": False,
    }


def _tool_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _read_rpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, bool]:
    while True:
        line = stream.readline()
        if not line:
            return None, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                return {"_parse_error": f"Invalid Content-Length: {exc}"}, True
            # Consume remaining headers until blank line.
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            try:
                return json.loads(body.decode("utf-8")), True
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return {"_parse_error": f"Invalid JSON payload: {exc}"}, True
        try:
            return json.loads(stripped.decode("utf-8")), False
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return {"_parse_error": f"Invalid JSON line: {exc}"}, False


def _write_rpc_message(stream: BinaryIO, payload: dict[str, Any], *, framed: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()
