"""mcp_server.py — Zero-dependency JSON-RPC 2.0 stdio MCP server for `llms-txt-index`."""

from __future__ import annotations

import sys
from typing import Any, BinaryIO

from llms_txt_index._version import __version__
from llms_txt_index.mcp_protocol import (
    MAX_RPC_BODY_BYTES,
    PROTOCOL_VERSION,
    parse_bool,
    parse_int,
    parse_str,
    read_rpc_message,
    rpc_err,
    rpc_ok,
    tool_error,
    tool_json,
    write_rpc_message,
)
from llms_txt_index.mcp_specs import ANNOTATE_TOOL_SPEC, TOOLS_SPEC
from llms_txt_index.packer import pack_context
from llms_txt_index.prompt_hygiene import audit_corpus, sanitize_markdown
from llms_txt_index.storage import DocsIndex
from llms_txt_index.validator import validate_manifest

_RESOURCE_PREFIX = "llms-doc:///"
_MAX_VALIDATE_BYTES = 1_048_576
_read_rpc_message = read_rpc_message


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
        try:
            return self._dispatch_tool(name, args)
        except (TypeError, ValueError) as exc:
            return tool_error(str(exc))

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "search_docs":
            query = parse_str(args, "query").strip()
            if not query:
                return tool_error("Missing required argument: query")
            match_mode = parse_str(args, "match_mode", "auto").strip().lower() or "auto"
            if match_mode not in {"auto", "and", "or", "hybrid"}:
                return tool_error(f"Invalid match_mode: {match_mode}")
            hits = self.index.search(
                query,
                source=parse_str(args, "source"),
                limit=parse_int(args, "limit", 5, min_val=1, max_val=50),
                match_mode=match_mode,
                with_annotations=parse_bool(args, "with_annotations", True),
            )
            return tool_json({"query": query, "match_mode": match_mode, "count": len(hits), "hits": hits})

        if name == "read_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            doc = self.index.get_doc(
                key,
                offset=parse_int(args, "offset", 0, min_val=0, max_val=10_000_000),
                max_chars=parse_int(args, "max_chars", 8000, min_val=0, max_val=200_000),
                section=parse_str(args, "section"),
                start_line=parse_int(args, "start_line", 0, min_val=0, max_val=1_000_000),
                end_line=parse_int(args, "end_line", 0, min_val=0, max_val=1_000_000),
                with_annotation=parse_bool(args, "with_annotation", True),
            )
            if doc is None:
                return tool_error(f"Document not found: {key}")
            if parse_bool(args, "sanitize", False) and isinstance(doc.get("content"), str):
                clean_md, stats = sanitize_markdown(doc["content"])
                doc = {**doc, "content": clean_md, "sanitized": True, "sanitized_stats": stats}
            return tool_json(doc)

        if name == "grep_doc":
            key = parse_str(args, "path_or_url").strip()
            pattern = parse_str(args, "pattern").strip()
            if not key or not pattern:
                return tool_error("Missing required arguments: path_or_url and pattern")
            res = self.index.grep_doc(
                key,
                pattern,
                section=parse_str(args, "section"),
                regex=parse_bool(args, "regex", False),
                case_sensitive=parse_bool(args, "case_sensitive", False),
                context_lines=parse_int(args, "context_lines", 2, min_val=0, max_val=5),
                max_matches=parse_int(args, "max_matches", 20, min_val=1, max_val=50),
                with_annotation=parse_bool(args, "with_annotation", True),
            )
            if res is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(res)

        if name == "tables_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            res = self.index.tables_doc(
                key,
                section=parse_str(args, "section"),
                query=parse_str(args, "query"),
                max_tables=parse_int(args, "max_tables", 20, min_val=1, max_val=50),
                with_annotation=parse_bool(args, "with_annotation", True),
            )
            if res is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(res)

        if name == "links_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            res = self.index.links_doc(
                key,
                section=parse_str(args, "section"),
                kind=parse_str(args, "kind"),
                query=parse_str(args, "query"),
                include_images=parse_bool(args, "include_images", False),
                max_links=parse_int(args, "max_links", 100, min_val=1, max_val=500),
                with_annotation=parse_bool(args, "with_annotation", True),
            )
            if res is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(res)

        if name == "snippets_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            res = self.index.snippets_doc(
                key,
                section=parse_str(args, "section"),
                lang=parse_str(args, "lang"),
                query=parse_str(args, "query"),
                max_snippets=parse_int(args, "max_snippets", 50, min_val=1, max_val=200),
                with_annotation=parse_bool(args, "with_annotation", True),
            )
            if res is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(res)

        if name == "outline_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            outline = self.index.get_outline(key)
            if outline is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(outline)

        if name == "search_snippets":
            query = parse_str(args, "query").strip()
            if not query:
                return tool_error("Missing required argument: query")
            res = self.index.search_snippets(
                query,
                source=parse_str(args, "source"),
                lang=parse_str(args, "lang"),
                limit=parse_int(args, "limit", 10, min_val=1, max_val=100),
                max_code_chars=parse_int(args, "max_code_chars", 4000, min_val=0, max_val=50_000),
            )
            return tool_json(res)

        if name == "backlinks_doc":
            key = parse_str(args, "path_or_url").strip()
            if not key:
                return tool_error("Missing required argument: path_or_url")
            res = self.index.backlinks_doc(
                key,
                limit=parse_int(args, "limit", 100, min_val=1, max_val=500),
            )
            if res is None:
                return tool_error(f"Document not found: {key}")
            return tool_json(res)

        if name == "check_links":
            res = self.index.check_links(
                source=parse_str(args, "source"),
                limit=parse_int(args, "limit", 200, min_val=1, max_val=1000),
            )
            return tool_json(res)

        if name == "audit_docs":
            min_sev = parse_str(args, "min_severity").strip().lower() or "low"
            if min_sev not in ("low", "medium", "high"):
                return tool_error("Invalid min_severity: must be 'low', 'medium', or 'high'")
            res = audit_corpus(
                self.index,
                source=parse_str(args, "source"),
                min_severity=min_sev,
                limit=parse_int(args, "limit", 200, min_val=1, max_val=2000),
            )
            return tool_json(res)

        if name == "pack_context":
            match_mode = parse_str(args, "match_mode", "auto").strip().lower() or "auto"
            if match_mode not in {"auto", "and", "or", "hybrid"}:
                return tool_error(f"Invalid match_mode: {match_mode}")
            res = pack_context(
                self.index,
                query=parse_str(args, "query"),
                source=parse_str(args, "source"),
                section=parse_str(args, "section"),
                max_tokens=parse_int(args, "max_tokens", 4000, min_val=100, max_val=64_000),
                max_chars=parse_int(args, "max_chars", 0, min_val=0, max_val=500_000),
                sanitize=parse_bool(args, "sanitize", True),
                limit=parse_int(args, "limit", 20, min_val=1, max_val=100),
                match=match_mode,
            )
            return tool_json(res)

        if name == "list_sources":
            sources = self.index.list_sources()
            return tool_json({"count": len(sources), "sources": sources})

        if name == "list_docs":
            docs = self.index.list_docs(
                source=parse_str(args, "source"),
                limit=parse_int(args, "limit", 50, min_val=1, max_val=200),
                offset=parse_int(args, "offset", 0, min_val=0, max_val=1_000_000),
            )
            return tool_json({"count": len(docs), "docs": docs})

        if name == "list_annotations":
            items = self.index.list_annotations(source=parse_str(args, "source"))
            return tool_json({"count": len(items), "annotations": items})

        if name == "validate_manifest":
            raw_content = args.get("content")
            if not isinstance(raw_content, str):
                return tool_error("Missing or invalid required argument: content (string)")
            if len(raw_content.encode("utf-8", errors="ignore")) > _MAX_VALIDATE_BYTES:
                return tool_error(
                    f"Manifest content exceeds max size limit ({_MAX_VALIDATE_BYTES} bytes)."
                )
            rep = validate_manifest(
                raw_content,
                path=parse_str(args, "path", "llms.txt") or "llms.txt",
                base_url=parse_str(args, "base_url", ""),
                strict=parse_bool(args, "strict", False),
                allow_private=parse_bool(args, "allow_private", False),
                include_hygiene=parse_bool(args, "include_hygiene", True),
            )
            return tool_json(rep)

        if name == "annotate_doc":
            if not self.allow_annotations:
                return tool_error("Annotations write tool is disabled in read-only MCP mode.")
            doc_key = parse_str(args, "doc_key").strip()
            if not doc_key:
                return tool_error("Missing required argument: doc_key")
            if parse_bool(args, "clear", False):
                cleared = self.index.clear_annotation(doc_key)
                return tool_json({"doc_key": doc_key, "cleared": cleared})
            note = parse_str(args, "note").strip()
            if not note:
                return tool_error("Missing required argument: note")
            tags = args.get("tags")
            if tags is not None and not isinstance(tags, (str, list)):
                return tool_error("Invalid argument `tags`: must be a list of strings")
            if isinstance(tags, list) and not all(isinstance(t, str) for t in tags):
                return tool_error("Invalid argument `tags`: all tag entries must be strings")
            saved = self.index.set_annotation(doc_key, note, tags=tags)
            return tool_json(saved)

        return tool_error(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        if not isinstance(msg, dict):
            return rpc_err(None, -32600, "Invalid Request: payload must be a JSON object")
        req_id = msg.get("id")
        method = msg.get("method", "")
        if not isinstance(method, str):
            return rpc_err(req_id, -32600, "Invalid Request: method must be a string")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return rpc_err(req_id, -32602, "Params must be a JSON object")

        if req_id is None and method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_proto = str(params.get("protocolVersion") or PROTOCOL_VERSION)
            return rpc_ok(
                req_id,
                {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "llms-txt-index", "version": __version__},
                },
            )

        if method == "ping":
            return rpc_ok(req_id, {})

        if method == "tools/list":
            return rpc_ok(req_id, {"tools": self._tools_spec()})

        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return rpc_err(req_id, -32602, "Tool arguments must be a JSON object")
            return rpc_ok(req_id, self._call_tool(name, args))

        if method == "resources/list":
            docs = self.index.list_docs(limit=200)
            resources = [
                {
                    "uri": f"{_RESOURCE_PREFIX}{d['path']}",
                    "name": d["title"],
                    "description": d["summary"],
                    "mimeType": "text/markdown",
                }
                for d in docs
            ]
            return rpc_ok(req_id, {"resources": resources})

        if method == "resources/read":
            uri = str(params.get("uri", ""))
            if not uri.startswith(_RESOURCE_PREFIX):
                return rpc_err(req_id, -32602, f"Invalid resource URI scheme: {uri}")
            path = uri.removeprefix(_RESOURCE_PREFIX)
            if not path:
                return rpc_err(req_id, -32602, "Resource URI is missing document path")
            doc = self.index.get_doc(path)
            if not doc:
                return rpc_err(req_id, -32002, f"Resource not found: {uri}")
            return rpc_ok(
                req_id,
                {
                    "contents": [
                        {"uri": uri, "mimeType": "text/markdown", "text": doc["content"]}
                    ]
                },
            )

        if req_id is None:
            return None
        return rpc_err(req_id, -32601, f"Method not found: {method}")

    def serve(self, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
        """Run stdio loop supporting both newline-delimited JSON and Content-Length framing."""
        inp = stdin or sys.stdin.buffer
        out = stdout or sys.stdout.buffer
        while True:
            msg, framed = read_rpc_message(inp)
            if msg is None:
                break
            if "_parse_error" in msg:
                resp = rpc_err(None, -32700, msg["_parse_error"])
            elif "_invalid_request" in msg:
                resp = rpc_err(None, -32600, msg["_invalid_request"])
            else:
                try:
                    resp = self.handle_message(msg)
                except Exception:  # noqa: BLE001 — JSON-RPC stdio server must never crash or leak tracebacks
                    req_id = msg.get("id") if isinstance(msg, dict) else None
                    resp = rpc_err(req_id, -32603, "Internal server error") if req_id is not None else None
            if resp is not None:
                write_rpc_message(out, resp, framed=framed)


__all__ = [
    "ANNOTATE_TOOL_SPEC",
    "MAX_RPC_BODY_BYTES",
    "PROTOCOL_VERSION",
    "TOOLS_SPEC",
    "StdioMCPServer",
    "_read_rpc_message",
]
