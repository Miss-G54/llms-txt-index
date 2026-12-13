"""mcp_server.py — Zero-dependency JSON-RPC 2.0 stdio MCP server for `llms-txt-index`."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from llms_txt_index import __version__
from llms_txt_index.mcp_specs import ANNOTATE_TOOL_SPEC, TOOLS_SPEC
from llms_txt_index.storage import DocsIndex

PROTOCOL_VERSION = "2024-11-05"
MAX_RPC_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB framing cap
_MAX_RPC_HEADERS = 32
_MAX_RPC_HEADER_LINE = 8192
_RESOURCE_PREFIX = "llms-doc:///"


def _parse_int(
    args: dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int = 0,
    max_val: int = 1_000_000,
) -> int:
    raw = args.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise TypeError(f"Invalid integer argument `{key}`: {raw!r}")
    if isinstance(raw, str):
        raw = raw.strip()
        if not raw:
            return default
        try:
            val = int(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid integer argument `{key}`: {raw!r}") from exc
    else:
        val = raw
    return max(min_val, min(val, max_val))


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
            return _tool_error(str(exc))

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "search_docs":
            query = str(args.get("query", "")).strip()
            if not query:
                return _tool_error("Missing required argument: query")
            hits = self.index.search(
                query,
                source=str(args.get("source", "")),
                limit=_parse_int(args, "limit", 5, min_val=1, max_val=50),
                with_annotations=bool(args.get("with_annotations", True)),
            )
            return _tool_json({"query": query, "count": len(hits), "hits": hits})

        if name == "read_doc":
            key = str(args.get("path_or_url", "")).strip()
            if not key:
                return _tool_error("Missing required argument: path_or_url")
            doc = self.index.get_doc(
                key,
                offset=_parse_int(args, "offset", 0, min_val=0, max_val=10_000_000),
                max_chars=_parse_int(args, "max_chars", 8000, min_val=0, max_val=200_000),
                section=str(args.get("section", "")),
                start_line=_parse_int(args, "start_line", 0, min_val=0, max_val=1_000_000),
                end_line=_parse_int(args, "end_line", 0, min_val=0, max_val=1_000_000),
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
            res = self.index.grep_doc(
                key,
                pattern,
                section=str(args.get("section", "")),
                regex=bool(args.get("regex", False)),
                case_sensitive=bool(args.get("case_sensitive", False)),
                context_lines=_parse_int(args, "context_lines", 2, min_val=0, max_val=5),
                max_matches=_parse_int(args, "max_matches", 20, min_val=1, max_val=50),
                with_annotation=bool(args.get("with_annotation", True)),
            )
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
                max_tables=_parse_int(args, "max_tables", 20, min_val=1, max_val=50),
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
                max_links=_parse_int(args, "max_links", 100, min_val=1, max_val=500),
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
                max_snippets=_parse_int(args, "max_snippets", 50, min_val=1, max_val=200),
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
                limit=_parse_int(args, "limit", 50, min_val=1, max_val=200),
                offset=_parse_int(args, "offset", 0, min_val=0, max_val=1_000_000),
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
            if tags is not None and not isinstance(tags, (str, list)):
                return _tool_error("Invalid argument `tags`: must be a list of strings")
            if isinstance(tags, list):
                tags = [str(t) for t in tags]
            saved = self.index.set_annotation(doc_key, note, tags=tags)
            return _tool_json(saved)

        return _tool_error(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        if not isinstance(msg, dict):
            return _err(None, -32600, "Invalid Request: payload must be a JSON object")
        req_id = msg.get("id")
        method = msg.get("method", "")
        if not isinstance(method, str):
            return _err(req_id, -32600, "Invalid Request: method must be a string")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return _err(req_id, -32602, "Params must be a JSON object")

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
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return _err(req_id, -32602, "Tool arguments must be a JSON object")
            return _ok(req_id, self._call_tool(name, args))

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
            return _ok(req_id, {"resources": resources})

        if method == "resources/read":
            uri = str(params.get("uri", ""))
            if not uri.startswith(_RESOURCE_PREFIX):
                return _err(req_id, -32602, f"Invalid resource URI scheme: {uri}")
            path = uri.removeprefix(_RESOURCE_PREFIX)
            if not path:
                return _err(req_id, -32602, "Resource URI is missing document path")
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
            elif "_invalid_request" in msg:
                resp = _err(None, -32600, msg["_invalid_request"])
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


def _decode_json_object(raw: bytes, *, framed: bool) -> tuple[dict[str, Any], bool]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        kind = "JSON payload" if framed else "JSON line"
        return {"_parse_error": f"Invalid {kind}: {exc}"}, framed
    if not isinstance(parsed, dict):
        return {"_invalid_request": "JSON-RPC payload must be a JSON object"}, framed
    return parsed, framed


def _read_rpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, bool]:
    while True:
        line = stream.readline(_MAX_RPC_HEADER_LINE + 1)
        if not line:
            return None, False
        if len(line) > _MAX_RPC_HEADER_LINE and not line.lower().startswith(b"content-length:"):
            # Could be a valid large newline-delimited JSON line up to MAX_RPC_BODY_BYTES.
            rest = stream.readline(MAX_RPC_BODY_BYTES - len(line) + 1)
            line = line + rest
            if len(line) > MAX_RPC_BODY_BYTES:
                return {"_parse_error": f"JSON line exceeded {MAX_RPC_BODY_BYTES} bytes cap"}, False
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                return {"_parse_error": f"Invalid Content-Length: {exc}"}, True
            if length < 0 or length > MAX_RPC_BODY_BYTES:
                return {
                    "_parse_error": f"Content-Length out of bounds (0..{MAX_RPC_BODY_BYTES}): {length}"
                }, True
            hdr_count = 0
            while True:
                hdr = stream.readline(_MAX_RPC_HEADER_LINE + 1)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
                hdr_count += 1
                if hdr_count > _MAX_RPC_HEADERS or len(hdr) > _MAX_RPC_HEADER_LINE:
                    return {"_parse_error": "Excessive RPC header count or size"}, True
            body = stream.read(length)
            return _decode_json_object(body, framed=True)
        return _decode_json_object(stripped, framed=False)


def _write_rpc_message(stream: BinaryIO, payload: dict[str, Any], *, framed: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


__all__ = [
    "ANNOTATE_TOOL_SPEC",
    "MAX_RPC_BODY_BYTES",
    "PROTOCOL_VERSION",
    "TOOLS_SPEC",
    "StdioMCPServer",
    "_read_rpc_message",
]
