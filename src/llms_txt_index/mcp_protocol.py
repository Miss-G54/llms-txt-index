"""mcp_protocol.py — JSON-RPC 2.0 stdio framing and strict argument parsers for MCP."""

from __future__ import annotations

import json
from typing import Any, BinaryIO

PROTOCOL_VERSION = "2024-11-05"
MAX_RPC_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB framing cap
_MAX_RPC_HEADERS = 32
_MAX_RPC_HEADER_LINE = 8192
_MAX_DRAIN_BYTES = 16 * 1024 * 1024


def parse_int(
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


def parse_bool(args: dict[str, Any], key: str, default: bool) -> bool:
    raw = args.get(key)
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise TypeError(f"Invalid boolean argument `{key}`: expected true/false, got {raw!r}")
    return raw


def parse_str(args: dict[str, Any], key: str, default: str = "") -> str:
    raw = args.get(key)
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise TypeError(f"Invalid string argument `{key}`: expected string, got {type(raw).__name__}")
    return raw


def rpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def rpc_err(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def tool_json(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": False,
    }


def tool_error(message: str) -> dict[str, Any]:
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


def _is_framed_header(stripped: bytes) -> bool:
    low = stripped.lower()
    return low.startswith((b"content-length:", b"content-type:"))


def _drain_line(stream: BinaryIO) -> None:
    drained = 0
    while drained < _MAX_DRAIN_BYTES:
        chunk = stream.readline(65536)
        if not chunk or chunk.endswith(b"\n"):
            break
        drained += len(chunk)


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_rpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, bool]:
    """Read one JSON-RPC message supporting Content-Length framing (any header order) and NDJSON."""
    while True:
        line = stream.readline(_MAX_RPC_HEADER_LINE + 1)
        if not line:
            return None, False
        if len(line) > _MAX_RPC_HEADER_LINE and not _is_framed_header(line.strip()):
            rest = stream.readline(MAX_RPC_BODY_BYTES - len(line) + 1)
            line = line + rest
            if len(line) > MAX_RPC_BODY_BYTES:
                if not line.endswith(b"\n"):
                    _drain_line(stream)
                return {"_parse_error": f"JSON line exceeded {MAX_RPC_BODY_BYTES} bytes cap"}, False
        stripped = line.strip()
        if not stripped:
            continue
        if _is_framed_header(stripped):
            content_length: int | None = None
            hdr_lines = [line]
            while True:
                if len(hdr_lines) > _MAX_RPC_HEADERS or len(hdr_lines[-1]) > _MAX_RPC_HEADER_LINE:
                    return {"_parse_error": "Excessive RPC header count or size"}, True
                cur = hdr_lines[-1].strip()
                if cur.lower().startswith(b"content-length:"):
                    if content_length is not None:
                        return {"_parse_error": "Duplicate Content-Length header"}, True
                    try:
                        content_length = int(cur.split(b":", 1)[1].strip())
                    except ValueError as exc:
                        return {"_parse_error": f"Invalid Content-Length: {exc}"}, True
                    if content_length < 0 or content_length > MAX_RPC_BODY_BYTES:
                        return {
                            "_parse_error": f"Content-Length out of bounds (0..{MAX_RPC_BODY_BYTES}): {content_length}"
                        }, True
                nxt = stream.readline(_MAX_RPC_HEADER_LINE + 1)
                if not nxt or nxt in (b"\r\n", b"\n"):
                    break
                hdr_lines.append(nxt)
            if content_length is None:
                return {"_parse_error": "Missing Content-Length header"}, True
            body = _read_exact(stream, content_length)
            if content_length > 0 and len(body) == 0:
                return None, True
            if len(body) < content_length:
                return {
                    "_parse_error": f"Truncated JSON payload (expected {content_length} bytes, got {len(body)})"
                }, True
            return _decode_json_object(body, framed=True)
        return _decode_json_object(stripped, framed=False)


def write_rpc_message(stream: BinaryIO, payload: dict[str, Any], *, framed: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()
