"""links.py — Fence-aware Markdown link extractor and cross-doc path resolver (CarveLab pattern)."""

from __future__ import annotations

import posixpath
import re
from typing import Any
from urllib.parse import unquote, urlsplit

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"`+[^`]*`+")
_MD_LINK_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^\s)]+)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\)")


def _resolve_doc_target(raw_path: str, doc_path: str) -> str:
    clean = unquote(raw_path).strip()
    if not clean:
        return ""
    if clean.startswith("/"):
        norm = posixpath.normpath(clean.lstrip("/"))
    else:
        base_dir = posixpath.dirname(doc_path.strip("/")) if doc_path else ""
        joined = f"{base_dir}/{clean}" if base_dir else clean
        norm = posixpath.normpath(joined)
    if norm == ".":
        return ""
    return norm.lstrip("/")


def _classify_link(
    raw_target: str,
    *,
    doc_path: str = "",
    known_paths: set[str] | None = None,
) -> dict[str, Any]:
    target = raw_target.strip()
    if target.startswith("<") and target.endswith(">") and len(target) > 2:
        target = target[1:-1].strip()

    parsed = urlsplit(target)
    scheme = parsed.scheme.lower()
    fragment = unquote(parsed.fragment)

    if scheme in ("http", "https"):
        return {
            "target": target,
            "kind": "external",
            "domain": parsed.netloc.lower(),
            "resolved_path": "",
            "fragment": fragment,
        }
    if scheme:
        return {
            "target": target,
            "kind": "other",
            "domain": "",
            "resolved_path": "",
            "fragment": fragment,
        }
    if not parsed.path and fragment:
        return {
            "target": target,
            "kind": "anchor",
            "domain": "",
            "resolved_path": doc_path,
            "fragment": fragment,
        }

    resolved = _resolve_doc_target(parsed.path, doc_path)
    info: dict[str, Any] = {
        "target": target,
        "kind": "internal",
        "domain": "",
        "resolved_path": resolved,
        "fragment": fragment,
    }
    if known_paths is not None:
        info["indexed"] = bool(resolved and resolved in known_paths)
    return info


def extract_links(
    markdown: str,
    *,
    doc_path: str = "",
    known_paths: set[str] | None = None,
    kind: str = "",
    query: str = "",
    include_images: bool = False,
    line_offset: int = 0,
    max_links: int = 100,
) -> list[dict[str, Any]]:
    """Extract Markdown links outside code fences and inline code spans."""
    kind_filter = kind.strip().lower()
    if kind_filter == "all":
        kind_filter = ""
    q_low = query.strip().lower()
    cap = max(1, min(int(max_links or 100), 500))

    links: list[dict[str, Any]] = []
    fence_char = ""
    fence_len = 0

    for idx, line in enumerate(markdown.splitlines(), start=1):
        fence_m = _FENCE_RE.match(line)
        if fence_m:
            marker = fence_m.group(1)
            if not fence_char:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fence_char, fence_len = "", 0
            continue
        if fence_char:
            continue

        masked = _INLINE_CODE_RE.sub(" ", line)
        for match in _MD_LINK_RE.finditer(masked):
            is_image = bool(match.group(1))
            if is_image and not include_images:
                continue
            label = match.group(2).strip()
            raw_target = match.group(3).strip()
            meta = _classify_link(raw_target, doc_path=doc_path, known_paths=known_paths)

            if kind_filter and meta["kind"] != kind_filter:
                continue
            if q_low:
                hay = f"{label} {meta['target']} {meta['resolved_path']} {meta['domain']}".lower()
                if q_low not in hay:
                    continue

            links.append(
                {
                    "line": line_offset + idx,
                    "label": label,
                    "is_image": is_image,
                    **meta,
                }
            )
            if len(links) >= cap:
                return links
    return links
