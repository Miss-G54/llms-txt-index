"""links.py — Fence-aware Markdown link extractor and cross-doc path resolver (CarveLab pattern)."""

from __future__ import annotations

import posixpath
import re
from typing import Any
from urllib.parse import unquote, urlsplit

_FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_REF_DEF_RE = re.compile(
    r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>\n]+)>|(\S+))"
    r"(?:[ \t]+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?[ \t]*$"
)


def _mask_inline_code(line: str) -> str:
    """Replace CommonMark single/multi-backtick inline code spans with spaces."""
    if "`" not in line:
        return line
    out = list(line)
    n = len(line)
    i = 0
    while i < n:
        if line[i] == "\\":
            i += 2
            continue
        if line[i] != "`":
            i += 1
            continue
        tick_start = i
        while i < n and line[i] == "`":
            i += 1
        tick_len = i - tick_start
        j = i
        matched_end = -1
        while j < n:
            if line[j] == "`":
                close_start = j
                while j < n and line[j] == "`":
                    j += 1
                if j - close_start == tick_len:
                    matched_end = j
                    break
            else:
                j += 1
        if matched_end != -1:
            for k in range(tick_start, matched_end):
                out[k] = " "
            i = matched_end
    return "".join(out)


def _step_fence(line: str, fence_char: str, fence_len: int) -> tuple[bool, str, int]:
    """Track CommonMark code fences; returns (inside_fence, new_char, new_len)."""
    fence_m = _FENCE_RE.match(line)
    if fence_m:
        marker = fence_m.group(1)
        ch, length = marker[0], len(marker)
        if not fence_char:
            if ch == "`" and "`" in line[fence_m.end() :]:
                return False, "", 0
            return True, ch, length
        stripped = line.strip()
        if ch == fence_char and length >= fence_len and stripped == ch * len(stripped):
            return True, "", 0
    return bool(fence_char), fence_char, fence_len


def collect_reference_defs(markdown: str) -> dict[str, str]:
    """Collect `[id]: target` reference-link definitions outside fenced code blocks."""
    defs: dict[str, str] = {}
    fence_char = ""
    fence_len = 0
    for line in markdown.splitlines():
        inside, fence_char, fence_len = _step_fence(line, fence_char, fence_len)
        if inside:
            continue
        m = _REF_DEF_RE.match(line)
        if m:
            ref_id = m.group(1).strip().lower()
            target = (m.group(2) if m.group(2) is not None else m.group(3) or "").strip()
            if ref_id and target and ref_id not in defs:
                defs[ref_id] = target
    return defs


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
    if norm in (".", "..") or norm.startswith("../"):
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

    if scheme in ("http", "https") or (not scheme and parsed.netloc):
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
    if not parsed.path and (fragment or parsed.query):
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


def _find_closing_bracket(line: str, start: int) -> int:
    i = start
    depth = 1
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == "[":
            depth += 1
        elif line[i] == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _parse_inline_dest(line: str, paren_open: int) -> tuple[str, int] | None:
    """Parse `(dest "optional title")` with balanced parens or `<spaced dest>`."""
    n = len(line)
    i = paren_open + 1
    while i < n and line[i] in (" ", "\t"):
        i += 1
    if i >= n:
        return None
    if line[i] == "<":
        end_ang = line.find(">", i + 1)
        if end_ang == -1:
            return None
        target = line[i : end_ang + 1]
        j = end_ang + 1
    else:
        j = i
        depth = 0
        while j < n:
            ch = line[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    return line[i:j], j + 1
                depth -= 1
            elif ch in (" ", "\t") and depth == 0:
                break
            j += 1
        target = line[i:j]

    if not target:
        return None
    while j < n and line[j] in (" ", "\t"):
        j += 1
    if j < n and line[j] == ")":
        return target, j + 1
    if j < n and line[j] in ('"', "'", "("):
        close_q = ")" if line[j] == "(" else line[j]
        j += 1
        while j < n and line[j] != close_q:
            j += 2 if line[j] == "\\" else 1
        if j >= n:
            return None
        j += 1
        while j < n and line[j] in (" ", "\t"):
            j += 1
        if j < n and line[j] == ")":
            return target, j + 1
    return None


def _iter_line_links(line: str, ref_defs: dict[str, str], orig_line: str = "") -> list[tuple[bool, str, str]]:
    """Yield (is_image, label, raw_target) tuples from one Markdown line."""
    src_line = orig_line or line
    out: list[tuple[bool, str, str]] = []
    n = len(line)
    i = 0
    while i < n:
        if line[i] == "\\":
            i += 2
            continue
        is_image = line[i] == "!" and i + 1 < n and line[i + 1] == "["
        bracket_start = i + 1 if is_image else i
        if line[bracket_start] != "[":
            i += 1
            continue
        close_label = _find_closing_bracket(line, bracket_start + 1)
        if close_label == -1:
            i = bracket_start + 1
            continue
        label = src_line[bracket_start + 1 : close_label].strip()
        nxt = close_label + 1
        if nxt < n and line[nxt] == "(":
            parsed = _parse_inline_dest(line, nxt)
            if parsed is not None:
                raw_target, after = parsed
                out.append((is_image, label, raw_target))
                i = after
                continue
        elif nxt < n and line[nxt] == "[":
            close_ref = _find_closing_bracket(line, nxt + 1)
            if close_ref != -1:
                ref_key = (src_line[nxt + 1 : close_ref].strip() or label).lower()
                if ref_key in ref_defs:
                    out.append((is_image, label, ref_defs[ref_key]))
                    i = close_ref + 1
                    continue
        elif label.lower() in ref_defs:
            out.append((is_image, label, ref_defs[label.lower()]))
            i = close_label + 1
            continue
        i = close_label + 1
    return out


def extract_links(
    markdown: str,
    *,
    doc_path: str = "",
    known_paths: set[str] | None = None,
    ref_defs: dict[str, str] | None = None,
    kind: str = "",
    query: str = "",
    include_images: bool = False,
    line_offset: int = 0,
    max_links: int = 100,
) -> list[dict[str, Any]]:
    """Extract Markdown links (inline, balanced-paren, <spaced>, and [label][ref]) outside code."""
    kind_filter = kind.strip().lower()
    if kind_filter == "all":
        kind_filter = ""
    q_low = query.strip().lower()
    cap = max(1, min(int(max_links or 100), 500))
    resolved_defs = ref_defs if ref_defs is not None else collect_reference_defs(markdown)

    links: list[dict[str, Any]] = []
    fence_char = ""
    fence_len = 0

    for idx, line in enumerate(markdown.splitlines(), start=1):
        inside, fence_char, fence_len = _step_fence(line, fence_char, fence_len)
        if inside or _REF_DEF_RE.match(line):
            continue

        masked = _mask_inline_code(line)
        for is_image, label, raw_target in _iter_line_links(masked, resolved_defs, orig_line=line):
            if is_image and not include_images:
                continue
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
