"""tables.py — Fence-aware GitHub Flavored Markdown (GFM) table extraction (CarveLab pattern)."""

from __future__ import annotations

import re
from typing import Any

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_SEPARATOR_CELL_RE = re.compile(r"^:?-{1,}:?$")


def parse_gfm_row(line: str) -> list[str] | None:
    """Parse one pipe-delimited GFM row into trimmed cells, preserving escaped pipes."""
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|") or len(stripped) < 2:
        return None
    suffix = stripped[:-1]
    if (len(suffix) - len(suffix.rstrip("\\"))) % 2 != 0:
        return None

    cells: list[str] = []
    current: list[str] = []
    backslashes = 0
    for ch in stripped[1:-1]:
        if ch == "|" and backslashes % 2 == 0:
            cells.append("".join(current).strip())
            current = []
            backslashes = 0
            continue
        if ch == "|" and backslashes % 2 == 1 and current and current[-1] == "\\":
            current[-1] = "|"
            backslashes = 0
            continue
        current.append(ch)
        backslashes = backslashes + 1 if ch == "\\" else 0
    cells.append("".join(current).strip())
    return cells


def _is_separator_row(line: str, expected_cols: int) -> bool:
    cells = parse_gfm_row(line)
    if not cells or len(cells) != expected_cols:
        return False
    return all(_SEPARATOR_CELL_RE.match(cell.replace(" ", "")) for cell in cells)


def _normalize_row(row: list[str], col_count: int) -> list[str]:
    if len(row) == col_count:
        return row
    if len(row) < col_count:
        return row + [""] * (col_count - len(row))
    return row[:col_count]


def extract_tables(
    markdown: str,
    *,
    query: str = "",
    line_offset: int = 0,
    max_tables: int = 20,
) -> list[dict[str, Any]]:
    """Extract structured GFM tables outside fenced code blocks, with optional query filter."""
    if not markdown:
        return []
    cap = max(1, min(int(max_tables or 20), 50))
    needle = (query or "").strip().lower()
    lines = markdown.splitlines()

    tables: list[dict[str, Any]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        fence_m = _FENCE_RE.match(line)
        if fence_m:
            marker = fence_m.group(1)
            if not in_fence:
                in_fence, fence_char, fence_len = True, marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence, fence_char, fence_len = False, "", 0
            idx += 1
            continue

        if in_fence or idx + 1 >= total:
            idx += 1
            continue

        headers = parse_gfm_row(line)
        if not headers or not _is_separator_row(lines[idx + 1], len(headers)):
            idx += 1
            continue

        start_idx = idx
        idx += 2
        raw_rows: list[list[str]] = []
        while idx < total:
            cur_line = lines[idx]
            if _FENCE_RE.match(cur_line):
                break
            parsed = parse_gfm_row(cur_line)
            if parsed is None:
                break
            raw_rows.append(_normalize_row(parsed, len(headers)))
            idx += 1

        end_idx = idx - 1
        total_rows = len(raw_rows)
        if needle:
            header_hit = any(needle in h.lower() for h in headers)
            filtered_rows = (
                raw_rows
                if header_hit
                else [r for r in raw_rows if any(needle in c.lower() for c in r)]
            )
            if not header_hit and not filtered_rows:
                continue
        else:
            filtered_rows = raw_rows

        records = [dict(zip(headers, row, strict=True)) for row in filtered_rows]
        tables.append(
            {
                "index": len(tables) + 1,
                "headers": headers,
                "rows": filtered_rows,
                "records": records,
                "row_count": len(filtered_rows),
                "total_rows": total_rows,
                "line_start": start_idx + 1 + line_offset,
                "line_end": end_idx + 1 + line_offset,
            }
        )
        if len(tables) >= cap:
            break

    return tables
