"""tables.py — Fence-aware GitHub Flavored Markdown (GFM) table extraction (CarveLab pattern)."""

from __future__ import annotations

from typing import Any

from llms_txt_index.links import _FENCE_RE, _step_fence


def _has_closing_backticks(text: str, pos: int, count: int) -> bool:
    """Return True if an exact run of `count` backticks closes a code span later in `text`."""
    n = len(text)
    i = pos
    while i < n:
        if text[i] == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            if j - i == count:
                return True
            i = j
            continue
        i += 1
    return False


def _unescaped_ends_with_pipe(text: str) -> bool:
    if not text.endswith("|"):
        return False
    prefix = text[:-1]
    return (len(prefix) - len(prefix.rstrip("\\"))) % 2 == 0


def parse_gfm_row(line: str, *, require_outer_pipes: bool = True) -> list[str] | None:
    """Parse a pipe-delimited GFM row, keeping escaped pipes and inline-code pipes intact."""
    stripped = line.strip()
    if "|" not in stripped:
        return None
    if require_outer_pipes:
        if not stripped.startswith("|") or not _unescaped_ends_with_pipe(stripped) or len(stripped) < 2:
            return None
        core = stripped[1:-1]
    else:
        core = stripped.removeprefix("|")
        if _unescaped_ends_with_pipe(core):
            core = core[:-1]

    cells: list[str] = []
    current: list[str] = []
    backslashes = 0
    bt_len = 0
    i = 0
    n = len(core)
    while i < n:
        ch = core[i]
        if ch == "`" and backslashes % 2 == 0:
            j = i
            while j < n and core[j] == "`":
                j += 1
            run = j - i
            if bt_len == 0 and _has_closing_backticks(core, j, run):
                bt_len = run
            elif bt_len == run:
                bt_len = 0
            current.extend(core[i:j])
            backslashes = 0
            i = j
            continue
        if ch == "|" and bt_len == 0 and backslashes % 2 == 0:
            cells.append("".join(current).strip())
            current = []
            backslashes = 0
            i += 1
            continue
        if ch == "|" and bt_len == 0 and backslashes % 2 == 1 and current and current[-1] == "\\":
            current[-1] = "|"
            backslashes = 0
            i += 1
            continue
        current.append(ch)
        backslashes = backslashes + 1 if ch == "\\" else 0
        i += 1
    cells.append("".join(current).strip())
    return cells


def _is_separator_row(line: str, expected_cols: int, *, require_outer_pipes: bool = False) -> bool:
    cells = parse_gfm_row(line, require_outer_pipes=require_outer_pipes)
    if not cells or len(cells) != expected_cols:
        return False
    for cell in cells:
        compact = cell.replace(" ", "")
        if not compact:
            return False
        inner = compact.lstrip(":").rstrip(":")
        if not inner or set(inner) != {"-"}:
            return False
    return True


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
    fence_char = ""
    fence_len = 0
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        inside, fence_char, fence_len = _step_fence(line, fence_char, fence_len)
        if inside or idx + 1 >= total:
            idx += 1
            continue

        headers = parse_gfm_row(line, require_outer_pipes=False)
        if not headers or not _is_separator_row(lines[idx + 1], len(headers), require_outer_pipes=False):
            idx += 1
            continue

        start_idx = idx
        idx += 2
        raw_rows: list[list[str]] = []
        while idx < total:
            cur_line = lines[idx]
            if _FENCE_RE.match(cur_line) or not cur_line.strip():
                break
            parsed = parse_gfm_row(cur_line, require_outer_pipes=False)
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
