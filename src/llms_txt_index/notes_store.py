"""annotations.py — Persistent local agent annotations stored in SQLite (`docs.db`).

Inspired by `andrewyng/context-hub` local annotations (MIT), implemented with
zero telemetry and full canonical path/URL resolution inside the SQLite index so
agent notes survive upstream doc re-syncs and pruning.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from typing import Any

ANNOTATIONS_DDL = """
CREATE TABLE IF NOT EXISTS annotations (
    doc_key TEXT PRIMARY KEY,
    note TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


def _normalize_tags(tags: Iterable[str] | str | None) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        raw_items: list[Any] = tags.split(",")
    elif isinstance(tags, (list, tuple, set, frozenset)):
        raw_items = list(tags)
    else:
        raise TypeError(f"Invalid tags type: expected list of strings or comma-separated string, got {type(tags).__name__}")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            raise TypeError(f"Invalid tag entry: expected string, got {type(item).__name__}")
        cleaned = item.strip().lower()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    raw_tags = row["tags"] or "[]"
    try:
        parsed_tags = json.loads(raw_tags)
        if not isinstance(parsed_tags, list):
            parsed_tags = []
    except json.JSONDecodeError:
        parsed_tags = []
    return {
        "doc_key": row["doc_key"],
        "note": row["note"],
        "tags": parsed_tags,
        "updated_at": row["updated_at"],
    }


def resolve_doc_key(conn: sqlite3.Connection, doc_key: str) -> str:
    """Resolve URL or path to canonical indexed `docs.path` when present."""
    key = doc_key.strip()
    if not key:
        raise ValueError("doc_key must not be empty")
    row = conn.execute(
        "SELECT path FROM docs WHERE path = ? OR url = ? LIMIT 1",
        (key, key),
    ).fetchone()
    return str(row["path"]) if row else key


def set_annotation(
    conn: sqlite3.Connection,
    doc_key: str,
    note: str,
    tags: Iterable[str] | str | None = None,
) -> dict[str, Any]:
    canonical = resolve_doc_key(conn, doc_key)
    cleaned_note = note.strip()
    if not cleaned_note:
        raise ValueError("Annotation note must not be empty")
    norm_tags = _normalize_tags(tags)
    conn.execute(
        """
        INSERT INTO annotations(doc_key, note, tags)
        VALUES (?, ?, ?)
        ON CONFLICT(doc_key) DO UPDATE SET
            note=excluded.note,
            tags=excluded.tags,
            updated_at=CURRENT_TIMESTAMP
        """,
        (canonical, cleaned_note, json.dumps(norm_tags, ensure_ascii=False)),
    )
    conn.commit()
    row = conn.execute(
        "SELECT doc_key, note, tags, updated_at FROM annotations WHERE doc_key = ?",
        (canonical,),
    ).fetchone()
    return _row_to_dict(row)


def get_annotation(conn: sqlite3.Connection, doc_key: str) -> dict[str, Any] | None:
    canonical = resolve_doc_key(conn, doc_key)
    row = conn.execute(
        "SELECT doc_key, note, tags, updated_at FROM annotations WHERE doc_key = ?",
        (canonical,),
    ).fetchone()
    if row is None and canonical != doc_key.strip():
        row = conn.execute(
            "SELECT doc_key, note, tags, updated_at FROM annotations WHERE doc_key = ?",
            (doc_key.strip(),),
        ).fetchone()
    return _row_to_dict(row) if row else None


def clear_annotation(conn: sqlite3.Connection, doc_key: str) -> bool:
    canonical = resolve_doc_key(conn, doc_key)
    cur = conn.execute("DELETE FROM annotations WHERE doc_key = ?", (canonical,))
    if cur.rowcount == 0 and canonical != doc_key.strip():
        cur = conn.execute("DELETE FROM annotations WHERE doc_key = ?", (doc_key.strip(),))
    conn.commit()
    return cur.rowcount > 0


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_annotations(conn: sqlite3.Connection, source: str = "") -> list[dict[str, Any]]:
    src = (source or "").strip().lower()
    if src:
        escaped_src = _escape_like(src)
        rows = conn.execute(
            """
            SELECT a.doc_key, a.note, a.tags, a.updated_at
            FROM annotations a
            LEFT JOIN docs d ON d.path = a.doc_key
            WHERE lower(COALESCE(d.source, '')) = ? OR lower(a.doc_key) LIKE ? ESCAPE '\\'
            ORDER BY a.updated_at DESC, a.doc_key ASC
            """,
            (src, f"{escaped_src}/%"),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT doc_key, note, tags, updated_at FROM annotations "
            "ORDER BY updated_at DESC, doc_key ASC"
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def fetch_annotations_map(conn: sqlite3.Connection, doc_keys: Iterable[str]) -> dict[str, dict[str, Any]]:
    keys = [k for k in dict.fromkeys(doc_keys) if k]
    if not keys:
        return {}
    placeholders = ",".join("?" for _ in keys)
    rows = conn.execute(
        f"SELECT doc_key, note, tags, updated_at FROM annotations WHERE doc_key IN ({placeholders})",
        keys,
    ).fetchall()
    return {str(r["doc_key"]): _row_to_dict(r) for r in rows}
