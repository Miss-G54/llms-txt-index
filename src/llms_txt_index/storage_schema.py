"""storage_schema.py — SQLite WAL + FTS5 schema DDL, connection setup, and catalog queries."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import quote as _url_quote

from llms_txt_index import notes_store as _ann

DOCS_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS sources (
    name TEXT PRIMARY KEY,
    origin_url TEXT NOT NULL,
    resolved_url TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT '',
    etag TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    site_title TEXT NOT NULL DEFAULT '',
    site_summary TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS docs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT UNIQUE NOT NULL,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    section TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_docs_source ON docs(source);
CREATE INDEX IF NOT EXISTS idx_docs_url ON docs(url);

CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
    title,
    summary,
    section,
    content,
    source,
    content=docs,
    content_rowid=id,
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS docs_ai AFTER INSERT ON docs BEGIN
    INSERT INTO docs_fts(rowid, title, summary, section, content, source)
    VALUES (new.id, new.title, new.summary, new.section, new.content, new.source);
END;

CREATE TRIGGER IF NOT EXISTS docs_ad AFTER DELETE ON docs BEGIN
    INSERT INTO docs_fts(docs_fts, rowid, title, summary, section, content, source)
    VALUES('delete', old.id, old.title, old.summary, old.section, old.content, old.source);
END;

CREATE TRIGGER IF NOT EXISTS docs_au AFTER UPDATE ON docs BEGIN
    INSERT INTO docs_fts(docs_fts, rowid, title, summary, section, content, source)
    VALUES('delete', old.id, old.title, old.summary, old.section, old.content, old.source);
    INSERT INTO docs_fts(rowid, title, summary, section, content, source)
    VALUES (new.id, new.title, new.summary, new.section, new.content, new.source);
END;
"""

TRIGRAM_SCHEMA_DDL = """
CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts_trigram USING fts5(
    title,
    summary,
    content,
    content=docs,
    content_rowid=id,
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS docs_tri_ai AFTER INSERT ON docs BEGIN
    INSERT INTO docs_fts_trigram(rowid, title, summary, content)
    VALUES (new.id, new.title, new.summary, new.content);
END;

CREATE TRIGGER IF NOT EXISTS docs_tri_ad AFTER DELETE ON docs BEGIN
    INSERT INTO docs_fts_trigram(docs_fts_trigram, rowid, title, summary, content)
    VALUES('delete', old.id, old.title, old.summary, old.content);
END;

CREATE TRIGGER IF NOT EXISTS docs_tri_au AFTER UPDATE ON docs BEGIN
    INSERT INTO docs_fts_trigram(docs_fts_trigram, rowid, title, summary, content)
    VALUES('delete', old.id, old.title, old.summary, old.content);
    INSERT INTO docs_fts_trigram(rowid, title, summary, content)
    VALUES (new.id, new.title, new.summary, new.content);
END;
"""


def has_trigram_index(conn: sqlite3.Connection) -> bool:
    """Return True if the optional `docs_fts_trigram` FTS5 table exists in this DB."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='docs_fts_trigram' LIMIT 1"
    ).fetchone()
    return row is not None


def open_connection(db_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection with busy_timeout and WAL (for writable mode)."""
    if read_only:
        encoded_path = _url_quote(str(db_path.resolve()), safe="/:")
        uri = f"file:{encoded_path}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    else:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(db_path: Path) -> None:
    """Initialize docs, sources, FTS5, optional trigram FTS5, and annotations tables."""
    with closing(open_connection(db_path, read_only=False)) as conn:
        had_trigram = has_trigram_index(conn)
        conn.executescript(DOCS_SCHEMA_DDL)
        conn.executescript(_ann.ANNOTATIONS_DDL)
        try:
            conn.executescript(TRIGRAM_SCHEMA_DDL)
            if not had_trigram:
                doc_cnt = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
                if doc_cnt > 0:
                    conn.execute("INSERT INTO docs_fts_trigram(docs_fts_trigram) VALUES('rebuild')")
        except sqlite3.OperationalError:
            pass
        conn.commit()


def query_sources(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT s.name, s.origin_url, s.resolved_url, s.mode, s.site_title,
               s.site_summary, s.updated_at,
               (SELECT COUNT(*) FROM docs d WHERE d.source = s.name) AS doc_count
        FROM sources s
        ORDER BY s.name
        """
    ).fetchall()
    tracked = {r["name"]: dict(r) for r in rows}
    orphan = conn.execute(
        "SELECT source, COUNT(*) AS doc_count, MAX(updated_at) AS updated_at "
        "FROM docs GROUP BY source"
    ).fetchall()
    for r in orphan:
        if r["source"] not in tracked:
            tracked[r["source"]] = {
                "name": r["source"],
                "origin_url": "",
                "resolved_url": "",
                "mode": "local",
                "site_title": "",
                "site_summary": "",
                "updated_at": r["updated_at"],
                "doc_count": r["doc_count"],
            }
    return [tracked[k] for k in sorted(tracked)]


def query_stats(conn: sqlite3.Connection, db_path: Path) -> dict[str, Any]:
    total = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
    total_bytes = conn.execute("SELECT COALESCE(SUM(LENGTH(content)), 0) FROM docs").fetchone()[0]
    by_src = conn.execute(
        "SELECT source, COUNT(*) AS cnt FROM docs GROUP BY source ORDER BY cnt DESC"
    ).fetchall()
    ann_cnt = conn.execute("SELECT COUNT(*) FROM annotations").fetchone()[0]
    return {
        "db_path": str(db_path),
        "total_docs": total,
        "total_chars": total_bytes,
        "sources": len(by_src),
        "annotations": ann_cnt,
        "by_source": {r["source"]: r["cnt"] for r in by_src},
    }
