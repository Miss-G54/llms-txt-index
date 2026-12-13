"""storage.py — SQLite WAL + FTS5 (BM25) index for `llms.txt` / `llms-full.txt` docs."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import quote as _url_quote

from llms_txt_index import doc_views as _views
from llms_txt_index import notes_store as _ann
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.query_utils import sanitize_fts5_query

DEFAULT_DB_PATH = Path.home() / ".local" / "share" / "llms-txt-index" / "docs.db"


class DocsIndex:
    """Zero-dependency SQLite WAL + FTS5 documentation index."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH, read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.read_only = read_only
        if not read_only:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()

    def connect(self) -> sqlite3.Connection:
        if self.read_only:
            encoded_path = _url_quote(str(self.db_path.resolve()), safe="/:")
            uri = f"file:{encoded_path}?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
        else:
            conn = sqlite3.connect(str(self.db_path))
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with closing(self.connect()) as conn:
            conn.executescript(
                """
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
            )
            conn.executescript(_ann.ANNOTATIONS_DDL)
            conn.commit()

    @staticmethod
    def compute_sha256(title: str, section: str, summary: str, content: str) -> str:
        payload = f"{title}\n{section}\n{summary}\n{content}".encode("utf-8", errors="ignore")
        return hashlib.sha256(payload).hexdigest()

    def upsert_source(
        self,
        name: str,
        origin_url: str,
        resolved_url: str = "",
        mode: str = "",
        etag: str = "",
        last_modified: str = "",
        site_title: str = "",
        site_summary: str = "",
    ) -> None:
        with closing(self.connect()) as conn:
            conn.execute(
                """
                INSERT INTO sources(name, origin_url, resolved_url, mode, etag, last_modified, site_title, site_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    origin_url=excluded.origin_url,
                    resolved_url=excluded.resolved_url,
                    mode=excluded.mode,
                    etag=excluded.etag,
                    last_modified=excluded.last_modified,
                    site_title=excluded.site_title,
                    site_summary=excluded.site_summary,
                    updated_at=CURRENT_TIMESTAMP
                """,
                (name, origin_url, resolved_url, mode, etag, last_modified, site_title, site_summary),
            )
            conn.commit()

    def get_source(self, name: str) -> dict[str, Any] | None:
        with closing(self.connect()) as conn:
            row = conn.execute("SELECT * FROM sources WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def upsert_docs(
        self,
        docs: list[ParsedDoc],
        prune_source: str = "",
    ) -> dict[str, int]:
        """Batch-upsert parsed docs inside one transaction; optionally prune vanished paths."""
        inserted = updated = unchanged = deleted = 0
        with closing(self.connect()) as conn:
            cur = conn.cursor()
            existing = {
                r["path"]: r["sha256"]
                for r in cur.execute("SELECT path, sha256 FROM docs").fetchall()
            }
            kept_paths: set[str] = set()
            for doc in docs:
                kept_paths.add(doc.path)
                digest = self.compute_sha256(doc.title, doc.section, doc.summary, doc.content)
                prev = existing.get(doc.path)
                if prev == digest:
                    unchanged += 1
                    continue
                if prev is None:
                    cur.execute(
                        "INSERT INTO docs(path, source, url, title, section, summary, content, sha256) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            doc.path,
                            doc.source,
                            doc.url,
                            doc.title,
                            doc.section,
                            doc.summary,
                            doc.content,
                            digest,
                        ),
                    )
                    inserted += 1
                else:
                    cur.execute(
                        "UPDATE docs SET source=?, url=?, title=?, section=?, summary=?, content=?, "
                        "sha256=?, updated_at=CURRENT_TIMESTAMP WHERE path=?",
                        (
                            doc.source,
                            doc.url,
                            doc.title,
                            doc.section,
                            doc.summary,
                            doc.content,
                            digest,
                            doc.path,
                        ),
                    )
                    updated += 1
                existing[doc.path] = digest

            if prune_source:
                rows = cur.execute(
                    "SELECT path FROM docs WHERE source = ?", (prune_source,)
                ).fetchall()
                stale = [r["path"] for r in rows if r["path"] not in kept_paths]
                for p in stale:
                    cur.execute("DELETE FROM docs WHERE path = ?", (p,))
                    deleted += 1
            conn.commit()
        return {
            "inserted": inserted,
            "updated": updated,
            "unchanged": unchanged,
            "deleted": deleted,
        }

    def remove_source(self, source: str) -> int:
        with closing(self.connect()) as conn:
            cur = conn.execute("DELETE FROM docs WHERE source = ?", (source,))
            conn.execute("DELETE FROM sources WHERE name = ?", (source,))
            conn.commit()
            return cur.rowcount

    def _run_fts(self, fts_q: str, source: str, limit: int) -> list[dict[str, Any]]:
        sql = (
            "SELECT d.path, d.source, d.url, d.title, d.section, d.summary, "
            "snippet(docs_fts, 3, '[', ']', '...', 28) AS snippet, "
            "bm25(docs_fts, 4.0, 2.0, 1.5, 1.0, 1.5) AS score "
            "FROM docs_fts JOIN docs d ON docs_fts.rowid = d.id "
            "WHERE docs_fts MATCH ? "
        )
        params: list[Any] = [fts_q]
        if source:
            sql += "AND lower(d.source) = ? "
            params.append(source)
        sql += "ORDER BY score LIMIT ?"
        params.append(limit)
        with closing(self.connect()) as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def search(
        self,
        query: str,
        source: str = "",
        limit: int = 5,
        match_mode: str = "auto",
        *,
        with_annotations: bool = False,
    ) -> list[dict[str, Any]]:
        """BM25 search with source filter, auto OR fallback, and identifier expansion."""
        lim = max(1, min(int(limit or 5), 50))
        src = (source or "").strip().lower()
        hits: list[dict[str, Any]] = []
        if match_mode == "or":
            fts_q = sanitize_fts5_query(query, joiner=" OR ")
            hits = self._run_fts(fts_q, src, lim) if fts_q else []
        else:
            fts_and = sanitize_fts5_query(query, joiner=" ")
            if not fts_and:
                return []
            hits = self._run_fts(fts_and, src, lim)
            if not hits and match_mode != "and":
                if " " in fts_and:
                    fts_or = sanitize_fts5_query(query, joiner=" OR ")
                    hits = self._run_fts(fts_or, src, lim)
                if not hits:
                    fts_exp = sanitize_fts5_query(query, joiner=" OR ", expand_identifiers=True)
                    if fts_exp and fts_exp != fts_and:
                        hits = self._run_fts(fts_exp, src, lim)
        if with_annotations and hits:
            with closing(self.connect()) as conn:
                ann_map = _ann.fetch_annotations_map(conn, (h["path"] for h in hits))
            for h in hits:
                if h["path"] in ann_map:
                    h["annotation"] = ann_map[h["path"]]
        return hits

    def _fetch_doc_row(
        self, path_or_url: str, *, with_annotation: bool = False
    ) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
        with closing(self.connect()) as conn:
            row = conn.execute(
                "SELECT path, source, url, title, section, summary, content, updated_at "
                "FROM docs WHERE path = ? OR url = ? LIMIT 1",
                (path_or_url, path_or_url),
            ).fetchone()
            if not row:
                return None
            ann = _ann.get_annotation(conn, row["path"]) if with_annotation else None
        return dict(row), ann

    def get_outline(self, path_or_url: str) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url)
        return _views.build_outline_view(fetched[0]) if fetched is not None else None

    def get_doc(
        self,
        path_or_url: str,
        offset: int = 0,
        max_chars: int = 0,
        *,
        section: str = "",
        start_line: int = 0,
        end_line: int = 0,
        with_annotation: bool = False,
    ) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url, with_annotation=with_annotation)
        if fetched is None:
            return None
        return _views.build_doc_view(
            fetched[0],
            fetched[1],
            offset=offset,
            max_chars=max_chars,
            section=section,
            start_line=start_line,
            end_line=end_line,
        )

    def grep_doc(
        self,
        path_or_url: str,
        pattern: str,
        *,
        section: str = "",
        regex: bool = False,
        case_sensitive: bool = False,
        context_lines: int = 2,
        max_matches: int = 20,
        with_annotation: bool = False,
    ) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url, with_annotation=with_annotation)
        if fetched is None:
            return None
        return _views.build_grep_view(
            fetched[0],
            fetched[1],
            pattern,
            section=section,
            regex=regex,
            case_sensitive=case_sensitive,
            context_lines=context_lines,
            max_matches=max_matches,
        )

    def tables_doc(
        self,
        path_or_url: str,
        *,
        section: str = "",
        query: str = "",
        max_tables: int = 20,
        with_annotation: bool = False,
    ) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url, with_annotation=with_annotation)
        if fetched is None:
            return None
        return _views.build_tables_view(
            fetched[0], fetched[1], section=section, query=query, max_tables=max_tables
        )

    def links_doc(
        self,
        path_or_url: str,
        *,
        section: str = "",
        kind: str = "",
        query: str = "",
        include_images: bool = False,
        max_links: int = 100,
        with_annotation: bool = False,
    ) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url, with_annotation=with_annotation)
        if fetched is None:
            return None
        doc, ann = fetched
        with closing(self.connect()) as conn:
            known_paths = {
                r["path"]
                for r in conn.execute(
                    "SELECT path FROM docs WHERE source = ?", (doc["source"],)
                ).fetchall()
            }
        return _views.build_links_view(
            doc,
            ann,
            known_paths,
            section=section,
            kind=kind,
            query=query,
            include_images=include_images,
            max_links=max_links,
        )

    def snippets_doc(
        self,
        path_or_url: str,
        *,
        section: str = "",
        lang: str = "",
        query: str = "",
        max_snippets: int = 50,
        with_annotation: bool = False,
    ) -> dict[str, Any] | None:
        fetched = self._fetch_doc_row(path_or_url, with_annotation=with_annotation)
        if fetched is None:
            return None
        return _views.build_snippets_view(
            fetched[0],
            fetched[1],
            section=section,
            lang=lang,
            query=query,
            max_snippets=max_snippets,
        )

    def set_annotation(
        self, doc_key: str, note: str, tags: Iterable[str] | str | None = None
    ) -> dict[str, Any]:
        with closing(self.connect()) as conn:
            return _ann.set_annotation(conn, doc_key, note, tags=tags)

    def get_annotation(self, doc_key: str) -> dict[str, Any] | None:
        with closing(self.connect()) as conn:
            return _ann.get_annotation(conn, doc_key)

    def clear_annotation(self, doc_key: str) -> bool:
        with closing(self.connect()) as conn:
            return _ann.clear_annotation(conn, doc_key)

    def list_annotations(self, source: str = "") -> list[dict[str, Any]]:
        with closing(self.connect()) as conn:
            return _ann.list_annotations(conn, source=source)

    def list_sources(self) -> list[dict[str, Any]]:
        with closing(self.connect()) as conn:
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

    def list_docs(self, source: str = "", limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit or 50), 200))
        off = max(0, int(offset or 0))
        sql = "SELECT path, source, url, title, section, summary FROM docs "
        params: list[Any] = []
        if source:
            sql += "WHERE lower(source) = ? "
            params.append(source.strip().lower())
        sql += "ORDER BY path LIMIT ? OFFSET ?"
        params.extend([lim, off])
        with closing(self.connect()) as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def stats(self) -> dict[str, Any]:
        with closing(self.connect()) as conn:
            total = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
            total_bytes = (
                conn.execute("SELECT COALESCE(SUM(LENGTH(content)), 0) FROM docs").fetchone()[0]
            )
            by_src = conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM docs GROUP BY source ORDER BY cnt DESC"
            ).fetchall()
            ann_cnt = conn.execute("SELECT COUNT(*) FROM annotations").fetchone()[0]
        return {
            "db_path": str(self.db_path),
            "total_docs": total,
            "total_chars": total_bytes,
            "sources": len(by_src),
            "annotations": ann_cnt,
            "by_source": {r["source"]: r["cnt"] for r in by_src},
        }
