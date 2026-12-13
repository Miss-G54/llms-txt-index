"""sync.py — Remote (`llms-full.txt` / `llms.txt`) and local documentation ingestion."""

from __future__ import annotations

import concurrent.futures
import re
import time
import urllib.error
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from llms_txt_index.http_client import FetchSecurityError, fetch_url
from llms_txt_index.parser import (
    ParsedDoc,
    extract_summary,
    parse_llms_txt,
    split_llms_full,
    url_to_rel_path,
)
from llms_txt_index.storage import DocsIndex


def infer_source_name(target: str) -> str:
    """Derive a clean source slug from a URL or local path."""
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        host = (parsed.hostname or "docs").lower()
        host = re.sub(r"^(?:www|docs)\.", "", host)
        host_slug = host.split(".")[0] or "docs"
        segs = [
            s
            for s in parsed.path.split("/")
            if s and s.lower() not in ("docs", "llms.txt", "llms-full.txt")
        ]
        if segs:
            return re.sub(r"[^a-z0-9._-]+", "-", segs[0].lower()).strip(".-") or host_slug
        return re.sub(r"[^a-z0-9._-]+", "-", host_slug).strip(".-") or "docs"
    p = Path(target)
    stem = p.parent.name if p.is_file() and p.name.startswith("llms") else p.stem
    return re.sub(r"[^a-z0-9._-]+", "-", stem.lower()).strip(".-") or "local"


def candidate_urls(target_url: str) -> tuple[str | None, str | None]:
    """Return `(llms_full_url, llms_txt_url)` discovery candidates for a given URL."""
    clean = target_url.rstrip("/")
    if clean.endswith("/llms-full.txt"):
        return clean, clean[: -len("llms-full.txt")] + "llms.txt"
    if clean.endswith("/llms.txt"):
        return None, clean
    return f"{clean}/llms-full.txt", f"{clean}/llms.txt"


def _safe_html_comment(val: str) -> str:
    return val.replace("\r", " ").replace("\n", " ").replace("-->", "-- >").strip()


def export_docs_markdown(export_dir: Path, docs: list[ParsedDoc]) -> int:
    """Write parsed docs to disk as clean `.md` files with source header comments."""
    written = 0
    root = export_dir.resolve()
    for doc in docs:
        target = (export_dir / doc.path).resolve()
        if root not in target.parents:
            raise ValueError(f"Refusing path traversal outside export_dir: {doc.path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        safe_url = _safe_html_comment(doc.url)
        safe_title = _safe_html_comment(doc.title)
        payload = f"<!-- source: {safe_url} -->\n<!-- title: {safe_title} -->\n\n{doc.content}\n"
        if target.exists() and target.read_text(encoding="utf-8", errors="replace") == payload:
            continue
        target.write_text(payload, encoding="utf-8")
        written += 1
    return written


def ingest_local(
    path: Path,
    *,
    source: str,
    index: DocsIndex,
    prune: bool = False,
    export_dir: Path | None = None,
) -> dict[str, Any]:
    """Index a local `llms-full.txt`, `llms.txt` (with relative files), or directory of `.md`."""
    t0 = time.monotonic()
    docs: list[ParsedDoc] = []
    site_title = ""
    site_summary = ""
    mode = "local-file"

    if path.is_dir():
        mode = "local-dir"
        root = path.resolve()
        for md in sorted(path.rglob("*.md")):
            resolved = md.resolve()
            if root not in resolved.parents or not resolved.is_file():
                continue
            body = resolved.read_text(encoding="utf-8", errors="replace").strip()
            if not body:
                continue
            rel = md.relative_to(path).as_posix()
            title = md.stem
            for line in body.splitlines():
                if line.startswith("# "):
                    title = line[2:].strip()
                    break
            docs.append(
                ParsedDoc(
                    path=f"{source}/{rel}",
                    source=source,
                    url=f"file://{resolved}",
                    title=title,
                    summary=extract_summary(body),
                    content=body,
                )
            )
    else:
        raw = path.read_text(encoding="utf-8", errors="replace")
        site_title, site_summary, toc = parse_llms_txt(raw)
        docs, _ = split_llms_full(source, raw)
        if not docs and toc:
            mode = "local-llms-txt"
            root = path.parent.resolve()
            for entry in toc:
                raw_ref = entry.url.strip()
                if (
                    not raw_ref
                    or raw_ref.startswith(("http://", "https://", "file://", "/"))
                    or "\\" in raw_ref
                ):
                    continue
                linked = (root / raw_ref).resolve()
                if root not in linked.parents:
                    continue
                if linked.is_file():
                    body = linked.read_text(encoding="utf-8", errors="replace").strip()
                    if body:
                        docs.append(
                            ParsedDoc(
                                path=url_to_rel_path(source, raw_ref, fallback_title=entry.title),
                                source=source,
                                url=f"file://{linked}",
                                title=entry.title,
                                summary=extract_summary(body) or entry.description,
                                content=body,
                                section=entry.section,
                            )
                        )
        elif not docs and raw.strip():
            docs.append(
                ParsedDoc(
                    path=f"{source}/{path.stem}.md",
                    source=source,
                    url=f"file://{path.resolve()}",
                    title=site_title or path.stem,
                    summary=extract_summary(raw),
                    content=raw.strip(),
                )
            )

    upsert = index.upsert_docs(docs, prune_source=source if prune else "")
    index.upsert_source(
        name=source,
        origin_url=str(path.resolve()),
        resolved_url=str(path.resolve()),
        mode=mode,
        site_title=site_title,
        site_summary=site_summary,
    )
    exported = export_docs_markdown(export_dir, docs) if export_dir else 0
    return {
        "source": source,
        "mode": mode,
        "not_modified": False,
        "docs": len(docs),
        "exported": exported,
        "upsert": upsert,
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def _not_modified_result(source: str, mode: str, t0: float) -> dict[str, Any]:
    return {
        "source": source,
        "mode": mode,
        "not_modified": True,
        "docs": 0,
        "exported": 0,
        "upsert": {"inserted": 0, "updated": 0, "unchanged": 0, "deleted": 0},
        "elapsed_s": round(time.monotonic() - t0, 2),
    }


def sync_remote(
    target_url: str,
    *,
    source: str,
    index: DocsIndex,
    proxies: list[str] | None = None,
    workers: int = 4,
    max_pages: int = 200,
    include_optional: bool = False,
    prune: bool = False,
    force: bool = False,
    allow_private: bool = False,
    export_dir: Path | None = None,
) -> dict[str, Any]:
    """Fetch a remote `llms-full.txt` (or fallback to `llms.txt` per-page) and update FTS5."""
    t0 = time.monotonic()
    full_url, toc_url = candidate_urls(target_url)
    prev = None if force else index.get_source(source)
    prev_etag = prev["etag"] if prev else ""
    prev_lm = prev["last_modified"] if prev else ""

    docs: list[ParsedDoc] = []
    mode = ""
    resolved_url = target_url
    etag = ""
    last_modified = ""
    site_title = ""
    site_summary = ""
    errors: list[str] = []

    if full_url:
        try:
            same = bool(prev and prev.get("resolved_url") == full_url)
            res = fetch_url(
                full_url,
                proxies=proxies,
                timeout=90,
                max_tries=3,
                etag=prev_etag if same else "",
                last_modified=prev_lm if same else "",
                allow_private=allow_private,
            )
            if res.not_modified:
                return _not_modified_result(source, "llms-full", t0)
            site_title, site_summary, _ = parse_llms_txt(res.text, base_url=res.url)
            docs, _ = split_llms_full(source, res.text, base_url=res.url)
            if docs:
                mode = "llms-full"
                resolved_url = res.url
                etag = res.etag
                last_modified = res.last_modified
        except FetchSecurityError:
            raise
        except (OSError, ValueError, urllib.error.URLError) as exc:
            errors.append(f"llms-full: {exc}")

    if not docs and toc_url:
        same = bool(prev and prev.get("resolved_url") == toc_url)
        res = fetch_url(
            toc_url,
            proxies=proxies,
            timeout=30,
            max_tries=3,
            etag=prev_etag if same else "",
            last_modified=prev_lm if same else "",
            allow_private=allow_private,
        )
        if res.not_modified:
            return _not_modified_result(source, "llms-txt", t0)
        site_title, site_summary, entries = parse_llms_txt(res.text, base_url=res.url)
        selected = [e for e in entries if include_optional or not e.optional][: max(1, max_pages)]
        resolved_url = res.url
        etag = res.etag
        last_modified = res.last_modified
        mode = "llms-txt"

        def _fetch_entry(item: tuple[int, Any]) -> ParsedDoc | None:
            idx_i, entry = item
            try:
                page = fetch_url(
                    entry.url,
                    proxies=proxies,
                    start_idx=idx_i,
                    timeout=25,
                    max_tries=2,
                    allow_private=allow_private,
                )
                body = page.text.strip()
                if not body:
                    return None
                return ParsedDoc(
                    path=url_to_rel_path(source, entry.url, fallback_title=entry.title),
                    source=source,
                    url=entry.url,
                    title=entry.title,
                    summary=extract_summary(body) or entry.description,
                    content=body,
                    section=entry.section,
                )
            except (OSError, ValueError, urllib.error.URLError) as exc:
                errors.append(f"{entry.url}: {exc}")
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as ex:
            for parsed_doc in ex.map(_fetch_entry, enumerate(selected)):
                if parsed_doc is not None:
                    docs.append(parsed_doc)

    if not docs:
        raise RuntimeError(f"No documents indexed from {target_url} ({'; '.join(errors[:3])})")

    upsert = index.upsert_docs(docs, prune_source=source if prune else "")
    index.upsert_source(
        name=source,
        origin_url=target_url,
        resolved_url=resolved_url,
        mode=mode,
        etag=etag,
        last_modified=last_modified,
        site_title=site_title,
        site_summary=site_summary,
    )
    exported = export_docs_markdown(export_dir, docs) if export_dir else 0
    return {
        "source": source,
        "mode": mode,
        "resolved_url": resolved_url,
        "not_modified": False,
        "docs": len(docs),
        "exported": exported,
        "upsert": upsert,
        "errors": len(errors),
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
