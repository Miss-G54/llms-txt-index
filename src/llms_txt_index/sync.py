"""sync.py — Remote (`llms-full.txt` / `llms.txt`) and local documentation ingestion."""

from __future__ import annotations

import concurrent.futures
import re
import time
import urllib.error
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse, urlsplit

from llms_txt_index.http_client import (
    FetchSecurityError,
    fetch_url,
    is_markdown_content_type,
    looks_like_html,
)
from llms_txt_index.parser import (
    ParsedDoc,
    _disambiguate_path,
    _slugify,
    extract_summary,
    parse_llms_txt,
    split_llms_full,
    url_to_rel_path,
)
from llms_txt_index.storage import DocsIndex

DEFAULT_MAX_LOCAL_FILE_BYTES = 32 * 1024 * 1024  # 32 MiB cap per local markdown file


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
    """Write parsed docs to disk as clean `.md` files with traversal and symlink guards."""
    written = 0
    root = export_dir.resolve()
    for doc in docs:
        raw_target = export_dir / doc.path
        if raw_target.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink in export_dir: {doc.path}")
        target = raw_target.resolve()
        if root not in target.parents:
            raise ValueError(f"Refusing path traversal outside export_dir: {doc.path}")
        # Ensure no intermediate existing component under export_dir is a symlink.
        cur = raw_target.parent
        while cur != export_dir and cur != cur.parent:
            if cur.is_symlink():
                raise ValueError(f"Refusing symlink directory in export_dir: {doc.path}")
            cur = cur.parent
        target.parent.mkdir(parents=True, exist_ok=True)
        safe_url = _safe_html_comment(doc.url)
        safe_title = _safe_html_comment(doc.title)
        payload = f"<!-- source: {safe_url} -->\n<!-- title: {safe_title} -->\n\n{doc.content}\n"
        if target.exists() and target.read_text(encoding="utf-8", errors="replace") == payload:
            continue
        target.write_text(payload, encoding="utf-8")
        written += 1
    return written


def _read_local_text_bounded(file_path: Path, max_bytes: int = DEFAULT_MAX_LOCAL_FILE_BYTES) -> str | None:
    try:
        if file_path.stat().st_size > max_bytes:
            return None
    except OSError:
        return None
    return file_path.read_text(encoding="utf-8", errors="replace")


def _resolve_local_ref(root: Path, raw_ref: str) -> Path | None:
    """Resolve a relative `llms.txt` link safely inside `root`, stripping fragments/queries."""
    ref = raw_ref.strip()
    if not ref or "\\" in ref or "\x00" in ref:
        return None
    parsed = urlsplit(ref)
    if parsed.scheme or parsed.netloc:
        return None
    rel = unquote(parsed.path).strip()
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        return None
    linked = (root / rel).resolve()
    if root not in linked.parents or not linked.is_file():
        return None
    return linked


def ingest_local(
    path: Path,
    *,
    source: str,
    index: DocsIndex,
    prune: bool = False,
    export_dir: Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_LOCAL_FILE_BYTES,
) -> dict[str, Any]:
    """Index a local `llms-full.txt`, `llms.txt` (with relative files), or directory of `.md`."""
    t0 = time.monotonic()
    safe_source = _slugify(source, default="local")
    docs: list[ParsedDoc] = []
    seen_paths: set[str] = set()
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
            raw_body = _read_local_text_bounded(resolved, max_bytes=max_file_bytes)
            if raw_body is None:
                continue
            body = raw_body.strip()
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
                    path=_disambiguate_path(f"{safe_source}/{rel}", seen_paths),
                    source=safe_source,
                    url=f"file://{resolved}",
                    title=title,
                    summary=extract_summary(body),
                    content=body,
                )
            )
    else:
        raw = _read_local_text_bounded(path, max_bytes=max_file_bytes)
        if raw is None:
            raise ValueError(f"Local file exceeds {max_file_bytes} bytes cap or is unreadable: {path}")
        site_title, site_summary, toc = parse_llms_txt(raw)
        docs, _ = split_llms_full(safe_source, raw)
        if not docs and toc:
            mode = "local-llms-txt"
            root = path.parent.resolve()
            for entry in toc:
                linked = _resolve_local_ref(root, entry.url)
                if linked is None:
                    continue
                raw_body = _read_local_text_bounded(linked, max_bytes=max_file_bytes)
                if raw_body is None:
                    continue
                body = raw_body.strip()
                if body:
                    rel_path = _disambiguate_path(
                        url_to_rel_path(safe_source, entry.url, fallback_title=entry.title),
                        seen_paths,
                    )
                    docs.append(
                        ParsedDoc(
                            path=rel_path,
                            source=safe_source,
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
                    path=f"{safe_source}/{_slugify(path.stem, default='index')}.md",
                    source=safe_source,
                    url=f"file://{path.resolve()}",
                    title=site_title or path.stem,
                    summary=extract_summary(raw),
                    content=raw.strip(),
                )
            )

    upsert = index.upsert_docs(docs, prune_source=safe_source if prune else "")
    index.upsert_source(
        name=safe_source,
        origin_url=str(path.resolve()),
        resolved_url=str(path.resolve()),
        mode=mode,
        site_title=site_title,
        site_summary=site_summary,
    )
    exported = export_docs_markdown(export_dir, docs) if export_dir else 0
    return {
        "source": safe_source,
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
    safe_source = _slugify(source, default="docs")
    full_url, toc_url = candidate_urls(target_url)
    prev = None if force else index.get_source(safe_source)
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
    toc_errors: list[str] = []
    toc_security_errors: list[str] = []
    markdown_negotiated = 0
    html_pages = 0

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
                return _not_modified_result(safe_source, "llms-full", t0)
            if looks_like_html(res.text, res.content_type):
                errors.append(f"llms-full: returned HTML instead of Markdown ({res.url})")
            else:
                site_title, site_summary, _ = parse_llms_txt(res.text, base_url=res.url)
                docs, _ = split_llms_full(safe_source, res.text, base_url=res.url)
                if docs:
                    mode = "llms-full"
                    resolved_url = res.url
                    etag = res.etag
                    last_modified = res.last_modified
                    if is_markdown_content_type(res.content_type):
                        markdown_negotiated = len(docs)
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
            return _not_modified_result(safe_source, "llms-txt", t0)
        if looks_like_html(res.text, res.content_type):
            errors.append(f"llms-txt: returned HTML instead of Markdown ({res.url})")
        else:
            site_title, site_summary, entries = parse_llms_txt(res.text, base_url=res.url)
            selected = [e for e in entries if include_optional or not e.optional][: max(1, max_pages)]
            resolved_url = res.url
            etag = res.etag
            last_modified = res.last_modified
            mode = "llms-txt"

            def _fetch_entry(item: tuple[int, Any]) -> tuple[ParsedDoc | None, str | None, bool, str]:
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
                        return None, None, False, ""
                    kind = (
                        "md"
                        if is_markdown_content_type(page.content_type)
                        else ("html" if looks_like_html(body, page.content_type) else "text")
                    )
                    doc = ParsedDoc(
                        path=url_to_rel_path(safe_source, entry.url, fallback_title=entry.title),
                        source=safe_source,
                        url=entry.url,
                        title=entry.title,
                        summary=extract_summary(body) or entry.description,
                        content=body,
                        section=entry.section,
                    )
                    return doc, None, False, kind
                except FetchSecurityError as exc:
                    return None, f"{entry.url}: {exc}", True, ""
                except (OSError, ValueError, urllib.error.URLError) as exc:
                    return None, f"{entry.url}: {exc}", False, ""

            seen_paths: set[str] = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as ex:
                for parsed_doc, err_msg, is_sec, kind in ex.map(_fetch_entry, enumerate(selected)):
                    if parsed_doc is not None:
                        parsed_doc.path = _disambiguate_path(parsed_doc.path, seen_paths)
                        docs.append(parsed_doc)
                        if kind == "md":
                            markdown_negotiated += 1
                        elif kind == "html":
                            html_pages += 1
                    elif err_msg:
                        errors.append(err_msg)
                        toc_errors.append(err_msg)
                        if is_sec:
                            toc_security_errors.append(err_msg)

    if not docs:
        if toc_security_errors and len(toc_security_errors) == len(toc_errors):
            raise FetchSecurityError(
                f"All linked documents from {target_url} were blocked by SSRF guard ({toc_security_errors[0]})"
            )
        raise RuntimeError(f"No documents indexed from {target_url} ({'; '.join(errors[:3])})")

    upsert = index.upsert_docs(docs, prune_source=safe_source if prune else "")
    index.upsert_source(
        name=safe_source,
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
        "source": safe_source,
        "mode": mode,
        "resolved_url": resolved_url,
        "not_modified": False,
        "docs": len(docs),
        "markdown_negotiated": markdown_negotiated,
        "html_pages": html_pages,
        "exported": exported,
        "upsert": upsert,
        "errors": len(errors),
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
