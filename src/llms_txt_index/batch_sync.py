"""batch_sync.py — Concurrent fault-isolated batch synchronization across multiple documentation sources."""

from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from llms_txt_index.storage import DocsIndex
from llms_txt_index.sync import ingest_local, sync_remote


def _slug_from_origin(origin: str) -> str:
    if origin.startswith(("http://", "https://")):
        host = (urlparse(origin).hostname or "remote").lower()
        host = re.sub(r"^(?:www|docs)\.", "", host)
        return re.sub(r"[^a-z0-9_-]+", "-", host).strip("-") or "remote"
    return re.sub(r"[^a-z0-9_-]+", "-", Path(origin).stem.lower()).strip("-") or "local"


def parse_sources_file(path: str | Path) -> list[dict[str, str]]:
    """Parse a batch sources file (`.json` list/dict or line-based `url` / `slug=url`)."""
    p = Path(path)
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return []
    items: list[dict[str, str]] = []
    if p.suffix.lower() == ".json" or text.startswith(("{", "[")):
        loaded = json.loads(text)
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                if isinstance(v, str) and v.strip():
                    items.append({"name": str(k).strip().lower(), "origin_url": v.strip()})
        elif isinstance(loaded, list):
            for entry in loaded:
                if isinstance(entry, str) and entry.strip():
                    items.append({"name": _slug_from_origin(entry.strip()), "origin_url": entry.strip()})
                elif isinstance(entry, dict):
                    origin = str(entry.get("origin_url") or entry.get("url") or "").strip()
                    if origin:
                        name = str(entry.get("name") or entry.get("source") or _slug_from_origin(origin)).strip().lower()
                        items.append({"name": name, "origin_url": origin})
        return items

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line and not line.startswith(("http://", "https://")):
            slug, origin = line.split("=", 1)
            slug, origin = slug.strip().lower(), origin.strip()
            if slug and origin:
                items.append({"name": slug, "origin_url": origin})
        else:
            items.append({"name": _slug_from_origin(line), "origin_url": line})
    return items


def sync_batch(
    sources: list[dict[str, Any]],
    index: DocsIndex,
    *,
    jobs: int = 4,
    proxies: Any = None,
    workers: int = 4,
    max_pages: int = 200,
    prune: bool = False,
    force: bool = False,
    allow_private: bool = False,
    fail_fast: bool = False,
) -> dict[str, Any]:
    """Sync multiple sources concurrently with error isolation and serialized SQLite writes."""
    t0 = time.monotonic()
    db_lock = threading.Lock()
    results: list[dict[str, Any]] = []
    stop_evt = threading.Event()

    def _run_one(src: dict[str, Any]) -> dict[str, Any]:
        name = str(src.get("name") or "").strip().lower()
        origin = str(src.get("origin_url") or "").strip()
        if stop_evt.is_set():
            return {"source": name, "skipped": True, "error": "fail-fast triggered"}
        if not origin:
            return {"source": name, "error": "empty origin_url"}
        try:
            if origin.startswith(("http://", "https://")):
                with db_lock:
                    return sync_remote(
                        origin,
                        source=name,
                        index=index,
                        proxies=proxies,
                        workers=workers,
                        max_pages=max_pages,
                        prune=prune,
                        force=force,
                        allow_private=allow_private,
                    )
            p = Path(origin)
            if not p.exists():
                raise FileNotFoundError(f"missing local path: {origin}")
            with db_lock:
                return ingest_local(p, source=name, index=index, prune=prune)
        except Exception as exc:  # noqa: BLE001
            if fail_fast:
                stop_evt.set()
            return {"source": name, "error": f"{type(exc).__name__}: {exc}"}

    max_w = max(1, min(int(jobs or 1), max(1, len(sources))))
    if max_w == 1 or fail_fast:
        for src in sources:
            res = _run_one(src)
            results.append(res)
            if fail_fast and "error" in res:
                break
    else:
        with ThreadPoolExecutor(max_workers=max_w) as pool:
            futs = [pool.submit(_run_one, src) for src in sources]
            for fut in as_completed(futs):
                results.append(fut.result())

    results.sort(key=lambda r: str(r.get("source", "")))
    ok_cnt = sum(1 for r in results if "error" not in r and not r.get("not_modified"))
    not_mod_cnt = sum(1 for r in results if r.get("not_modified"))
    failed_cnt = sum(1 for r in results if "error" in r)
    return {
        "ok": ok_cnt,
        "not_modified": not_mod_cnt,
        "failed": failed_cnt,
        "total": len(results),
        "elapsed_s": round(time.monotonic() - t0, 3),
        "results": results,
    }
