"""manifest.py — Portable JSON export/import of indexed sources and local agent annotations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from llms_txt_index.http_client import FetchSecurityError
from llms_txt_index.storage import DocsIndex

MANIFEST_SCHEMA_VERSION = 1


def export_manifest(
    index: DocsIndex,
    *,
    source: str = "",
    include_annotations: bool = True,
) -> dict[str, Any]:
    """Export tracked sources and optional local annotations as a portable JSON-ready dict."""
    src_filter = source.strip().lower()
    raw_sources = index.list_sources()
    sources = []
    for s in raw_sources:
        name = str(s.get("name") or "").strip().lower()
        if src_filter and name != src_filter:
            continue
        sources.append(
            {
                "name": name,
                "origin_url": str(s.get("origin_url") or ""),
                "resolved_url": str(s.get("resolved_url") or ""),
                "mode": str(s.get("mode") or "llms-full"),
                "site_title": str(s.get("site_title") or ""),
                "site_summary": str(s.get("site_summary") or ""),
            }
        )

    annotations: list[dict[str, Any]] = []
    if include_annotations:
        for ann in index.list_annotations(source=src_filter):
            annotations.append(
                {
                    "doc_key": str(ann.get("doc_key") or ""),
                    "note": str(ann.get("note") or ""),
                    "tags": list(ann.get("tags") or []),
                }
            )

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "sources": sources,
        "annotations": annotations,
    }


def import_manifest(
    index: DocsIndex,
    manifest: dict[str, Any],
    *,
    sync_fn: Callable[[str, str], Any] | None = None,
    import_annotations: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Import sources and annotations from a manifest dict, optionally syncing each source."""
    if not isinstance(manifest, dict):
        raise TypeError("Manifest must be a JSON object.")
    version = manifest.get("schema_version", 1)
    if version != MANIFEST_SCHEMA_VERSION:
        raise ValueError(f"Unsupported manifest schema_version: {version}")

    sources_in = manifest.get("sources") or []
    annotations_in = manifest.get("annotations") or []
    if not isinstance(sources_in, list) or not isinstance(annotations_in, list):
        raise TypeError("Manifest 'sources' and 'annotations' must be lists.")

    sources_registered = 0
    sources_imported = 0
    annotations_imported = 0
    errors: list[dict[str, str]] = []

    for item in sources_in:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        origin = str(item.get("origin_url") or "").strip()
        if not name:
            continue
        if not dry_run:
            index.upsert_source(
                name=name,
                origin_url=origin,
                resolved_url=str(item.get("resolved_url") or ""),
                mode=str(item.get("mode") or "llms-full"),
                site_title=str(item.get("site_title") or ""),
                site_summary=str(item.get("site_summary") or ""),
            )
            sources_registered += 1
            if sync_fn is not None and origin:
                try:
                    sync_fn(origin, name)
                    sources_imported += 1
                except (FetchSecurityError, OSError, RuntimeError, ValueError) as exc:
                    errors.append({"source": name, "error": str(exc)})
            else:
                sources_imported += 1
        else:
            sources_registered += 1
            sources_imported += 1

    if import_annotations:
        for ann in annotations_in:
            if not isinstance(ann, dict):
                continue
            doc_key = str(ann.get("doc_key") or "").strip()
            note = str(ann.get("note") or "").strip()
            if not doc_key or not note:
                continue
            if not dry_run:
                index.set_annotation(doc_key, note, tags=ann.get("tags") or [])
            annotations_imported += 1

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "dry_run": dry_run,
        "sources_registered": sources_registered,
        "sources_imported": sources_imported,
        "annotations_imported": annotations_imported,
        "errors": errors,
    }
