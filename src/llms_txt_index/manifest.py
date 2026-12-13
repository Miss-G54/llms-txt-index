"""manifest.py — Portable JSON export/import of indexed sources and local agent annotations."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from llms_txt_index.http_client import FetchSecurityError, validate_url
from llms_txt_index.storage import DocsIndex

MANIFEST_SCHEMA_VERSION = 1
_SAFE_SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


def _validate_manifest_source(
    name: str,
    origin: str,
    resolved: str,
    *,
    allow_private: bool = False,
    allow_local: bool = False,
) -> str | None:
    """Return an error message if a manifest source entry is unsafe, else None."""
    if not _SAFE_SOURCE_NAME_RE.fullmatch(name) or ".." in name:
        return f"Invalid source name: {name!r}"
    if origin and not allow_local:
        if not origin.startswith(("http://", "https://")):
            return f"Refusing non-HTTP(S) origin_url in manifest: {origin!r}"
        try:
            validate_url(origin, allow_private=allow_private, via_proxy=True)
        except FetchSecurityError as exc:
            return str(exc)
    if resolved and not allow_local:
        if not resolved.startswith(("http://", "https://")):
            return f"Refusing non-HTTP(S) resolved_url in manifest: {resolved!r}"
        try:
            validate_url(resolved, allow_private=allow_private, via_proxy=True)
        except FetchSecurityError as exc:
            return str(exc)
    return None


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
    allow_private: bool = False,
    allow_local: bool = False,
) -> dict[str, Any]:
    """Import sources and annotations from a manifest dict, validating URLs before persistence."""
    if not isinstance(manifest, dict):
        raise TypeError("Manifest must be a JSON object.")
    version = manifest.get("schema_version", 1)
    if isinstance(version, bool) or version != MANIFEST_SCHEMA_VERSION:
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
        resolved = str(item.get("resolved_url") or "").strip()
        if not name:
            continue
        err = _validate_manifest_source(
            name,
            origin,
            resolved,
            allow_private=allow_private,
            allow_local=allow_local,
        )
        if err is not None:
            errors.append({"source": name, "error": err})
            continue
        if not dry_run:
            index.upsert_source(
                name=name,
                origin_url=origin,
                resolved_url=resolved,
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
            raw_tags = ann.get("tags")
            if raw_tags is not None and not isinstance(raw_tags, (str, list)):
                errors.append({"annotation": doc_key, "error": "Invalid tags type"})
                continue
            if not dry_run:
                try:
                    index.set_annotation(doc_key, note, tags=raw_tags or [])
                except (TypeError, ValueError) as exc:
                    errors.append({"annotation": doc_key, "error": str(exc)})
                    continue
            annotations_imported += 1

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "dry_run": dry_run,
        "sources_registered": sources_registered,
        "sources_imported": sources_imported,
        "annotations_imported": annotations_imported,
        "errors": errors,
    }
