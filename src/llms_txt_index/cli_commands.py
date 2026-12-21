"""cli_commands.py — Subcommand handlers for `llms-txt-index` CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from llms_txt_index.http_client import parse_proxies
from llms_txt_index.manifest import export_manifest, import_manifest
from llms_txt_index.prompt_hygiene import sanitize_markdown
from llms_txt_index.storage import DocsIndex
from llms_txt_index.sync import infer_source_name, ingest_local, sync_remote


def cmd_add(args: argparse.Namespace, index: DocsIndex) -> int:
    source = (args.source or "").strip().lower() or infer_source_name(args.target)
    if args.target.startswith(("http://", "https://")):
        proxies = parse_proxies(args.proxy)
        res = sync_remote(
            args.target,
            source=source,
            index=index,
            proxies=proxies,
            workers=args.workers,
            max_pages=args.max_pages,
            include_optional=args.include_optional,
            prune=args.prune,
            force=args.force,
            allow_private=args.allow_private,
            export_dir=args.export_dir,
        )
    else:
        local_path = Path(args.target)
        if not local_path.exists():
            print(f"error: local path not found: {local_path}", file=sys.stderr)
            return 2
        res = ingest_local(
            local_path,
            source=source,
            index=index,
            prune=args.prune,
            export_dir=args.export_dir,
        )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif res.get("not_modified"):
        print(f"[{res['source']}] 304 Not Modified ({res['elapsed_s']}s)")
    else:
        up = res["upsert"]
        print(
            f"[{res['source']}] mode={res['mode']} docs={res['docs']} "
            f"(+{up['inserted']} ~{up['updated']} ={up['unchanged']} -{up['deleted']}) "
            f"in {res['elapsed_s']}s"
        )
    return 0


def cmd_sync(args: argparse.Namespace, index: DocsIndex) -> int:
    from llms_txt_index.batch_sync import parse_sources_file, sync_batch

    src_file = getattr(args, "file", "") or ""
    if src_file:
        sources = parse_sources_file(src_file)
    else:
        sources = index.list_sources()
    if args.source:
        sources = [s for s in sources if s["name"] == args.source.strip().lower()]
        if not sources:
            print(f"error: unknown source: {args.source}", file=sys.stderr)
            return 2
    proxies = parse_proxies(args.proxy)
    summary = sync_batch(
        sources,
        index,
        jobs=int(getattr(args, "jobs", 4) or 4),
        proxies=proxies,
        workers=args.workers,
        max_pages=args.max_pages,
        prune=args.prune,
        force=args.force,
        allow_private=args.allow_private,
        fail_fast=bool(getattr(args, "fail_fast", False)),
    )
    results = summary["results"]
    if args.json:
        print(json.dumps(summary if src_file else results, ensure_ascii=False, indent=2))
    else:
        for res in results:
            if "error" in res:
                print(f"[{res['source']}] ERROR: {res['error']}")
            elif res.get("not_modified"):
                print(f"[{res['source']}] 304 Not Modified ({res['elapsed_s']}s)")
            else:
                up = res["upsert"]
                print(
                    f"[{res['source']}] docs={res['docs']} "
                    f"(+{up['inserted']} ~{up['updated']} ={up['unchanged']} -{up['deleted']}) "
                    f"in {res['elapsed_s']}s"
                )
        if len(results) > 1 or summary["failed"] > 0:
            print(
                f"Batch summary: ok={summary['ok']} not_modified={summary['not_modified']} "
                f"failed={summary['failed']} in {summary['elapsed_s']}s"
            )
    return 1 if summary["failed"] > 0 else 0


def cmd_annotate(args: argparse.Namespace, index: DocsIndex) -> int:
    if args.list_all:
        items = index.list_annotations(source=args.source)
        if args.json:
            print(json.dumps(items, ensure_ascii=False, indent=2))
        else:
            for item in items:
                tag_str = f" [{', '.join(item['tags'])}]" if item["tags"] else ""
                print(f"{item['doc_key']}{tag_str}\n  {item['note']}")
        return 0
    if not args.doc_key:
        print("error: provide doc_key or --list", file=sys.stderr)
        return 2
    if args.clear:
        cleared = index.clear_annotation(args.doc_key)
        if args.json:
            print(json.dumps({"doc_key": args.doc_key, "cleared": cleared}, ensure_ascii=False))
        else:
            print(f"Cleared annotation for '{args.doc_key}': {cleared}")
        return 0
    if not args.note:
        ann = index.get_annotation(args.doc_key)
        if ann is None:
            print(f"error: no annotation found for: {args.doc_key}", file=sys.stderr)
            return 1
        print(json.dumps(ann, ensure_ascii=False, indent=2) if args.json else ann["note"])
        return 0
    saved = index.set_annotation(args.doc_key, args.note, tags=args.tags)
    if args.json:
        print(json.dumps(saved, ensure_ascii=False, indent=2))
    else:
        print(f"Saved annotation for '{saved['doc_key']}'.")
    return 0


def cmd_search(args: argparse.Namespace, index: DocsIndex) -> int:
    hits = index.search(
        args.query,
        source=args.source,
        limit=args.limit,
        match_mode=args.match,
        with_annotations=args.with_annotations,
    )
    if args.json:
        print(json.dumps(hits, ensure_ascii=False, indent=2))
    else:
        for h in hits:
            print(f"[{h['source']}] {h['title']} ({h['path']})")
            if h["url"]:
                print(f"  {h['url']}")
            if h["snippet"]:
                print(f"  {h['snippet']}")
            if "annotation" in h:
                print(f"  [note] {h['annotation']['note']}")
    return 0


def cmd_outline(args: argparse.Namespace, index: DocsIndex) -> int:
    out = index.get_outline(args.path_or_url)
    if out is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"# Outline: {out['title']} ({out['heading_count']} headings, {out['total_chars']:,} chars)")
        for h in out["headings"]:
            indent = "  " * (h["level"] - 1)
            print(f"{indent}- {h['title']} [#{h['slug']}] (L{h['line_start']}-L{h['line_end']}, {h['char_length']} chars)")
    return 0


def cmd_export_manifest(args: argparse.Namespace, index: DocsIndex) -> int:
    data = export_manifest(index, source=args.source, include_annotations=not args.no_annotations)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


def cmd_import_manifest(args: argparse.Namespace, index: DocsIndex) -> int:
    raw = json.loads(args.manifest.read_text(encoding="utf-8"))
    sync_fn = None
    if not args.no_sync:
        proxies = parse_proxies(args.proxy)

        def _sync_one(origin: str, src: str) -> dict[str, object]:
            return sync_remote(
                origin, source=src, index=index, proxies=proxies, allow_private=args.allow_private
            )

        sync_fn = _sync_one
    res = import_manifest(
        index,
        raw,
        sync_fn=sync_fn,
        import_annotations=not args.no_annotations,
        dry_run=args.dry_run,
        allow_private=args.allow_private,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(
            f"Manifest imported: sources={res['sources_imported']}/{res['sources_registered']} "
            f"annotations={res['annotations_imported']} errors={len(res['errors'])}"
        )
    return 1 if res["errors"] else 0


def cmd_read(args: argparse.Namespace, index: DocsIndex) -> int:
    doc = index.get_doc(
        args.path_or_url,
        offset=args.offset,
        max_chars=args.max_chars,
        section=args.section,
        start_line=args.start_line,
        end_line=args.end_line,
        with_annotation=args.with_annotations,
    )
    if doc is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if getattr(args, "sanitize", False) and isinstance(doc.get("content"), str):
        clean_md, stats = sanitize_markdown(doc["content"])
        sanitized_doc: dict[str, Any] = {
            **doc,
            "content": clean_md,
            "sanitized": True,
            "sanitized_stats": stats,
        }
        doc = sanitized_doc
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    else:
        print(f"# {doc['title']}\n<!-- path: {doc['path']} | url: {doc['url']} -->\n")
        if doc.get("section_not_found"):
            print(f"error: section not found: {doc['section_not_found']}", file=sys.stderr)
            print(f"available: {', '.join(doc.get('available_sections', []))}", file=sys.stderr)
            return 1
        print(doc["content"])
        if "annotation" in doc:
            print(f"\n---\n<!-- local annotation -->\n{doc['annotation']['note']}")
    return 0


def cmd_grep(args: argparse.Namespace, index: DocsIndex) -> int:
    res = index.grep_doc(
        args.path_or_url,
        args.pattern,
        section=args.section,
        regex=args.regex,
        case_sensitive=args.case_sensitive,
        context_lines=args.context,
        max_matches=args.max_matches,
        with_annotation=args.with_annotations,
    )
    if res is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if res.get("section_not_found"):
            print(f"error: section not found: {res['section_not_found']}", file=sys.stderr)
            return 1
        print(f"# Grep: {res['title']} ({res['total_matches']} matches)")
        for m in res["matches"]:
            print(f"L{m['line']}: {m['text']}")
    return 0


def cmd_tables(args: argparse.Namespace, index: DocsIndex) -> int:
    res = index.tables_doc(
        args.path_or_url,
        section=args.section,
        query=args.query,
        max_tables=args.max_tables,
        with_annotation=args.with_annotations,
    )
    if res is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if res.get("section_not_found"):
            print(f"error: section not found: {res['section_not_found']}", file=sys.stderr)
            return 1
        print(f"# Tables: {res['title']} ({res['total_tables']} tables)")
        for tbl in res["tables"]:
            print(f"\n## Table {tbl['index']} (L{tbl['line_start']}-L{tbl['line_end']}, {tbl['row_count']} rows)")
            print(" | ".join(tbl["headers"]))
            for row in tbl["rows"]:
                print(" | ".join(row))
    return 0


def cmd_links(args: argparse.Namespace, index: DocsIndex) -> int:
    res = index.links_doc(
        args.path_or_url,
        section=args.section,
        kind=args.kind,
        query=args.query,
        include_images=args.include_images,
        max_links=args.max_links,
        with_annotation=args.with_annotations,
    )
    if res is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if res.get("section_not_found"):
            print(f"error: section not found: {res['section_not_found']}", file=sys.stderr)
            return 1
        print(f"# Links: {res['title']} ({res['total_links']} links)")
        for item in res["links"]:
            dest = item["resolved_path"] or item["target"]
            print(f"L{item['line']} [{item['kind']}] {item['label']} -> {dest}")
    return 0


def cmd_snippets(args: argparse.Namespace, index: DocsIndex) -> int:
    res = index.snippets_doc(
        args.path_or_url,
        section=args.section,
        lang=args.lang,
        query=args.query,
        max_snippets=args.max_snippets,
        with_annotation=args.with_annotations,
    )
    if res is None:
        print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        if res.get("section_not_found"):
            print(f"error: section not found: {res['section_not_found']}", file=sys.stderr)
            return 1
        print(f"# Snippets: {res['title']} ({res['total_snippets']} snippets)")
        for item in res["snippets"]:
            lbl = item["lang"] or "plain"
            sec = f" [{item['section']}]" if item["section"] else ""
            print(f"\n## Snippet {item['index']} ({lbl}, L{item['line_start']}-L{item['line_end']}){sec}")
            print(item["code"])
    return 0


def cmd_list(args: argparse.Namespace, index: DocsIndex) -> int:
    if args.source:
        items = index.list_docs(source=args.source, limit=args.limit, offset=args.offset)
        if args.json:
            print(json.dumps(items, ensure_ascii=False, indent=2))
        else:
            for d in items:
                print(f"{d['path']} — {d['title']}")
    else:
        sources = index.list_sources()
        if args.json:
            print(json.dumps(sources, ensure_ascii=False, indent=2))
        else:
            for s in sources:
                print(
                    f"{s['name']:20s} docs={s['doc_count']:4d} "
                    f"mode={s['mode']:10s} {s['origin_url']}"
                )
    return 0


def cmd_remove(args: argparse.Namespace, index: DocsIndex) -> int:
    deleted = index.remove_source(args.source.strip().lower())
    if args.json:
        print(json.dumps({"source": args.source, "deleted_docs": deleted}))
    else:
        print(f"Removed source '{args.source}' ({deleted} docs deleted).")
    return 0


def cmd_stats(args: argparse.Namespace, index: DocsIndex) -> int:
    st = index.stats()
    if args.json:
        print(json.dumps(st, ensure_ascii=False, indent=2))
    else:
        print(
            f"DB: {st['db_path']} | docs={st['total_docs']} | "
            f"sources={st['sources']} | annotations={st['annotations']} | "
            f"chars={st['total_chars']:,}"
        )
        for src, cnt in st["by_source"].items():
            print(f"  {src:20s} {cnt}")
    return 0
