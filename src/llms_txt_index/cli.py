"""cli.py — Command-line interface for `llms-txt-index`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from llms_txt_index import __version__
from llms_txt_index.http_client import FetchSecurityError, parse_proxies
from llms_txt_index.manifest import export_manifest, import_manifest
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.storage import DEFAULT_DB_PATH, DocsIndex
from llms_txt_index.sync import infer_source_name, ingest_local, sync_remote


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="llms-txt-index",
        description="Zero-dependency SQLite FTS5 indexer & MCP server for llms.txt documentation.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"SQLite index path (default: {DEFAULT_DB_PATH})",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p_add = sub.add_parser("add", help="Index a remote URL or local llms-full.txt / directory")
    p_add.add_argument("target", help="Site URL, llms.txt / llms-full.txt URL, or local path")
    p_add.add_argument("--source", default="", help="Override source slug name")
    p_add.add_argument("--proxy", default="", help="HTTP proxy URL (or comma-separated pool)")
    p_add.add_argument("--workers", type=int, default=4, help="Parallel fetch workers for llms.txt")
    p_add.add_argument("--max-pages", type=int, default=200, help="Max pages in llms.txt mode")
    p_add.add_argument("--include-optional", action="store_true", help="Include ## Optional links")
    p_add.add_argument("--prune", action="store_true", help="Delete pages removed upstream")
    p_add.add_argument("--force", action="store_true", help="Ignore stored ETag/Last-Modified")
    p_add.add_argument("--allow-private", action="store_true", help="Allow localhost/private URLs")
    p_add.add_argument("--export-dir", type=Path, default=None, help="Also save .md files here")
    p_add.add_argument("--json", action="store_true", help="Print JSON output")

    p_sync = sub.add_parser("sync", help="Re-sync tracked sources using stored URLs & ETags")
    p_sync.add_argument("--source", default="", help="Sync only this source slug")
    p_sync.add_argument("--proxy", default="", help="HTTP proxy URL (or comma-separated pool)")
    p_sync.add_argument("--workers", type=int, default=4)
    p_sync.add_argument("--max-pages", type=int, default=200)
    p_sync.add_argument("--prune", action="store_true")
    p_sync.add_argument("--force", action="store_true")
    p_sync.add_argument("--allow-private", action="store_true")
    p_sync.add_argument("--json", action="store_true")

    p_search = sub.add_parser("search", help="Search indexed documentation (FTS5 BM25)")
    p_search.add_argument("query", help="Search query")
    p_search.add_argument("--source", default="", help="Filter by source slug")
    p_search.add_argument("--limit", type=int, default=5)
    p_search.add_argument("--match", choices=("auto", "and", "or"), default="auto")
    p_search.add_argument("--with-annotations", action="store_true", help="Include saved notes")
    p_search.add_argument("--json", action="store_true")

    p_read = sub.add_parser("read", help="Read full markdown content by path or URL")
    p_read.add_argument("path_or_url", help="Relative path or source URL")
    p_read.add_argument("--section", default="", help="Read only matching heading slug/title")
    p_read.add_argument("--start-line", type=int, default=0, help="1-indexed start line")
    p_read.add_argument("--end-line", type=int, default=0, help="1-indexed inclusive end line")
    p_read.add_argument("--offset", type=int, default=0)
    p_read.add_argument("--max-chars", type=int, default=0)
    p_read.add_argument("--with-annotations", action="store_true", help="Include saved note")
    p_read.add_argument("--json", action="store_true")

    p_grep = sub.add_parser("grep", help="Search lines inside an indexed doc (or section)")
    p_grep.add_argument("path_or_url", help="Relative path or source URL")
    p_grep.add_argument("pattern", help="Substring or regex pattern")
    p_grep.add_argument("--section", default="", help="Optional heading slug/title filter")
    p_grep.add_argument("--regex", action="store_true", help="Treat pattern as regex")
    p_grep.add_argument("--case-sensitive", action="store_true")
    p_grep.add_argument("-C", "--context", type=int, default=2, help="Context lines (0-5)")
    p_grep.add_argument("--max-matches", type=int, default=20)
    p_grep.add_argument("--with-annotations", action="store_true")
    p_grep.add_argument("--json", action="store_true")

    p_out = sub.add_parser("outline", help="Print Markdown heading outline for an indexed doc")
    p_out.add_argument("path_or_url", help="Relative path or source URL")
    p_out.add_argument("--json", action="store_true")

    p_tbl = sub.add_parser("tables", help="Extract structured GFM Markdown tables from an indexed doc")
    p_tbl.add_argument("path_or_url", help="Relative path or source URL")
    p_tbl.add_argument("--section", default="", help="Optional heading slug/title filter")
    p_tbl.add_argument("--query", default="", help="Optional substring filter across headers/cells")
    p_tbl.add_argument("--max-tables", type=int, default=20)
    p_tbl.add_argument("--with-annotations", action="store_true")
    p_tbl.add_argument("--json", action="store_true")

    p_exp = sub.add_parser("export-manifest", help="Export sources & notes to a portable JSON manifest")
    p_exp.add_argument("--source", default="", help="Optional source slug filter")
    p_exp.add_argument("--no-annotations", action="store_true", help="Exclude local annotations")
    p_exp.add_argument("-o", "--output", type=Path, default=None, help="Output file path (stdout if omitted)")

    p_imp = sub.add_parser("import-manifest", help="Import sources & notes from a JSON manifest")
    p_imp.add_argument("manifest", type=Path, help="Path to JSON manifest file")
    p_imp.add_argument("--no-sync", action="store_true", help="Register sources without fetching upstream")
    p_imp.add_argument("--no-annotations", action="store_true", help="Skip importing annotations")
    p_imp.add_argument("--dry-run", action="store_true", help="Validate manifest without modifying DB")
    p_imp.add_argument("--proxy", default="", help="HTTP proxy URL (or comma-separated pool)")
    p_imp.add_argument("--allow-private", action="store_true")
    p_imp.add_argument("--json", action="store_true")

    p_ann = sub.add_parser("annotate", help="Save, list, or clear local agent annotations")
    p_ann.add_argument("doc_key", nargs="?", default="", help="Doc path, URL, or custom key")
    p_ann.add_argument("note", nargs="?", default="", help="Note text to save")
    p_ann.add_argument("--tags", default="", help="Comma-separated tags (e.g. gotcha,auth)")
    p_ann.add_argument("--clear", action="store_true", help="Clear annotation for doc_key")
    p_ann.add_argument("--list", dest="list_all", action="store_true", help="List saved notes")
    p_ann.add_argument("--source", default="", help="Optional source filter for --list")
    p_ann.add_argument("--json", action="store_true")

    p_links = sub.add_parser("links", help="Extract Markdown links & internal cross-doc paths from an indexed document")
    p_links.add_argument("path_or_url", help="Relative doc path or original URL")
    p_links.add_argument("--section", default="", help="Optional heading slug or title filter")
    p_links.add_argument("--kind", default="", help="Filter kind: external, internal, anchor, other")
    p_links.add_argument("--query", default="", help="Filter substring across link label/target/domain")
    p_links.add_argument("--include-images", action="store_true", help="Include Markdown image links ![alt](src)")
    p_links.add_argument("--max-links", type=int, default=100)
    p_links.add_argument("--with-annotations", action="store_true")
    p_links.add_argument("--json", action="store_true")

    p_snip = sub.add_parser("snippets", help="Extract fenced code blocks from an indexed document")
    p_snip.add_argument("path_or_url", help="Relative doc path or original URL")
    p_snip.add_argument("--section", default="", help="Optional heading slug or title filter")
    p_snip.add_argument("--lang", default="", help="Optional language filter (e.g. python, bash)")
    p_snip.add_argument("--query", default="", help="Filter substring across snippet code/info/section")
    p_snip.add_argument("--max-snippets", type=int, default=50)
    p_snip.add_argument("--with-annotations", action="store_true")
    p_snip.add_argument("--json", action="store_true")

    p_list = sub.add_parser("list", help="List indexed sources or documents")
    p_list.add_argument("--source", default="", help="If set, list docs inside this source")
    p_list.add_argument("--limit", type=int, default=50)
    p_list.add_argument("--offset", type=int, default=0)
    p_list.add_argument("--json", action="store_true")

    p_rm = sub.add_parser("remove", help="Remove an indexed source and all its documents")
    p_rm.add_argument("source", help="Source slug to remove")
    p_rm.add_argument("--json", action="store_true")

    p_stats = sub.add_parser("stats", help="Show index statistics")
    p_stats.add_argument("--json", action="store_true")

    p_serve = sub.add_parser("serve", help="Run stdio MCP server (read-only by default)")
    p_serve.add_argument(
        "--allow-annotations",
        action="store_true",
        help="Opt-in: expose writable annotate_doc MCP tool on this local SQLite DB",
    )
    return ap


def _cmd_add(args: argparse.Namespace, index: DocsIndex) -> int:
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
    else:
        if res.get("not_modified"):
            print(f"[{source}] 304 Not Modified ({res['elapsed_s']}s)")
        else:
            up = res["upsert"]
            print(
                f"[{source}] mode={res['mode']} docs={res['docs']} "
                f"(+{up['inserted']} ~{up['updated']} ={up['unchanged']} -{up['deleted']}) "
                f"in {res['elapsed_s']}s"
            )
    return 0


def _cmd_sync(args: argparse.Namespace, index: DocsIndex) -> int:
    sources = index.list_sources()
    if args.source:
        sources = [s for s in sources if s["name"] == args.source.strip().lower()]
        if not sources:
            print(f"error: unknown source: {args.source}", file=sys.stderr)
            return 2
    proxies = parse_proxies(args.proxy)
    results = []
    for src in sources:
        origin = src.get("origin_url", "")
        if not origin:
            continue
        if origin.startswith(("http://", "https://")):
            res = sync_remote(
                origin,
                source=src["name"],
                index=index,
                proxies=proxies,
                workers=args.workers,
                max_pages=args.max_pages,
                prune=args.prune,
                force=args.force,
                allow_private=args.allow_private,
            )
        else:
            p = Path(origin)
            if not p.exists():
                results.append({"source": src["name"], "error": f"missing local path: {origin}"})
                continue
            res = ingest_local(p, source=src["name"], index=index, prune=args.prune)
        results.append(res)
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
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
    return 0


def _cmd_annotate(args: argparse.Namespace, index: DocsIndex) -> int:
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


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "serve":
            if not args.db.exists():
                DocsIndex(args.db)
            allow_ann = bool(getattr(args, "allow_annotations", False))
            server = StdioMCPServer(
                DocsIndex(args.db, read_only=not allow_ann),
                allow_annotations=allow_ann,
            )
            server.serve()
            return 0

        index = DocsIndex(args.db)
        if args.command == "add":
            return _cmd_add(args, index)
        if args.command == "sync":
            return _cmd_sync(args, index)
        if args.command == "annotate":
            return _cmd_annotate(args, index)
        if args.command == "search":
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
        if args.command == "outline":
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
        if args.command == "export-manifest":
            data = export_manifest(index, source=args.source, include_annotations=not args.no_annotations)
            text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            if args.output:
                args.output.write_text(text, encoding="utf-8")
            else:
                print(text, end="")
            return 0
        if args.command == "import-manifest":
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
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(
                    f"Manifest imported: sources={res['sources_imported']}/{res['sources_registered']} "
                    f"annotations={res['annotations_imported']} errors={len(res['errors'])}"
                )
            return 1 if res["errors"] else 0
        if args.command == "read":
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
        if args.command == "grep":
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
        if args.command == "tables":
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
        if args.command == "links":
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
        if args.command == "snippets":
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
        if args.command == "list":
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
        if args.command == "remove":
            deleted = index.remove_source(args.source.strip().lower())
            if args.json:
                print(json.dumps({"source": args.source, "deleted_docs": deleted}))
            else:
                print(f"Removed source '{args.source}' ({deleted} docs deleted).")
            return 0
        if args.command == "stats":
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
    except FetchSecurityError as exc:
        print(f"security error: {exc}", file=sys.stderr)
        return 3
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
