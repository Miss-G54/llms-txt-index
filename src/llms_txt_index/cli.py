"""cli.py — Command-line interface for `llms-txt-index`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from llms_txt_index import __version__
from llms_txt_index.http_client import FetchSecurityError, parse_proxies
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
    p_search.add_argument("--json", action="store_true")

    p_read = sub.add_parser("read", help="Read full markdown content by path or URL")
    p_read.add_argument("path_or_url", help="Relative path or source URL")
    p_read.add_argument("--offset", type=int, default=0)
    p_read.add_argument("--max-chars", type=int, default=0)
    p_read.add_argument("--json", action="store_true")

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

    sub.add_parser("serve", help="Run read-only stdio MCP server (JSON-RPC 2.0)")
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


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "serve":
            if not args.db.exists():
                DocsIndex(args.db)
            server = StdioMCPServer(DocsIndex(args.db, read_only=True))
            server.serve()
            return 0

        index = DocsIndex(args.db)
        if args.command == "add":
            return _cmd_add(args, index)
        if args.command == "sync":
            return _cmd_sync(args, index)
        if args.command == "search":
            hits = index.search(
                args.query, source=args.source, limit=args.limit, match_mode=args.match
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
            return 0
        if args.command == "read":
            doc = index.get_doc(args.path_or_url, offset=args.offset, max_chars=args.max_chars)
            if doc is None:
                print(f"error: document not found: {args.path_or_url}", file=sys.stderr)
                return 1
            if args.json:
                print(json.dumps(doc, ensure_ascii=False, indent=2))
            else:
                print(f"# {doc['title']}\n<!-- path: {doc['path']} | url: {doc['url']} -->\n")
                print(doc["content"])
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
                    f"sources={st['sources']} | chars={st['total_chars']:,}"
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
