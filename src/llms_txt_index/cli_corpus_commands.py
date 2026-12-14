"""cli_corpus_commands.py — CLI handlers for cross-doc snippet search, backlinks, and link checks."""

from __future__ import annotations

import json
import sys
from typing import Any

from llms_txt_index.storage import DocsIndex


def cmd_search_snippets(args: Any, index: DocsIndex) -> int:
    res = index.search_snippets(
        args.query,
        source=args.source,
        lang=args.lang,
        limit=args.limit,
        max_code_chars=args.max_chars,
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if not res["hits"]:
        print(f"No snippets matched: {args.query}")
        return 0
    for i, hit in enumerate(res["hits"], 1):
        sec = f" [{hit['section']}]" if hit["section"] else ""
        lang = hit["lang"] or "plain"
        print(
            f"[{i}] {hit['path']}:L{hit['line_start']}-L{hit['line_end']}{sec} ({lang})"
        )
        print(f"```{lang}\n{hit['code']}\n```\n")
    return 0


def cmd_backlinks(args: Any, index: DocsIndex) -> int:
    res = index.backlinks_doc(args.path_or_url, limit=args.limit)
    if res is None:
        print(f"Document not found: {args.path_or_url}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    print(f"# Backlinks -> {res['path']} ({res['total_backlinks']})")
    for item in res["backlinks"]:
        label = item["label"] or item["raw_target"]
        print(f"  {item['source_path']}:L{item['line']}  [{label}]({item['raw_target']})")
    return 0


def cmd_check_links(args: Any, index: DocsIndex) -> int:
    res = index.check_links(source=args.source, limit=args.limit)
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(
            f"# Link Audit: docs_scanned={res['docs_scanned']} | broken={res['broken_count']}"
        )
        for item in res["broken_links"]:
            print(
                f"  [BROKEN] {item['doc_path']}:L{item['line']} -> "
                f"{item['raw_target']} (resolved: {item['resolved_path']})"
            )
    if getattr(args, "fail_on_broken", False) and res["broken_count"] > 0:
        return 2
    return 0
