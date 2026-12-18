"""cli_corpus_commands.py — CLI handlers for cross-doc snippet search, backlinks, and link checks."""

from __future__ import annotations

import json
import sys
from typing import Any

from llms_txt_index._version import __version__
from llms_txt_index.generator import generate_llms_txt
from llms_txt_index.prompt_hygiene import (
    SEVERITY_RANK,
    audit_corpus,
    findings_to_sarif,
)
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


def cmd_audit(args: Any, index: DocsIndex) -> int:
    res = audit_corpus(
        index,
        source=args.source,
        min_severity=args.min_severity,
        limit=args.limit,
    )
    fmt = "json" if getattr(args, "json", False) else getattr(args, "format", "text")
    if fmt == "sarif":
        sarif = findings_to_sarif(res, tool_version=__version__)
        print(json.dumps(sarif, indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        sc = res["severity_counts"]
        print(
            f"# Prompt Hygiene Audit: docs={res['docs_scanned']} | affected={res['affected_docs']} "
            f"| findings={res['finding_count']} (high={sc['high']}, medium={sc['medium']}, low={sc['low']})"
        )
        for item in res["findings"]:
            print(
                f"  [{item['severity'].upper()}] {item['rule_id']} "
                f"{item['path']}:L{item['line']} — {item['message']}"
            )
    fail_on = getattr(args, "fail_on", "none")
    if fail_on and fail_on != "none":
        threshold = SEVERITY_RANK.get(fail_on, 3)
        for sev, rank in SEVERITY_RANK.items():
            if rank >= threshold and res["severity_counts"].get(sev, 0) > 0:
                return 2
    return 0


def cmd_generate(args: Any) -> int:
    include_full = bool(getattr(args, "full_output", None))
    res = generate_llms_txt(
        args.root_dir,
        title=args.title,
        summary=args.summary,
        base_url=args.base_url,
        max_files=args.max_files,
        include_full=include_full,
    )
    out_path = getattr(args, "output", None)
    full_path = getattr(args, "full_output", None)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res["llms_txt"], encoding="utf-8")
    if full_path is not None:
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(res["llms_full_txt"], encoding="utf-8")

    if getattr(args, "json", False):
        payload = {k: v for k, v in res.items() if k not in ("llms_txt", "llms_full_txt")}
        if out_path is not None:
            payload["output"] = str(out_path)
        if full_path is not None:
            payload["full_output"] = str(full_path)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif out_path is not None:
        extra = f", llms-full.txt -> {full_path}" if full_path is not None else ""
        print(
            f"Generated {out_path} ({res['file_count']} files, {res['section_count']} sections, "
            f"~{res['estimated_full_tokens']} full tokens{extra})."
        )
    else:
        print(res["llms_txt"], end="")
    return 0
