"""cli_corpus_commands.py — CLI handlers for cross-doc snippet search, backlinks, and link checks."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from llms_txt_index._version import __version__
from llms_txt_index.generator import generate_llms_txt
from llms_txt_index.http_client import parse_proxies
from llms_txt_index.manifest_diff import diff_manifests
from llms_txt_index.packer import pack_context
from llms_txt_index.prompt_hygiene import (
    SEVERITY_RANK,
    audit_corpus,
    findings_to_sarif,
)
from llms_txt_index.readiness import probe_site_readiness
from llms_txt_index.rule_catalog import format_rules_text, list_rules
from llms_txt_index.storage import DocsIndex
from llms_txt_index.validator import validate_manifest, validation_to_sarif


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


def cmd_validate(args: Any) -> int:
    target = str(args.target)
    if target == "-":
        text = sys.stdin.read()
        label = "<stdin>"
    else:
        p = Path(target)
        text = p.read_text(encoding="utf-8")
        label = str(p)
    rep = validate_manifest(
        text,
        path=label,
        base_url=args.base_url,
        strict=bool(args.strict),
        allow_private=bool(args.allow_private),
        include_hygiene=not bool(args.no_hygiene),
    )
    fmt = "json" if getattr(args, "json", False) else getattr(args, "format", "text")
    if fmt == "sarif":
        print(json.dumps(validation_to_sarif(rep, tool_version=__version__), indent=2, ensure_ascii=False))
    elif fmt == "json":
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        s = rep["summary"]
        status = "VALID" if rep["valid"] else "INVALID"
        print(
            f"[{status}] {label} — {s['links']} links ({s['optional_links']} optional), "
            f"{s['sections']} sections, {s['error_count']} error(s), {s['warning_count']} warning(s)."
        )
        for f in rep["findings"]:
            print(f"  - [{f['severity'].upper()}] {f['rule_id']} {f['path']}:{f['line']} {f['message']}")
        axioms = rep.get("unchecked_assumptions") or []
        if axioms:
            print(f"Unchecked assumptions ({len(axioms)}):")
            for ax in axioms:
                print(f"  - [{ax['axiom_id']}] {ax['summary']}")
    return 0 if rep["valid"] else 2


def cmd_pack(args: Any, index: DocsIndex) -> int:
    res = pack_context(
        index,
        query=args.query,
        source=args.source,
        section=args.section,
        max_tokens=args.max_tokens,
        max_chars=args.max_chars,
        sanitize=bool(args.sanitize),
        limit=args.limit,
        match=args.match,
    )
    out_path = getattr(args, "output", None)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res["context_markdown"], encoding="utf-8")
    if getattr(args, "json", False):
        payload = dict(res)
        if out_path is not None:
            payload["output"] = str(out_path)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif out_path is not None:
        print(
            f"Packed {res['docs_included']} doc(s) (~{res['total_tokens']}/{res['max_tokens']} tokens) -> {out_path}"
        )
    else:
        print(res["context_markdown"])
    return 0


def cmd_diff(args: Any) -> int:
    old_p: Path = args.old_manifest
    new_p: Path = args.new_manifest
    res = diff_manifests(
        old_p.read_text(encoding="utf-8"),
        new_p.read_text(encoding="utf-8"),
        old_label=str(old_p),
        new_label=str(new_p),
        base_url=args.base_url,
        allow_private=bool(args.allow_private),
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(
            f"Diff {old_p} -> {new_p}: +{res['added_count']} added, -{res['removed_count']} removed, "
            f"~{res['changed_count']} changed, {len(res['new_regressions'])} new security regression(s)."
        )
        for r in res["new_regressions"]:
            print(f"  - [REGRESSION] {r['rule_id']} {r['path']}:{r['line']} {r['message']}")
    if getattr(args, "fail_on_regression", False) and res["has_regressions"]:
        return 2
    return 0


def cmd_probe(args: Any) -> int:
    proxies = parse_proxies(getattr(args, "proxy", ""))
    rep = probe_site_readiness(
        args.url,
        proxies=proxies,
        timeout=max(1, int(getattr(args, "timeout", 20) or 20)),
        allow_private=bool(getattr(args, "allow_private", False)),
        compare_html=not bool(getattr(args, "no_compare_html", False)),
        strict_manifest=bool(getattr(args, "strict", False)),
    )
    if getattr(args, "json", False):
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        neg = rep["negotiation"]
        lt = rep["llms_txt"]
        lf = rep["llms_full_txt"]
        print(f"AI-Readiness Score: {rep['score']}/100 (Grade {rep['grade']}) — {rep['url']}")
        md_state = f"YES ({neg['content_type']})" if neg["is_markdown"] else f"NO ({neg['content_type'] or neg['error'] or 'unavailable'})"
        vary_state = "YES" if neg["vary_accept"] else "NO"
        print(f"  Accept: text/markdown -> {md_state} | Vary: Accept -> {vary_state}")
        if neg.get("savings"):
            sv = neg["savings"]
            print(
                f"  Payload savings -> {sv['html_bytes']}B HTML -> {sv['markdown_bytes']}B MD "
                f"(-{sv['byte_savings_pct']}% bytes, -{sv['token_savings_pct']}% est. tokens)"
            )
        lt_state = (
            f"PRESENT ({'VALID' if lt['valid'] else 'INVALID'}, {lt['links']} links, {lt['hygiene_findings']} hygiene findings)"
            if lt["present"]
            else f"MISSING ({lt['error'] or 'not found'})"
        )
        lf_state = f"PRESENT ({lf['bytes']}B, ~{lf['estimated_tokens']} tokens)" if lf["present"] else "MISSING"
        print(f"  /llms.txt -> {lt_state}")
        print(f"  /llms-full.txt -> {lf_state}")
        if rep["recommendations"]:
            print("Recommendations:")
            for r in rep["recommendations"]:
                print(f"  - {r}")
    fail_below = int(getattr(args, "fail_below", 0) or 0)
    if fail_below > 0 and rep["score"] < fail_below:
        return 2
    return 0


def cmd_rules(args: Any) -> int:
    catalog = list_rules(
        category=getattr(args, "category", "all"),
        severity=getattr(args, "severity", ""),
        include_axioms=not bool(getattr(args, "no_axioms", False)),
    )
    fmt = "json" if getattr(args, "json", False) else getattr(args, "format", "text")
    if fmt == "json":
        print(json.dumps(catalog, indent=2, ensure_ascii=False))
    else:
        print(format_rules_text(catalog))
    return 0
