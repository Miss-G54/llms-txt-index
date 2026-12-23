"""cli_parser.py — Argparse command definition for `llms-txt-index`."""

from __future__ import annotations

import argparse
from pathlib import Path

from llms_txt_index._version import __version__
from llms_txt_index.storage import DEFAULT_DB_PATH


def build_parser() -> argparse.ArgumentParser:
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
    p_sync.add_argument("--file", default="", help="Batch sources file (.txt/.json with URLs or slug=url)")
    p_sync.add_argument("--jobs", type=int, default=4, help="Concurrent source sync jobs (default: 4)")
    p_sync.add_argument("--fail-fast", action="store_true", help="Stop batch sync on first error")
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
    p_search.add_argument("--match", choices=("auto", "and", "or", "hybrid"), default="auto")
    p_search.add_argument("--with-annotations", action="store_true", help="Include saved notes")
    p_search.add_argument("--json", action="store_true")

    p_read = sub.add_parser("read", help="Read full markdown content by path or URL")
    p_read.add_argument("path_or_url", help="Relative path or source URL")
    p_read.add_argument("--section", default="", help="Read only matching heading slug/title")
    p_read.add_argument("--start-line", type=int, default=0, help="1-indexed start line")
    p_read.add_argument("--end-line", type=int, default=0, help="1-indexed inclusive end line")
    p_read.add_argument("--offset", type=int, default=0)
    p_read.add_argument("--max-chars", type=int, default=0)
    p_read.add_argument(
        "--sanitize",
        action="store_true",
        help="Strip invisible Unicode Tag/BiDi smuggling and redact suspicious HTML comment directives",
    )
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

    p_ssn = sub.add_parser("search-snippets", help="Search fenced code snippets across indexed docs")
    p_ssn.add_argument("query", help="Search query across code blocks and section headings")
    p_ssn.add_argument("--source", default="", help="Optional source slug filter")
    p_ssn.add_argument("--lang", default="", help="Optional language filter (e.g. py, bash, rust)")
    p_ssn.add_argument("--limit", type=int, default=10)
    p_ssn.add_argument("--max-chars", type=int, default=4000)
    p_ssn.add_argument("--json", action="store_true")

    p_bl = sub.add_parser("backlinks", help="List indexed documents that link to a given doc")
    p_bl.add_argument("path_or_url", help="Target relative doc path or original URL")
    p_bl.add_argument("--limit", type=int, default=100)
    p_bl.add_argument("--json", action="store_true")

    p_chk = sub.add_parser("check-links", help="Audit internal Markdown links for broken targets")
    p_chk.add_argument("--source", default="", help="Optional source slug filter")
    p_chk.add_argument("--limit", type=int, default=200)
    p_chk.add_argument(
        "--fail-on-broken",
        action="store_true",
        help="Exit with code 2 if broken internal links are detected",
    )
    p_chk.add_argument("--json", action="store_true")

    p_aud = sub.add_parser(
        "audit",
        help="Audit indexed docs for indirect prompt-injection, Unicode Tag smuggling & exfil beacons",
    )
    p_aud.add_argument("--source", default="", help="Optional source slug filter")
    p_aud.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Minimum finding severity to report (default: low)",
    )
    p_aud.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format: text, json, or sarif (SARIF 2.1.0)",
    )
    p_aud.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="none",
        help="Exit with code 2 if findings at or above this severity exist",
    )
    p_aud.add_argument("--limit", type=int, default=500)
    p_aud.add_argument("--json", action="store_true", help="Alias for --format json")

    p_gen = sub.add_parser(
        "generate",
        help="Generate spec-compliant llms.txt (and optional llms-full.txt) from a local Markdown dir",
    )
    p_gen.add_argument("root_dir", type=Path, help="Local documentation directory to scan")
    p_gen.add_argument("--title", default="", help="Project title for H1 header")
    p_gen.add_argument("--summary", default="", help="One-line blockquote summary")
    p_gen.add_argument("--base-url", default="", help="Base URL prefix for generated doc links")
    p_gen.add_argument("--max-files", type=int, default=500, help="Max Markdown files to include")
    p_gen.add_argument("-o", "--output", type=Path, default=None, help="Write llms.txt to file")
    p_gen.add_argument(
        "--full-output",
        type=Path,
        default=None,
        help="Also write concatenated llms-full.txt to this file",
    )
    p_gen.add_argument("--json", action="store_true", help="Print generation summary JSON")

    p_val = sub.add_parser(
        "validate",
        help="Lint an llms.txt manifest against llmstxt.org spec, SSRF/scheme rules, and prompt-injection checks",
    )
    p_val.add_argument("target", help="Local llms.txt file path or '-' for stdin")
    p_val.add_argument("--base-url", default="", help="Optional base URL for resolving relative links")
    p_val.add_argument("--strict", action="store_true", help="Fail (exit 2) on warnings as well as errors")
    p_val.add_argument("--allow-private", action="store_true", help="Allow localhost/private IP links")
    p_val.add_argument("--no-hygiene", action="store_true", help="Skip LTI-INJ-* prompt-injection audit")
    p_val.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format: text, json, or sarif (SARIF 2.1.0)",
    )
    p_val.add_argument("--json", action="store_true", help="Alias for --format json")

    p_pack = sub.add_parser(
        "pack",
        help="Pack top matching docs/sections into a token-budgeted, citation-anchored Markdown context bundle",
    )
    p_pack.add_argument("query", nargs="?", default="", help="Optional FTS5 search query (empty = top docs)")
    p_pack.add_argument("--source", default="", help="Optional source slug filter")
    p_pack.add_argument("--section", default="", help="Optional heading slug/title filter")
    p_pack.add_argument("--max-tokens", type=int, default=4000, help="Target token budget (default: 4000)")
    p_pack.add_argument("--max-chars", type=int, default=0, help="Optional hard character budget (0 = unlimited)")
    p_pack.add_argument("--limit", type=int, default=20, help="Max candidate docs to inspect (default: 20)")
    p_pack.add_argument("--match", choices=("auto", "and", "or", "hybrid"), default="auto")
    p_pack.add_argument("--sanitize", action="store_true", help="Strip Unicode Tag/BiDi & redact HTML comment injections")
    p_pack.add_argument("-o", "--output", type=Path, default=None, help="Write packed Markdown bundle to file")
    p_pack.add_argument("--json", action="store_true", help="Print structured JSON output")

    p_diff = sub.add_parser(
        "diff",
        help="Compare two llms.txt manifests for link drift and new prompt-injection / unsafe-URL regressions",
    )
    p_diff.add_argument("old_manifest", type=Path, help="Baseline llms.txt path")
    p_diff.add_argument("new_manifest", type=Path, help="Updated llms.txt path")
    p_diff.add_argument("--base-url", default="", help="Optional base URL for resolving relative links")
    p_diff.add_argument("--allow-private", action="store_true", help="Allow private/localhost URLs")
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if new security/prompt-injection regressions appear",
    )
    p_diff.add_argument("--json", action="store_true")

    p_probe = sub.add_parser(
        "probe",
        help="Probe a site for AI-crawler readiness (Accept: text/markdown, Vary: Accept, token savings & llms.txt)",
    )
    p_probe.add_argument("url", help="Target page or site URL to probe")
    p_probe.add_argument("--proxy", default="", help="HTTP proxy URL (or comma-separated pool)")
    p_probe.add_argument("--timeout", type=int, default=20, help="Per-request HTTP timeout in seconds")
    p_probe.add_argument(
        "--no-compare-html",
        action="store_true",
        help="Skip secondary Accept: text/html baseline fetch",
    )
    p_probe.add_argument("--strict", action="store_true", help="Validate discovered llms.txt in strict mode")
    p_probe.add_argument("--allow-private", action="store_true", help="Allow localhost/private URLs")
    p_probe.add_argument(
        "--fail-below",
        type=int,
        default=0,
        help="Exit with code 2 if AI-Readiness score (0-100) is below this threshold",
    )
    p_probe.add_argument("--json", action="store_true")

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

    p_rules = sub.add_parser(
        "rules",
        help="List all LTI-* prompt-hygiene & manifest-validation rules and AXIOM-LTI-* axioms",
    )
    p_rules.add_argument(
        "--category",
        choices=("all", "prompt_hygiene", "manifest_validation", "verdict_axiom"),
        default="all",
        help="Filter by rule category (default: all)",
    )
    p_rules.add_argument(
        "--severity",
        choices=("", "error", "high", "warning", "medium", "note", "low"),
        default="",
        help="Filter rules by severity or SARIF level",
    )
    p_rules.add_argument(
        "--no-axioms",
        action="store_true",
        help="Omit proof-carrying AXIOM-LTI-* verdict axioms from output",
    )
    p_rules.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text or json",
    )
    p_rules.add_argument("--json", action="store_true", help="Alias for --format json")

    p_serve = sub.add_parser("serve", help="Run stdio MCP server (read-only by default)")
    p_serve.add_argument(
        "--allow-annotations",
        action="store_true",
        help="Opt-in: expose writable annotate_doc MCP tool on this local SQLite DB",
    )
    return ap
