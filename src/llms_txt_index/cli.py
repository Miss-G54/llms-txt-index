"""cli.py — Command-line interface dispatcher for `llms-txt-index`."""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

from llms_txt_index.cli_commands import (
    cmd_add,
    cmd_annotate,
    cmd_export_manifest,
    cmd_grep,
    cmd_import_manifest,
    cmd_links,
    cmd_list,
    cmd_outline,
    cmd_read,
    cmd_remove,
    cmd_search,
    cmd_snippets,
    cmd_stats,
    cmd_sync,
    cmd_tables,
)
from llms_txt_index.cli_corpus_commands import (
    cmd_audit,
    cmd_backlinks,
    cmd_check_links,
    cmd_diff,
    cmd_generate,
    cmd_pack,
    cmd_probe,
    cmd_rules,
    cmd_search_snippets,
    cmd_validate,
)
from llms_txt_index.cli_parser import build_parser
from llms_txt_index.http_client import FetchSecurityError
from llms_txt_index.mcp_server import StdioMCPServer
from llms_txt_index.storage import DocsIndex

_build_parser = build_parser
_cmd_add = cmd_add
_cmd_sync = cmd_sync
_cmd_annotate = cmd_annotate

_DISPATCH: dict[str, Callable[[Any, DocsIndex], int]] = {
    "add": cmd_add,
    "sync": cmd_sync,
    "annotate": cmd_annotate,
    "search": cmd_search,
    "outline": cmd_outline,
    "export-manifest": cmd_export_manifest,
    "import-manifest": cmd_import_manifest,
    "read": cmd_read,
    "grep": cmd_grep,
    "tables": cmd_tables,
    "links": cmd_links,
    "snippets": cmd_snippets,
    "search-snippets": cmd_search_snippets,
    "backlinks": cmd_backlinks,
    "check-links": cmd_check_links,
    "audit": cmd_audit,
    "pack": cmd_pack,
    "list": cmd_list,
    "remove": cmd_remove,
    "stats": cmd_stats,
}


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "generate":
            return cmd_generate(args)
        if args.command == "validate":
            return cmd_validate(args)
        if args.command == "diff":
            return cmd_diff(args)
        if args.command == "probe":
            return cmd_probe(args)
        if args.command == "rules":
            return cmd_rules(args)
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
        handler = _DISPATCH.get(args.command)
        if handler is not None:
            return handler(args, index)
    except FetchSecurityError as exc:
        print(f"security error: {exc}", file=sys.stderr)
        return 3
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
