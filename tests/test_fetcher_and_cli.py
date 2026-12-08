"""Integration tests for `fetcher.py` (SSRF, HTTP/ETag, local ingest) and `cli.py`."""

from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path
from typing import ClassVar

import pytest

from llms_txt_index.cli import main
from llms_txt_index.http_client import FetchSecurityError, validate_url
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex
from llms_txt_index.sync import candidate_urls, export_docs_markdown, infer_source_name


class _DocsHandler(http.server.BaseHTTPRequestHandler):
    routes: ClassVar[dict[str, tuple[int, str, dict[str, str]]]] = {}

    def do_GET(self) -> None:
        entry = self.routes.get(self.path)
        if not entry:
            self.send_response(404)
            self.end_headers()
            return
        code, body, hdrs = entry
        etag = hdrs.get("ETag")
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:
        return


@pytest.fixture()
def local_docs_server():
    class Handler(_DocsHandler):
        routes: ClassVar[dict[str, tuple[int, str, dict[str, str]]]] = {}

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}", Handler.routes
    server.shutdown()
    server.server_close()


def test_ssrf_guard_blocks_private_and_bad_schemes() -> None:
    with pytest.raises(FetchSecurityError):
        validate_url("file:///etc/passwd")
    with pytest.raises(FetchSecurityError):
        validate_url("http://127.0.0.1:8080/llms.txt")
    with pytest.raises(FetchSecurityError):
        validate_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(FetchSecurityError):
        validate_url("http://localhost/llms.txt")
    with pytest.raises(FetchSecurityError):
        validate_url("http://10.0.0.5/llms.txt")
    assert validate_url("http://127.0.0.1:8080/llms.txt", allow_private=True).startswith("http://")
    assert validate_url("https://docs.example.com/llms.txt", via_proxy=True).startswith("https://")


def test_helpers_infer_source_and_candidates() -> None:
    assert infer_source_name("https://huggingface.co/docs/transformers/llms-full.txt") == "transformers"
    assert infer_source_name("https://docs.stripe.com/llms.txt") == "stripe"
    assert candidate_urls("https://docs.foo.dev/") == (
        "https://docs.foo.dev/llms-full.txt",
        "https://docs.foo.dev/llms.txt",
    )
    assert candidate_urls("https://docs.foo.dev/llms.txt") == (
        None,
        "https://docs.foo.dev/llms.txt",
    )


def test_cli_remote_llms_full_etag_and_llms_txt_fallback(
    local_docs_server, tmp_path: Path, capsys
) -> None:
    base, routes = local_docs_server
    db = tmp_path / "idx.db"
    export_dir = tmp_path / "md_export"

    # 1. Serve llms-full.txt with ETag
    routes["/full/llms-full.txt"] = (
        200,
        (
            f"# FullSite\n\n> Summary line\n\n## Core\n- [Alpha]({base}/full/alpha.md)\n\n"
            f"### Alpha\n{base}/full/alpha.md\n\nAlpha explains deterministic FTS5 search.\n"
        ),
        {"ETag": '"v1"'},
    )
    # Without --allow-private, SSRF guard returns exit code 3.
    rc_blocked = main(["--db", str(db), "add", f"{base}/full"])
    assert rc_blocked == 3

    rc = main(
        [
            "--db",
            str(db),
            "add",
            f"{base}/full",
            "--source",
            "fullsite",
            "--allow-private",
            "--export-dir",
            str(export_dir),
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "llms-full"
    assert out["docs"] == 1
    assert out["exported"] == 1
    assert (export_dir / "fullsite" / "full" / "alpha.md").exists()

    # Re-sync should hit 304 Not Modified via stored ETag.
    rc2 = main(["--db", str(db), "sync", "--source", "fullsite", "--allow-private", "--json"])
    assert rc2 == 0
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out[0]["not_modified"] is True

    # 2. Serve llms.txt only (no llms-full.txt) with an Optional section.
    routes["/toc/llms.txt"] = (
        200,
        (
            "# TocSite\n\n## Guides\n- [Intro](/toc/intro.md): Main guide.\n"
            "## Optional\n- [Extra](/toc/extra.md): Optional doc.\n"
        ),
        {},
    )
    routes["/toc/intro.md"] = (200, "# Intro\n\nIntroductory page fetched from llms.txt.", {})
    routes["/toc/extra.md"] = (200, "# Extra\n\nOptional extras page.", {})

    rc3 = main(
        [
            "--db",
            str(db),
            "add",
            f"{base}/toc",
            "--source",
            "tocsite",
            "--allow-private",
            "--json",
        ]
    )
    assert rc3 == 0
    toc_out = json.loads(capsys.readouterr().out)
    assert toc_out["mode"] == "llms-txt"
    assert toc_out["docs"] == 1  # Optional excluded by default

    # Search, read, list, stats, remove via CLI.
    assert main(["--db", str(db), "search", "deterministic", "--json"]) == 0
    hits = json.loads(capsys.readouterr().out)
    assert len(hits) == 1 and hits[0]["source"] == "fullsite"

    assert main(["--db", str(db), "read", hits[0]["path"], "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert "deterministic FTS5" in doc["content"]

    assert main(["--db", str(db), "list", "--json"]) == 0
    srcs = json.loads(capsys.readouterr().out)
    assert {s["name"] for s in srcs} == {"fullsite", "tocsite"}

    assert main(["--db", str(db), "stats", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["total_docs"] == 2

    assert main(["--db", str(db), "remove", "tocsite", "--json"]) == 0
    rm = json.loads(capsys.readouterr().out)
    assert rm["deleted_docs"] == 1


def test_cli_local_file_and_directory_ingestion(tmp_path: Path, capsys) -> None:
    db = tmp_path / "local.db"
    docs_dir = tmp_path / "my_docs"
    docs_dir.mkdir()
    (docs_dir / "guide.md").write_text("# Setup\n\nInstall cleanly with zero dependencies.", encoding="utf-8")

    assert main(["--db", str(db), "add", str(docs_dir), "--source", "localdir", "--json"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["mode"] == "local-dir"
    assert res["docs"] == 1

    llms_txt = tmp_path / "llms.txt"
    (tmp_path / "a.md").write_text("# Page A\n\nOffline relative markdown link content.", encoding="utf-8")
    llms_txt.write_text("# Local Manifest\n\n## Core\n- [Page A](a.md): First page.\n", encoding="utf-8")
    assert main(["--db", str(db), "add", str(llms_txt), "--source", "localtoc", "--json"]) == 0
    res2 = json.loads(capsys.readouterr().out)
    assert res2["mode"] == "local-llms-txt"
    assert res2["docs"] == 1

    # Export path traversal guard
    bad_doc = ParsedDoc(path="../../escape.md", source="x", url="", title="X", summary="", content="x")
    with pytest.raises(ValueError, match="path traversal"):
        export_docs_markdown(tmp_path / "out", [bad_doc])
    assert DocsIndex(db).stats()["total_docs"] == 2
