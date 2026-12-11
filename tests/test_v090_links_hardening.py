"""TDD hardening tests for badge links, shortcut refs, multi-backtick spans, titles, and path traversal."""

from __future__ import annotations

from llms_txt_index.links import extract_links


def test_badge_links_shortcut_refs_and_paren_titles() -> None:
    md = (
        "# Docs\n\n"
        "[![Build Status](badge.svg)](https://ci.example.com/run)\n"
        "See [API Guide], ignore [TODO], and check [Manual](https://docs.example.com/v2 (User Manual)).\n\n"
        "[api guide]: ../api/auth.md#oauth\n"
    )
    links = extract_links(
        md,
        doc_path="fastlib/guides/intro.md",
        known_paths={"fastlib/api/auth.md"},
    )
    by_target = {item["target"]: item for item in links}
    assert set(by_target) == {
        "https://ci.example.com/run",
        "../api/auth.md#oauth",
        "https://docs.example.com/v2",
    }
    assert by_target["https://ci.example.com/run"]["kind"] == "external"
    assert by_target["https://ci.example.com/run"]["domain"] == "ci.example.com"
    assert by_target["../api/auth.md#oauth"]["resolved_path"] == "fastlib/api/auth.md"
    assert by_target["../api/auth.md#oauth"]["indexed"] is True
    assert by_target["https://docs.example.com/v2"]["domain"] == "docs.example.com"


def test_multi_backtick_inline_code_and_labeled_code_spans() -> None:
    md = (
        "Ignore ``nested `backtick` [fake](https://evil.example.com)`` "
        "and keep [Use `auth()`](auth.md) and ``plain `x` `` [Ok](https://ok.example.com).\n"
    )
    links = extract_links(md, doc_path="fastlib/guides/intro.md")
    by_target = {item["target"]: item for item in links}
    assert set(by_target) == {"auth.md", "https://ok.example.com"}
    assert by_target["auth.md"]["label"] == "Use `auth()`"
    assert by_target["auth.md"]["resolved_path"] == "fastlib/guides/auth.md"


def test_protocol_relative_query_anchor_and_traversal_clamping() -> None:
    md = (
        "CDN: [Mirror](//cdn.example.com/llms.txt) | "
        "Filter: [Python](?lang=py) | "
        "Escape: [Etc](../../../../etc/passwd)\n"
    )
    links = extract_links(md, doc_path="fastlib/guides/intro.md")
    by_label = {item["label"]: item for item in links}
    assert by_label["Mirror"]["kind"] == "external"
    assert by_label["Mirror"]["domain"] == "cdn.example.com"
    assert by_label["Mirror"]["resolved_path"] == ""

    assert by_label["Python"]["kind"] == "anchor"
    assert by_label["Python"]["resolved_path"] == "fastlib/guides/intro.md"

    assert by_label["Etc"]["kind"] == "internal"
    assert by_label["Etc"]["resolved_path"] == ""
