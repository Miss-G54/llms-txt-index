"""Unit tests for `llms_txt_index.parser`."""

from __future__ import annotations

from llms_txt_index.parser import (
    extract_summary,
    parse_llms_txt,
    split_llms_full,
    url_to_rel_path,
)


def test_parse_llms_txt_sections_relative_urls_and_optional() -> None:
    sample = """# Example SDK

> Fast, local-first toolkit for building agents.

## Docs
- [Quickstart](/docs/quickstart.md): Get running in two minutes.
- [API Reference](https://example.com/docs/api.md): Full API docs.
- [Quickstart Duplicate](/docs/quickstart.md): Ignored duplicate.

```markdown
- [Fake Inside Fence](https://example.com/fake.md): Must be ignored
```

## Optional
- [Changelog](changelog.md): Release history.
"""
    title, summary, entries = parse_llms_txt(sample, base_url="https://example.com/llms.txt")
    assert title == "Example SDK"
    assert summary == "Fast, local-first toolkit for building agents."
    assert len(entries) == 3
    assert entries[0].url == "https://example.com/docs/quickstart.md"
    assert entries[0].section == "Docs"
    assert entries[0].optional is False
    assert entries[2].url == "https://example.com/changelog.md"
    assert entries[2].optional is True


def test_split_llms_full_recovers_from_unclosed_fence_via_toc() -> None:
    bundle = """# DemoLib

## Core
- [Page One](https://docs.demo.dev/docs/demolib/page-one.md)
- [Page Two](https://docs.demo.dev/docs/demolib/page-two.md)

### Page One
https://docs.demo.dev/docs/demolib/page-one.md

This page explains streaming adapters with an unclosed fence below.

```python
print("forgot to close fence")
### Fake Heading Inside Code
https://docs.demo.dev/docs/demolib/not-in-toc.md

### Page Two
https://docs.demo.dev/docs/demolib/page-two.md

Recovered cleanly because Page Two is listed in the official TOC.
"""
    docs, toc = split_llms_full("demolib", bundle)
    assert len(toc) == 2
    assert [d.title for d in docs] == ["Page One", "Page Two"]
    assert "not-in-toc" in docs[0].content
    assert "Recovered cleanly" in docs[1].summary
    assert docs[1].path == "demolib/page-two.md"


def test_split_llms_full_source_meta_and_urlless_fallback() -> None:
    source_meta_bundle = """# Intro
Source: https://docs.acme.io/guide/intro.md

Welcome to Acme widgets with Source header lines.

# Config
URL: https://docs.acme.io/guide/config.md

Configure retries and timeouts cleanly via TOML.
"""
    docs, _ = split_llms_full("acme", source_meta_bundle)
    assert len(docs) == 2
    assert docs[0].path == "acme/guide/intro.md"
    assert docs[1].url == "https://docs.acme.io/guide/config.md"

    urlless = """# Alpha Guide

Alpha explains offline full-text indexing with SQLite FTS5.

```bash
# Not a top-level section heading inside code fence
echo ok
```

# Beta Guide

Beta documents the JSON-RPC stdio MCP server interface.
"""
    docs2, _ = split_llms_full("localdoc", urlless, base_url="https://docs.local/")
    assert [d.title for d in docs2] == ["Alpha Guide", "Beta Guide"]
    assert docs2[0].url == "https://docs.local#alpha-guide"
    assert docs2[1].path == "localdoc/beta-guide.md"


def test_url_to_rel_path_strips_versions_and_blocks_traversal() -> None:
    p1 = url_to_rel_path("transformers", "https://huggingface.co/docs/transformers/v4.50/en/peft")
    assert p1 == "transformers/peft.md"
    p2 = url_to_rel_path("demo", "https://example.com/../../etc/passwd")
    assert ".." not in p2
    assert p2.startswith("demo/")


def test_extract_summary_skips_frontmatter_comments_and_fences() -> None:
    md = """---
title: Test
---
<!-- hidden comment -->
# Heading
```python
not_a_summary = "ignore me please"
```
> blockquote ignored

Here is the real [summary sentence](https://example.com) with clean prose.
"""
    assert extract_summary(md) == "Here is the real summary sentence with clean prose."


def test_parser_commonmark_nested_inline_fences_and_balanced_paren_links() -> None:
    llms_txt = """# SDK

## Overview
```markdown
~~~bash
# nested tilde fence must not terminate outer backtick fence
- [Ignored](https://example.com/ignored.md)
~~~
```

```inline``` keep reading after inline triple-backtick line

- [Real Doc](https://example.com/real.md): Read details.
"""
    _title, _summary, entries = parse_llms_txt(llms_txt)
    assert [(e.title, e.url) for e in entries] == [("Real Doc", "https://example.com/real.md")]

    md = (
        "```inline()``` text\n\n"
        "See [Function_(mathematics)](https://en.wikipedia.org/wiki/Function_(mathematics)) details."
    )
    assert extract_summary(md) == "See Function_(mathematics) details."

    urlless_inline = (
        "# First Doc\n\n"
        "```inline()``` keeps second top-level doc intact.\n\n"
        "# Second Doc\n\n"
        "Second body summary line here.\n"
    )
    docs, toc = split_llms_full("demo", urlless_inline)
    assert not toc
    assert [d.title for d in docs] == ["First Doc", "Second Doc"]
