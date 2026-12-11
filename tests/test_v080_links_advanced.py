"""TDD tests for balanced-paren, angle-bracket spaced, reference-style, and fence-safe Markdown links."""

from __future__ import annotations

from pathlib import Path

from llms_txt_index.links import extract_links
from llms_txt_index.parser import ParsedDoc
from llms_txt_index.storage import DocsIndex


def test_extract_links_balanced_parens_and_angle_bracket_spaces() -> None:
    md = (
        "Read [Wiki](https://en.wikipedia.org/wiki/Function_(mathematics) 'Func') "
        "and [Local Guide](<../guides/my guide.md#part 1>).\n"
    )
    links = extract_links(
        md,
        doc_path="fastlib/api/start.md",
        known_paths={"fastlib/guides/my guide.md"},
    )
    assert len(links) == 2
    by_label = {item["label"]: item for item in links}
    assert by_label["Wiki"]["target"] == "https://en.wikipedia.org/wiki/Function_(mathematics)"
    assert by_label["Wiki"]["kind"] == "external"
    assert by_label["Wiki"]["domain"] == "en.wikipedia.org"

    assert by_label["Local Guide"]["target"] == "../guides/my guide.md#part 1"
    assert by_label["Local Guide"]["kind"] == "internal"
    assert by_label["Local Guide"]["resolved_path"] == "fastlib/guides/my guide.md"
    assert by_label["Local Guide"]["fragment"] == "part 1"
    assert by_label["Local Guide"]["indexed"] is True


def test_extract_links_reference_and_commonmark_fence_handling() -> None:
    md = """\
# Docs

See [Auth Ref][auth-doc], [Collapsed Ref][], and ![Badge][badge-id].

```markdown
```not-a-closer
[fake](https://evil.example.com)
```

[auth-doc]: ../api/auth.md#tokens "Auth"
[collapsed ref]: https://docs.example.com/collapsed
[badge-id]: https://img.example.com/b.svg
"""
    links = extract_links(
        md,
        doc_path="fastlib/guides/intro.md",
        known_paths={"fastlib/api/auth.md"},
    )
    by_label = {item["label"]: item for item in links}
    assert set(by_label) == {"Auth Ref", "Collapsed Ref"}
    assert by_label["Auth Ref"]["kind"] == "internal"
    assert by_label["Auth Ref"]["resolved_path"] == "fastlib/api/auth.md"
    assert by_label["Auth Ref"]["fragment"] == "tokens"
    assert by_label["Auth Ref"]["indexed"] is True
    assert by_label["Collapsed Ref"]["kind"] == "external"
    assert by_label["Collapsed Ref"]["domain"] == "docs.example.com"


def test_storage_links_doc_section_resolves_doc_bottom_references(tmp_path: Path) -> None:
    idx = DocsIndex(tmp_path / "idx.db")
    idx.upsert_source(name="fastlib", origin_url="https://example.com/llms.txt", mode="local", site_title="Fast")
    idx.upsert_docs(
        [
            ParsedDoc(
                path="fastlib/guides/start.md",
                source="fastlib",
                url="https://example.com/guides/start.md",
                title="Start",
                section="Guides",
                summary="Start",
                content=(
                    "# Start\n\n"
                    "## Usage\n"
                    "Follow [API Spec][spec].\n\n"
                    "## Footer\n"
                    "Nothing here.\n\n"
                    "[spec]: ../ref/api.md#auth\n"
                ),
            ),
            ParsedDoc(
                path="fastlib/ref/api.md",
                source="fastlib",
                url="https://example.com/ref/api.md",
                title="API",
                section="Ref",
                summary="API",
                content="# API\n",
            ),
        ]
    )
    scoped = idx.links_doc("fastlib/guides/start.md", section="Usage")
    assert scoped is not None
    assert scoped["total_links"] == 1
    assert scoped["links"][0]["resolved_path"] == "fastlib/ref/api.md"
    assert scoped["links"][0]["fragment"] == "auth"
    assert scoped["links"][0]["indexed"] is True
