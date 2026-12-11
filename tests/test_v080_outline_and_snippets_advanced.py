"""TDD tests for CommonMark heading/fence edge cases in outline.py and snippet info-string parsing."""

from __future__ import annotations

from llms_txt_index.outline import extract_outline
from llms_txt_index.snippets import extract_code_blocks


def test_extract_outline_preserves_trailing_hash_without_space_and_inline_backtick_line() -> None:
    md = (
        "# Learning C#\n\n"
        "### Deep F# Notes ###\n\n"
        "```inline()``` keeps following headings intact\n\n"
        "## Real Next Section\n"
    )
    outline = extract_outline(md)
    assert [h["title"] for h in outline] == [
        "Learning C#",
        "Deep F# Notes",
        "Real Next Section",
    ]


def test_extract_code_blocks_parses_delimited_info_strings_and_lang_aliases() -> None:
    md = (
        "## Backend\n\n"
        "```python:server.py\n"
        "print('one')\n"
        "```\n\n"
        "```ts{1-2}\n"
        "export const x = 1;\n"
        "```\n\n"
        "```golang title=\"main.go\"\n"
        "package main\n"
        "```\n"
    )
    py_blocks = extract_code_blocks(md, lang="py")
    assert len(py_blocks) == 1
    assert py_blocks[0]["lang"] == "python"
    assert py_blocks[0]["info"] == "python:server.py"

    ts_blocks = extract_code_blocks(md, lang="typescript")
    assert len(ts_blocks) == 1
    assert ts_blocks[0]["lang"] == "ts"

    go_blocks = extract_code_blocks(md, lang="go")
    assert len(go_blocks) == 1
    assert go_blocks[0]["lang"] == "golang"
