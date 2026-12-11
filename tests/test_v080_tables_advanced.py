"""TDD tests for backtick-protected pipes, outer-pipeless GFM tables, and CommonMark fence closes."""

from __future__ import annotations

from llms_txt_index.tables import extract_tables, parse_gfm_row


def test_parse_gfm_row_preserves_pipes_inside_backtick_code_spans() -> None:
    cells = parse_gfm_row("| Param | ``a | b`` | `str | int | None` | Notes |")
    assert cells == ["Param", "``a | b``", "`str | int | None`", "Notes"]

    # Unclosed stray backtick is NOT treated as a code span (CommonMark parity)
    stray = parse_gfm_row("| `unclosed | second |")
    assert stray == ["`unclosed", "second"]


def test_extract_tables_outerless_gfm_and_commonmark_fence_closing() -> None:
    md = """\
```markdown
```python-not-closing
| Fake | Table |
| --- | --- |
| 1 | 2 |
```

Name | Type | Default
--- | :--- | ---:
retries | `int | None` | 3
timeout | float | 30.0
"""
    tables = extract_tables(md)
    assert len(tables) == 1
    tbl = tables[0]
    assert tbl["headers"] == ["Name", "Type", "Default"]
    assert tbl["rows"] == [
        ["retries", "`int | None`", "3"],
        ["timeout", "float", "30.0"],
    ]
    assert tbl["records"][0]["Type"] == "`int | None`"
