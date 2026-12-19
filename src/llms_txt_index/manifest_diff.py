"""manifest_diff.py — Compare two llms.txt manifests for link drift and prompt-injection regressions."""

from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import urljoin

from llms_txt_index.links import _step_fence
from llms_txt_index.validator import (
    _BULLET_PREFIX_RE,
    _HEADING_LINE_RE,
    parse_manifest_bullet,
    validate_manifest,
)

_SECURITY_RULE_IDS = frozenset(
    {
        "LTI-VAL-004",
        "LTI-VAL-006",
        "LTI-INJ-001",
        "LTI-INJ-002",
        "LTI-INJ-003",
        "LTI-INJ-004",
        "LTI-INJ-005",
        "LTI-INJ-006",
        "LTI-INJ-007",
        "LTI-INJ-008",
    }
)


def _safe_urljoin(base_url: str, href: str) -> str:
    if not base_url:
        return href
    try:
        return urljoin(base_url, href)
    except ValueError:
        return href


def _extract_manifest_snapshot(text: str, *, base_url: str = "") -> dict[str, Any]:
    title = ""
    summary_lines: list[str] = []
    in_summary = False
    section = ""
    seen_h2 = False
    links: dict[str, dict[str, Any]] = {}
    link_occurrences: dict[str, list[dict[str, Any]]] = {}
    fence_char = ""
    fence_len = 0

    for line_no, raw in enumerate(text.splitlines(), start=1):
        in_fence, fence_char, fence_len = _step_fence(raw, fence_char, fence_len)
        if in_fence:
            continue
        stripped = raw.strip()
        if not stripped:
            if in_summary:
                in_summary = False
            continue
        m_head = _HEADING_LINE_RE.match(stripped)
        if m_head:
            in_summary = False
            level = len(m_head.group(1))
            htxt = m_head.group(2).strip()
            if level == 1 and not title:
                title = htxt
            elif level == 2:
                seen_h2 = True
                section = htxt
            continue
        if stripped.startswith(">") and not seen_h2 and (not summary_lines or in_summary):
            part = stripped.lstrip(">").strip()
            if part:
                summary_lines.append(part)
                in_summary = True
            continue
        in_summary = False
        if _BULLET_PREFIX_RE.match(raw):
            parsed = parse_manifest_bullet(raw)
            if parsed:
                item_title, href, desc = parsed
                resolved = _safe_urljoin(base_url, href)
                entry = {
                    "url": resolved,
                    "raw_url": href,
                    "title": item_title,
                    "description": desc,
                    "section": section,
                    "line": line_no,
                }
                link_occurrences.setdefault(resolved, []).append(entry)
                if resolved not in links:
                    links[resolved] = entry
    return {
        "title": title,
        "summary": " ".join(summary_lines),
        "links": links,
        "occurrences": link_occurrences,
    }


def _collect_security_report(
    text: str,
    *,
    label: str,
    base_url: str = "",
    allow_private: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    report = validate_manifest(
        text,
        path=label,
        base_url=base_url,
        strict=False,
        allow_private=allow_private,
        include_hygiene=True,
    )
    sec = [f for f in report["findings"] if f.get("rule_id") in _SECURITY_RULE_IDS]
    return sec, list(report.get("unchecked_assumptions") or [])


def _finding_sig(item: dict[str, Any]) -> tuple[str, str, str, str]:
    """Line-number-independent signature including severity, URL, and message to stop swaps."""
    msg = " ".join(str(item.get("message") or "").split())
    return (
        str(item.get("rule_id") or ""),
        str(item.get("severity") or ""),
        str(item.get("url") or ""),
        msg,
    )


def diff_manifests(
    old_text: str,
    new_text: str,
    *,
    old_label: str = "old",
    new_label: str = "new",
    base_url: str = "",
    allow_private: bool = False,
) -> dict[str, Any]:
    """Compute structural link diff and line-shift-insensitive security regressions between two llms.txt files."""
    old_snap = _extract_manifest_snapshot(old_text, base_url=base_url)
    new_snap = _extract_manifest_snapshot(new_text, base_url=base_url)

    old_links: dict[str, dict[str, Any]] = old_snap["links"]
    new_links: dict[str, dict[str, Any]] = new_snap["links"]
    old_occ: dict[str, list[dict[str, Any]]] = old_snap["occurrences"]
    new_occ: dict[str, list[dict[str, Any]]] = new_snap["occurrences"]

    added = [new_links[u] for u in sorted(new_links.keys() - old_links.keys())]
    removed = [old_links[u] for u in sorted(old_links.keys() - new_links.keys())]
    changed: list[dict[str, Any]] = []
    for u in sorted(old_links.keys() & new_links.keys()):
        o, n = old_links[u], new_links[u]
        diffs: dict[str, Any] = {}
        for fld in ("title", "section", "description"):
            if o[fld] != n[fld]:
                diffs[fld] = {"old": o[fld], "new": n[fld]}
        o_cnt, n_cnt = len(old_occ.get(u, [])), len(new_occ.get(u, []))
        if o_cnt != n_cnt:
            diffs["occurrences"] = {"old": o_cnt, "new": n_cnt}
        elif n_cnt > 1:
            o_sig = [(e["title"], e["section"], e["description"]) for e in old_occ[u]]
            n_sig = [(e["title"], e["section"], e["description"]) for e in new_occ[u]]
            if o_sig != n_sig and not diffs:
                diffs["duplicate_entries"] = {"old": o_sig, "new": n_sig}
        if diffs:
            changed.append({"url": u, "old_line": o["line"], "new_line": n["line"], "changes": diffs})

    old_sec, _ = _collect_security_report(
        old_text, label=old_label, base_url=base_url, allow_private=allow_private
    )
    new_sec, new_axioms = _collect_security_report(
        new_text, label=new_label, base_url=base_url, allow_private=allow_private
    )

    old_counts = Counter(_finding_sig(f) for f in old_sec)
    seen_new: Counter[tuple[str, str, str, str]] = Counter()
    new_regressions: list[dict[str, Any]] = []
    for item in new_sec:
        sig = _finding_sig(item)
        seen_new[sig] += 1
        if seen_new[sig] > old_counts[sig]:
            new_regressions.append(item)

    title_changed = (
        {"old": old_snap["title"], "new": new_snap["title"]}
        if old_snap["title"] != new_snap["title"]
        else None
    )
    summary_changed = (
        {"old": old_snap["summary"], "new": new_snap["summary"]}
        if old_snap["summary"] != new_snap["summary"]
        else None
    )

    return {
        "old_label": old_label,
        "new_label": new_label,
        "title_changed": title_changed,
        "summary_changed": summary_changed,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added_links": added,
        "removed_links": removed,
        "changed_links": changed,
        "old_security_count": len(old_sec),
        "new_security_count": len(new_sec),
        "has_regressions": bool(new_regressions),
        "new_regressions": new_regressions,
        "axiom_count": len(new_axioms),
        "unchecked_assumptions": new_axioms,
    }
