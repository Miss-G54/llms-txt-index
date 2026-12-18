"""generator.py — Zero-dependency spec-compliant llms.txt & llms-full.txt generator.

Walks a local Markdown documentation directory safely (rejecting symlink escapes and build
artifacts), extracts H1 titles and first-paragraph summaries, groups sections per llmstxt.org,
and emits deterministic `llms.txt` + optional `llms-full.txt` with token estimates.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".github",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        "site-packages",
    }
)
DEFAULT_OPTIONAL_DIRS: frozenset[str] = frozenset(
    {"archive", "archives", "legacy", "changelog", "changelogs", "deprecated", "old"}
)
_H1_RE = re.compile(r"^\s*#\s+(.+?)\s*#*\s*$")
_FRONTMATTER_RE = re.compile(r"^---\s*\n[\s\S]*?\n---\s*(?:\n|$)")
_FENCE_RE = re.compile(r"^\s*(?:`{3,}|~{3,})")


def _strip_frontmatter(text: str) -> str:
    return _FRONTMATTER_RE.sub("", text, count=1)


def _extract_title_and_summary(md_text: str, fallback_stem: str) -> tuple[str, str]:
    body = _strip_frontmatter(md_text or "")
    lines = body.splitlines()
    title = ""
    summary_parts: list[str] = []
    in_fence = False
    seen_content = False

    for raw in lines:
        s = raw.strip()
        if _FENCE_RE.match(s):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not title:
            m = _H1_RE.match(s)
            if m:
                title = m.group(1).strip()
                continue
        if not s:
            if summary_parts:
                break
            continue
        if s.startswith(("#", "![", "<!--", "|", "---", "***")):
            if summary_parts:
                break
            continue
        cleaned = s.lstrip("> ").strip()
        if cleaned:
            seen_content = True
            summary_parts.append(cleaned)
            if sum(len(p) for p in summary_parts) >= 160:
                break

    if not title:
        title = fallback_stem.replace("-", " ").replace("_", " ").strip().title() or "Document"
    summary = re.sub(r"\s+", " ", " ".join(summary_parts)).strip() if seen_content else ""
    if len(summary) > 180:
        summary = summary[:177].rstrip() + "..."
    return title, summary


def _section_label(rel_path: Path, optional_dirs: frozenset[str]) -> tuple[str, bool]:
    parts = rel_path.parts
    if len(parts) <= 1:
        return "Docs", False
    top = parts[0]
    if top.lower() in optional_dirs:
        return "Optional", True
    label = top.replace("-", " ").replace("_", " ").strip().title()
    return label or "Docs", False


def _format_target_url(rel_posix: str, base_url: str) -> str:
    if not base_url:
        return rel_posix
    return f"{base_url.rstrip('/')}/{rel_posix.lstrip('/')}"


def generate_llms_txt(
    root_dir: Path,
    *,
    title: str = "",
    summary: str = "",
    base_url: str = "",
    max_files: int = 500,
    exclude_dirs: frozenset[str] = DEFAULT_EXCLUDE_DIRS,
    optional_dirs: frozenset[str] = DEFAULT_OPTIONAL_DIRS,
    include_full: bool = False,
) -> dict[str, Any]:
    """Generate spec-compliant `llms.txt` (and optionally `llms-full.txt`) from `root_dir`."""
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise ValueError(f"Directory not found: {root_dir}")

    lim = max(1, min(max_files, 5000))
    entries: list[dict[str, Any]] = []
    skipped_symlinks = 0

    for cur_dir, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs and not d.startswith("."))
        for fname in sorted(filenames):
            low = fname.lower()
            if not low.endswith((".md", ".mdx")) or low in ("llms.txt", "llms-full.txt"):
                continue
            fpath = Path(cur_dir) / fname
            try:
                resolved = fpath.resolve()
                resolved.relative_to(root)
            except (OSError, ValueError):
                skipped_symlinks += 1
                continue
            if not resolved.is_file():
                continue
            try:
                content = resolved.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel_path = resolved.relative_to(root)
            rel_posix = rel_path.as_posix()
            doc_title, doc_summary = _extract_title_and_summary(content, resolved.stem)
            section, is_optional = _section_label(rel_path, optional_dirs)
            entries.append(
                {
                    "path": rel_posix,
                    "url": _format_target_url(rel_posix, base_url),
                    "title": doc_title,
                    "summary": doc_summary,
                    "section": section,
                    "optional": is_optional,
                    "chars": len(content),
                    "content": content if include_full else "",
                }
            )
            if len(entries) >= lim:
                break
        if len(entries) >= lim:
            break

    project_title = title.strip() or root.name.replace("-", " ").replace("_", " ").strip() or "Documentation"
    project_summary = summary.strip() or f"Documentation index for {project_title} ({len(entries)} Markdown files)."

    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in entries:
        grouped.setdefault(item["section"], []).append(item)

    section_order = sorted(k for k in grouped if k not in ("Docs", "Optional"))
    if "Docs" in grouped:
        section_order.insert(0, "Docs")
    if "Optional" in grouped:
        section_order.append("Optional")

    out_lines: list[str] = [f"# {project_title}", "", f"> {project_summary}", ""]
    for sec in section_order:
        out_lines.append(f"## {sec}")
        for item in grouped[sec]:
            desc = f": {item['summary']}" if item["summary"] else ""
            out_lines.append(f"- [{item['title']}]({item['url']}){desc}")
        out_lines.append("")
    llms_txt = "\n".join(out_lines).rstrip() + "\n"

    llms_full_txt = ""
    if include_full:
        full_blocks: list[str] = [f"# {project_title}", "", f"> {project_summary}", ""]
        for sec in section_order:
            for item in grouped[sec]:
                full_blocks.append(f"---\nSource: {item['url']}\n---\n\n{item['content'].strip()}\n")
        llms_full_txt = "\n".join(full_blocks).rstrip() + "\n"

    total_chars = sum(item["chars"] for item in entries)
    return {
        "root": str(root),
        "title": project_title,
        "file_count": len(entries),
        "section_count": len(section_order),
        "skipped_symlinks": skipped_symlinks,
        "total_source_chars": total_chars,
        "estimated_full_tokens": total_chars // 4,
        "llms_txt_chars": len(llms_txt),
        "llms_txt": llms_txt,
        "llms_full_txt": llms_full_txt,
        "entries": [{k: v for k, v in item.items() if k != "content"} for item in entries],
    }
