"""parser.py — Parse `llms.txt` manifests and split `llms-full.txt` documentation bundles."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

_TOC_ITEM_RE = re.compile(
    r"^\s*[-*]\s+\[([^\]]+)\]\(([^)\s]+)\)(?:\s*:\s*(.*))?\s*$"
)
_BARE_URL_RE = re.compile(r"^https?://[^\s<>]+$")
_SOURCE_META_RE = re.compile(
    r"^(?:source|url)\s*:\s*(https?://[^\s<>]+)\s*$", re.IGNORECASE
)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_TAG_LINE_RE = re.compile(r"^\s*</?[A-Za-z][^>]*>\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_VERSION_SEG_RE = re.compile(r"^(?:v\d+\.\d+[^/]*|main|master|latest|en)$")
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+?)\s*$")


@dataclass(slots=True)
class TocEntry:
    title: str
    url: str
    description: str = ""
    section: str = ""
    optional: bool = False


@dataclass(slots=True)
class ParsedDoc:
    path: str
    source: str
    url: str
    title: str
    summary: str
    content: str
    section: str = ""


def _slugify(text: str, default: str = "index") -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", text.strip().lower()).strip(".-")
    return slug or default


def url_to_rel_path(source: str, url: str, fallback_title: str = "") -> str:
    """Convert a doc URL (or title fallback) into a safe, deterministic relative `.md` path."""
    safe_source = _slugify(source, default="docs")
    parts: list[str] = []
    if url:
        parsed = urlparse(url)
        raw_parts = [p for p in parsed.path.split("/") if p and p not in (".", "..")]
        if len(raw_parts) >= 2 and raw_parts[0].lower() == "docs":
            if raw_parts[1].lower() == safe_source:
                raw_parts = raw_parts[2:]
            else:
                raw_parts = raw_parts[1:]
        while len(raw_parts) > 1 and _VERSION_SEG_RE.match(raw_parts[0]):
            raw_parts = raw_parts[1:]
        parts = [re.sub(r"[^A-Za-z0-9._-]", "_", seg) for seg in raw_parts]
        parts = [p for p in parts if p and p not in (".", "..")]
        if parsed.fragment and not parts:
            parts = [_slugify(parsed.fragment)]
    if not parts:
        parts = [_slugify(fallback_title, default="index")]
    rel = "/".join(parts)
    if not rel.endswith(".md"):
        rel += ".md"
    return f"{safe_source}/{rel}"


def extract_summary(markdown: str, max_len: int = 260) -> str:
    """Pick the first descriptive prose line outside frontmatter and fenced code blocks."""
    cleaned = _HTML_COMMENT_RE.sub("", markdown)
    lines = cleaned.splitlines()
    idx = 0
    if lines and lines[0].strip() == "---":
        idx = 1
        while idx < len(lines) and lines[idx].strip() != "---":
            idx += 1
        idx += 1

    in_fence = False
    fence_char = ""
    fence_len = 0
    for raw in lines[idx:]:
        s = raw.strip()
        fm = _FENCE_RE.match(s)
        if fm:
            tok = fm.group(1)
            if not in_fence:
                in_fence, fence_char, fence_len = True, tok[0], len(tok)
            elif tok[0] == fence_char and len(tok) >= fence_len:
                in_fence = False
            continue
        if in_fence or not s:
            continue
        if s.startswith(("#", ">", "|", "-", "*", "![", "```", "~~~")) or _TAG_LINE_RE.match(s):
            continue
        if _BARE_URL_RE.match(s) or _SOURCE_META_RE.match(s):
            continue
        if len(s) < 16:
            continue
        s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
        s = re.sub(r"\s+", " ", s).strip()
        return s[:max_len]
    return ""


def parse_llms_txt(text: str, base_url: str = "") -> tuple[str, str, list[TocEntry]]:
    """Parse an `llms.txt` manifest per llmstxt.org conventions.

    Returns `(site_title, site_summary, entries)`.
    """
    site_title = ""
    summary_parts: list[str] = []
    entries: list[TocEntry] = []
    seen_urls: set[str] = set()
    section = ""
    in_fence = False

    for raw in text.splitlines():
        s = raw.strip()
        if _FENCE_RE.match(s):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not site_title and s.startswith("# ") and not s.startswith("## "):
            site_title = s[2:].strip()
            continue
        if s.startswith("> ") and not entries and not section:
            summary_parts.append(s[2:].strip())
            continue
        if s.startswith("## "):
            section = s[3:].strip()
            continue
        m = _TOC_ITEM_RE.match(raw)
        if not m:
            continue
        title = m.group(1).strip()
        href = m.group(2).strip()
        desc = (m.group(3) or "").strip()
        resolved = urljoin(base_url, href) if base_url else href
        if resolved in seen_urls:
            continue
        seen_urls.add(resolved)
        entries.append(
            TocEntry(
                title=title,
                url=resolved,
                description=desc,
                section=section,
                optional=section.lower() == "optional",
            )
        )
    return site_title, " ".join(summary_parts).strip(), entries


def _disambiguate_path(rel_path: str, seen_paths: set[str]) -> str:
    if rel_path not in seen_paths:
        seen_paths.add(rel_path)
        return rel_path
    stem = rel_path.removesuffix(".md")
    suffix = 2
    while f"{stem}_{suffix}.md" in seen_paths:
        suffix += 1
    candidate = f"{stem}_{suffix}.md"
    seen_paths.add(candidate)
    return candidate


def _extract_url_marker(lines: list[str], idx: int) -> tuple[str, int] | None:
    """Check lines immediately following a heading for a bare URL or `Source: <url>` line."""
    n = len(lines)
    for offset in (1, 2):
        j = idx + offset
        if j >= n:
            break
        nxt = lines[j].strip()
        if not nxt:
            continue
        if _BARE_URL_RE.match(nxt):
            return nxt, j + 1
        sm = _SOURCE_META_RE.match(nxt)
        if sm:
            return sm.group(1).strip(), j + 1
        break
    return None


def split_llms_full(
    source: str,
    text: str,
    base_url: str = "",
) -> tuple[list[ParsedDoc], list[TocEntry]]:
    """Split an `llms-full.txt` bundle into individual `ParsedDoc` pages.

    Supports:
    - Heading (`#`/`##`/`###`) + bare URL or `Source: <url>` markers (HF, Mintlify, Anthropic).
    - TOC-verified unclosed-fence recovery so broken upstream fences never swallow pages.
    - Fallback top-level `# Heading` splitting for URL-less `llms-full.txt` bundles.
    """
    _, _, toc = parse_llms_txt(text, base_url=base_url)
    toc_by_url = {e.url: e for e in toc}
    lines = text.splitlines()
    n = len(lines)

    # Marker tuple: (heading_line_idx, body_start_idx, title, url)
    markers: list[tuple[int, int, str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for i in range(n):
        line = lines[i]
        hm = _HEADING_RE.match(line)
        if hm:
            title = hm.group(2).strip()
            found = _extract_url_marker(lines, i)
            if found:
                url, body_start = found
                if url in toc_by_url:
                    # Official TOC boundary recovers cleanly from unclosed upstream fences.
                    in_fence = False
                    markers.append((i, body_start, title, url))
                    continue
                if not in_fence:
                    markers.append((i, body_start, title, url))
                    continue

        fm = _FENCE_RE.match(line)
        if fm:
            tok = fm.group(1)
            if not in_fence:
                in_fence, fence_char, fence_len = True, tok[0], len(tok)
            elif tok[0] == fence_char and len(tok) >= fence_len:
                in_fence = False

    # Fallback: URL-less bundles separated by top-level `# Heading` outside fences.
    # Skip fallback when the document is a pure `llms.txt` TOC manifest (`toc` present, 0 URL pages).
    if not markers and not toc:
        in_fence = False
        fence_char = ""
        fence_len = 0
        for i, line in enumerate(lines):
            fm = _FENCE_RE.match(line)
            if fm:
                tok = fm.group(1)
                if not in_fence:
                    in_fence, fence_char, fence_len = True, tok[0], len(tok)
                elif tok[0] == fence_char and len(tok) >= fence_len:
                    in_fence = False
                continue
            if not in_fence and line.startswith("# ") and not line.startswith("## "):
                title = line[2:].strip()
                if title:
                    slug = _slugify(title)
                    synth_url = f"{base_url.rstrip('/')}#{slug}" if base_url else ""
                    markers.append((i, i + 1, title, synth_url))

    docs: list[ParsedDoc] = []
    seen_paths: set[str] = set()
    for idx, (_start_i, body_start, title, url) in enumerate(markers):
        end_i = markers[idx + 1][0] if idx + 1 < len(markers) else n
        body = "\n".join(lines[body_start:end_i]).strip()
        if not body:
            continue
        rel_path = _disambiguate_path(url_to_rel_path(source, url, fallback_title=title), seen_paths)
        toc_entry = toc_by_url.get(url)
        summary = extract_summary(body) or (toc_entry.description if toc_entry else "")
        section = toc_entry.section if toc_entry else ""
        docs.append(
            ParsedDoc(
                path=rel_path,
                source=_slugify(source, default="docs"),
                url=url,
                title=title or rel_path.rsplit("/", 1)[-1][:-3],
                summary=summary[:260],
                content=body,
                section=section,
            )
        )
    return docs, toc
