"""validator_urls.py — CommonMark bullet parsing & static URL/SSRF safety helpers for validator."""

from __future__ import annotations

import html
import re
from urllib.parse import unquote, urljoin, urlparse

from llms_txt_index.links import (
    _REF_DEF_RE,
    _find_closing_bracket,
    _iter_line_links,
    _mask_inline_code,
    _parse_inline_dest,
)
from llms_txt_index.ssrf_guard import FetchSecurityError, _has_control_chars, validate_url

__all__ = [
    "_ALLOWED_LINK_SCHEMES",
    "_BULLET_PREFIX_RE",
    "_decode_markdown_url",
    "check_link_url_safety",
    "extract_extra_line_urls",
    "parse_manifest_bullet",
]

_ALLOWED_LINK_SCHEMES = frozenset({"http", "https"})
_BULLET_PREFIX_RE = re.compile(r"^\s*[-*+]\s+")
_AUTOLINK_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9+.\-]{1,31}:[^<>\s]+|//[^<>\s]+)>")
_HTML_ATTR_URL_RE = re.compile(
    r"""\b(?:href|src|action|formaction|poster)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.IGNORECASE,
)
_HTML_SRCSET_RE = re.compile(r"""\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)
_HTML_META_REFRESH_URL_RE = re.compile(
    r"""<\s*meta\b[^>]{0,160}\bcontent\s*=\s*["'][^"']*?\burl\s*=\s*([^"';\s>]+)""",
    re.IGNORECASE,
)
_HTML_DANGEROUS_TAG_RE = re.compile(
    r"<\s*(script|iframe|object|embed|svg|base|form)\b|<\s*(meta)\b[^>]{0,160}http-equiv\s*=\s*[\"']?refresh\b",
    re.IGNORECASE,
)
_CM_BACKSLASH_ESC_RE = re.compile(r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])")


def parse_manifest_bullet(line: str) -> tuple[str, str, str] | None:
    """Linear O(N) CommonMark bullet parser: `- [Title](URL "opt title"): description`."""
    m = _BULLET_PREFIX_RE.match(line)
    if not m:
        return None
    pos = m.end()
    if pos >= len(line) or line[pos] != "[":
        return None
    close_b = _find_closing_bracket(line, pos + 1)
    if close_b == -1:
        return None
    title = line[pos + 1 : close_b].strip()
    if not title or close_b + 1 >= len(line) or line[close_b + 1] != "(":
        return None
    parsed = _parse_inline_dest(line, close_b + 1)
    if parsed is None:
        return None
    raw_target, after = parsed
    href = raw_target.strip()
    if href.startswith("<") and href.endswith(">") and len(href) >= 2:
        href = href[1:-1].strip()
    if not href:
        return None
    rest = line[after:].strip()
    if not rest:
        return title, href, ""
    if rest.startswith(":"):
        return title, href, rest[1:].strip()
    return None


def _decode_markdown_url(raw_url: str) -> str:
    """Unwrap <...> and decode CommonMark backslash escapes + HTML entities before URL checks."""
    cleaned = raw_url.strip()
    if cleaned.startswith("<") and cleaned.endswith(">") and len(cleaned) >= 2:
        cleaned = cleaned[1:-1].strip()
    return _CM_BACKSLASH_ESC_RE.sub(r"\1", html.unescape(cleaned)).strip()


def _iter_unquote(path: str, rounds: int = 5) -> str:
    cur = path
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def check_link_url_safety(
    raw_url: str, *, base_url: str = "", allow_private: bool = False
) -> tuple[str, str | None]:
    """Validate URL scheme and static SSRF host rules (zero DNS/network calls, fail-closed)."""
    cleaned = _decode_markdown_url(raw_url)
    if not cleaned:
        return "", "Empty link target URL."
    if _has_control_chars(cleaned):
        return cleaned, "Control characters inside link URL."
    if "\\" in cleaned or "\\" in _iter_unquote(cleaned):
        return cleaned, f"Backslash escape inside link URL `{cleaned[:80]}`."

    try:
        parsed_raw = urlparse(cleaned)
    except ValueError as exc:
        return cleaned, f"Malformed link URL `{cleaned[:80]}`: {exc}"

    scheme = parsed_raw.scheme.lower()
    if scheme and scheme not in _ALLOWED_LINK_SCHEMES:
        return cleaned, f"Disallowed URL scheme `{scheme}:` (only http/https permitted)."

    try:
        resolved = urljoin(base_url, cleaned) if (not scheme and base_url) else cleaned
        parsed = urlparse(resolved)
    except ValueError as exc:
        return cleaned, f"Malformed resolved link URL `{cleaned[:80]}`: {exc}"

    eff_scheme = parsed.scheme.lower()
    if eff_scheme and eff_scheme not in _ALLOWED_LINK_SCHEMES:
        return resolved, f"Disallowed resolved URL scheme `{eff_scheme}:`."

    if not eff_scheme and (cleaned.startswith("//") or parsed.netloc):
        synthetic = (
            f"https:{cleaned}"
            if cleaned.startswith("//")
            else f"https://{parsed.netloc}{parsed.path}"
        )
        try:
            validate_url(synthetic, allow_private=allow_private, via_proxy=True)
        except (FetchSecurityError, ValueError) as exc:
            return resolved, f"Unsafe protocol-relative URL `{cleaned[:80]}`: {exc}"
        return resolved, None

    if not eff_scheme:
        decoded_path = _iter_unquote(parsed.path)
        if (
            _has_control_chars(decoded_path)
            or "\\" in decoded_path
            or ".." in decoded_path.split("/")
        ):
            return resolved, f"Suspicious relative link path `{cleaned[:80]}`."
        return resolved, None

    try:
        validate_url(resolved, allow_private=allow_private, via_proxy=True)
    except (FetchSecurityError, ValueError) as exc:
        return resolved, str(exc)
    return resolved, None


def extract_extra_line_urls(
    line: str, ref_defs: dict[str, str], *, skip_first_bullet_href: str = ""
) -> tuple[list[str], list[str]]:
    """Extract inline/ref/autolink/HTML URLs and dangerous raw HTML tags outside inline code."""
    masked = _mask_inline_code(line)
    urls: list[str] = []
    skipped_once = False

    for _is_img, _lbl, target in _iter_line_links(masked, ref_defs, orig_line=line):
        if skip_first_bullet_href and not skipped_once:
            t_clean = target.strip()
            if t_clean.startswith("<") and t_clean.endswith(">") and len(t_clean) >= 2:
                t_clean = t_clean[1:-1].strip()
            if t_clean == skip_first_bullet_href:
                skipped_once = True
                continue
        urls.append(target)

    urls.extend(m.group(1) for m in _AUTOLINK_RE.finditer(masked))
    for m_attr in _HTML_ATTR_URL_RE.finditer(masked):
        u = m_attr.group(1) or m_attr.group(2) or m_attr.group(3) or ""
        if u:
            urls.append(u)
    for m_ss in _HTML_SRCSET_RE.finditer(masked):
        raw_ss = m_ss.group(1) or m_ss.group(2) or ""
        for entry in raw_ss.split(","):
            tok = entry.strip().split()[0] if entry.strip() else ""
            if tok:
                urls.append(tok)
    for m_mr in _HTML_META_REFRESH_URL_RE.finditer(masked):
        if m_mr.group(1):
            urls.append(m_mr.group(1).strip())

    m_ref = _REF_DEF_RE.match(line)
    if m_ref:
        ref_t = (
            m_ref.group(2) if m_ref.group(2) is not None else m_ref.group(3) or ""
        ).strip()
        if ref_t:
            urls.append(ref_t)

    return urls, [(m.group(1) or m.group(2) or "").lower() for m in _HTML_DANGEROUS_TAG_RE.finditer(masked)]
