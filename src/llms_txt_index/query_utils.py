"""query_utils.py — Safe FTS5 query sanitizer with identifier-aware tokenization.

Identifier splitting (CamelCase, alphanumeric boundaries like `auth0` <-> `auth 0`,
and compact hyphen/dot/slash forms like `node-fetch` <-> `nodefetch`) is adapted
from Andrew Ng's `context-hub` BM25 tokenizer (MIT), strictly zero-dependency.
"""

from __future__ import annotations

import re

_TOKEN_RE = re.compile(r"[\w.-]+")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")
_ALPHA_NUM_RE = re.compile(r"([a-zA-Z])(\d)|(\d)([a-zA-Z])")
_SPLIT_SEP_RE = re.compile(r"[-_./]+")


def expand_identifier_tokens(token: str) -> list[str]:
    """Expand an identifier into original, split, and compact lookup tokens."""
    tok = token.strip(".-")
    if not tok:
        return []
    out: list[str] = [tok]
    seen: set[str] = {tok.lower()}

    def _add(part: str) -> None:
        cleaned = part.strip(".-_")
        if not cleaned:
            return
        if len(cleaned) == 1 and not cleaned.isdigit():
            return
        low = cleaned.lower()
        if low not in seen:
            seen.add(low)
            out.append(cleaned)

    # Compact alphanumeric form (e.g. "node-fetch" -> "nodefetch").
    compact = re.sub(r"[^a-zA-Z0-9]", "", tok)
    if compact:
        _add(compact)

    # Split on separators (-, _, ., /), CamelCase, and alpha<->digit boundaries.
    for seg in _SPLIT_SEP_RE.split(tok):
        if not seg:
            continue
        _add(seg)
        camel_split = _CAMEL_RE.sub(
            lambda m: f"{m.group(1) or m.group(3)} {m.group(2) or m.group(4)}", seg
        )
        alnum_split = _ALPHA_NUM_RE.sub(
            lambda m: f"{m.group(1) or m.group(3)} {m.group(2) or m.group(4)}", camel_split
        )
        for piece in alnum_split.split():
            _add(piece)
    return out


def sanitize_fts5_query(
    query: str,
    joiner: str = " ",
    *,
    expand_identifiers: bool = False,
    max_tokens: int = 12,
) -> str:
    """Convert arbitrary user text into safe double-quoted FTS5 tokens."""
    if not query:
        return ""
    cleaned = query.replace('"', " ").replace("'", " ")
    safe: list[str] = []
    seen: set[str] = set()
    limit = max(max_tokens, 24) if expand_identifiers else max_tokens
    for raw in _TOKEN_RE.findall(cleaned):
        candidates = expand_identifier_tokens(raw) if expand_identifiers else [raw.strip(".-")]
        for tok in candidates:
            if not tok:
                continue
            low = tok.lower()
            if low in seen:
                continue
            seen.add(low)
            safe.append(f'"{tok}"')
            if len(safe) >= limit:
                return joiner.join(safe)
    return joiner.join(safe)


def build_phrase_query(query: str, *, max_tokens: int = 8) -> str:
    """Build a safe exact-phrase FTS5 query when at least 2 tokens are present."""
    if not query:
        return ""
    cleaned = query.replace('"', " ").replace("'", " ")
    toks = [t.strip(".-") for t in _TOKEN_RE.findall(cleaned) if t.strip(".-")]
    if len(toks) < 2:
        return ""
    phrase = " ".join(toks[:max_tokens])
    return f'"{phrase}"'


def build_trigram_query(query: str, *, max_tokens: int = 8) -> str:
    """Build a safe FTS5 trigram OR query using tokens of length >= 3."""
    if not query:
        return ""
    cleaned = query.replace('"', " ").replace("'", " ")
    seen: set[str] = set()
    parts: list[str] = []
    for raw in _TOKEN_RE.findall(cleaned):
        tok = raw.strip(".-")
        if len(tok) < 3:
            continue
        low = tok.lower()
        if low in seen:
            continue
        seen.add(low)
        parts.append(f'"{tok}"')
        if len(parts) >= max_tokens:
            break
    return " OR ".join(parts)
