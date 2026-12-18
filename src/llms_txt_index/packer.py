"""packer.py — Token-budgeted, citation-anchored LLM context packer with optional prompt-hygiene sanitization."""

from __future__ import annotations

import math
import re
from typing import Any

from llms_txt_index.links import _step_fence
from llms_txt_index.prompt_hygiene import sanitize_markdown
from llms_txt_index.validator import check_link_url_safety

_MIN_TRUNCATE_TOKENS = 24
_TRUNC_MARKER = "\n...[truncated]"
_FOOTER_RESERVE_TOKENS = 44
_FOOTER_RESERVE_CHARS = 160
_INLINE_ESCAPE_RE = re.compile(r"([\[\]()\\`])")


def estimate_tokens(text: str) -> int:
    """Deterministic zero-dep token estimator (~4 ASCII chars/token, ~0.75 tok/non-ASCII char)."""
    if not text:
        return 0
    ascii_len = sum(1 for ch in text if ord(ch) < 128)
    non_ascii_len = len(text) - ascii_len
    return max(1, math.ceil(ascii_len / 4.0 + non_ascii_len * 0.75))


def _close_open_fence(text: str) -> str:
    """If text ends inside an unclosed CommonMark code fence, close it cleanly."""
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        _, fence_char, fence_len = _step_fence(line, fence_char, fence_len)
    if fence_char and fence_len >= 3:
        return f"{text.rstrip()}\n{fence_char * fence_len}"
    return text


def _sanitize_meta_text(value: str, *, sanitize: bool, max_len: int = 200) -> str:
    """Strip CR/LF, optionally strip hidden Unicode/comments, and escape Markdown inline specials."""
    txt = str(value or "")
    if sanitize:
        txt, _ = sanitize_markdown(txt)
    txt = " ".join(txt.splitlines()).strip()[:max_len]
    return _INLINE_ESCAPE_RE.sub(r"\\\1", txt)


def _sanitize_meta_url(raw_url: str, *, sanitize: bool) -> str:
    url = " ".join(str(raw_url or "").splitlines()).strip()
    if not url:
        return ""
    if any(ch in url for ch in ("(", ")", "<", ">", " ", "\t")):
        return ""
    if sanitize:
        url, _ = sanitize_markdown(url)
        _, err = check_link_url_safety(url, allow_private=True)
        if err:
            return ""
    return url


def _fits_budget(candidate: str, max_tokens: int, max_chars: int) -> bool:
    if estimate_tokens(candidate) > max_tokens:
        return False
    return not (max_chars > 0 and len(candidate) > max_chars)


def _truncate_to_budget(body: str, max_tokens: int, max_chars: int) -> tuple[str, bool]:
    """Trim body at line boundary (or binary-search prefix) with fence-safe closing within exact budgets."""
    if not body:
        return "", False
    safe_full = _close_open_fence(body)
    if _fits_budget(safe_full, max_tokens, max_chars):
        return safe_full, False

    # 1. Greedy line accumulation tracking open fence state
    kept: list[str] = []
    fence_char = ""
    fence_len = 0
    for line in body.splitlines():
        _, next_fc, next_fl = _step_fence(line, fence_char, fence_len)
        trial_lines = kept + [line]
        closing = f"\n{next_fc * next_fl}" if (next_fc and next_fl >= 3) else ""
        trial = "\n".join(trial_lines).rstrip() + closing + _TRUNC_MARKER
        if not _fits_budget(trial, max_tokens, max_chars):
            break
        kept = trial_lines
        fence_char, fence_len = next_fc, next_fl

    if kept:
        closing = f"\n{fence_char * fence_len}" if (fence_char and fence_len >= 3) else ""
        return "\n".join(kept).rstrip() + closing + _TRUNC_MARKER, True

    # 2. Exact binary-search prefix fallback (handles long single lines and non-ASCII without overflow)
    lo, hi = 0, len(body)
    best = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        cand_raw = _close_open_fence(body[:mid].rstrip())
        cand = (cand_raw + _TRUNC_MARKER) if cand_raw else _TRUNC_MARKER.lstrip()
        if _fits_budget(cand, max_tokens, max_chars):
            best = cand
            lo = mid + 1
        else:
            hi = mid - 1
    return best, True


def pack_context(
    index: Any,
    *,
    query: str = "",
    source: str = "",
    section: str = "",
    max_tokens: int = 4000,
    max_chars: int = 0,
    sanitize: bool = False,
    limit: int = 20,
    match: str = "auto",
) -> dict[str, Any]:
    """Pack top matching docs/sections into a token-budgeted citation-anchored Markdown bundle."""
    tok_budget = max(100, min(int(max_tokens), 200_000))
    char_budget = max(0, min(int(max_chars), 1_000_000))
    lim = max(1, min(int(limit), 100))
    clean_query = query.strip()
    clean_section = section.strip()

    if clean_query:
        candidates = index.search(
            clean_query,
            source=source,
            limit=lim,
            match_mode=match,
            with_annotations=False,
        )
    else:
        candidates = index.list_docs(source=source, limit=lim, offset=0)

    blocks: list[str] = []
    citations: list[dict[str, Any]] = []
    docs_truncated = 0
    docs_skipped = 0
    agg_san = {"unicode_tags_removed": 0, "bidi_controls_removed": 0, "comments_redacted": 0}

    content_tok_budget = max(32, tok_budget - _FOOTER_RESERVE_TOKENS)
    content_char_budget = max(0, char_budget - _FOOTER_RESERVE_CHARS) if char_budget > 0 else 0
    used_content_tokens = 0
    used_content_chars = 0

    for idx_i, meta in enumerate(candidates):
        if (content_tok_budget - used_content_tokens) < _MIN_TRUNCATE_TOKENS or (
            char_budget > 0 and (content_char_budget - used_content_chars) < 48
        ):
            docs_skipped += len(candidates) - idx_i
            break

        path = str(meta.get("path") or "")
        if not path:
            continue
        doc = index.get_doc(
            path,
            max_chars=0,
            section=clean_section,
            with_annotation=False,
        )
        if not doc or (clean_section and doc.get("section_not_found")):
            docs_skipped += 1
            continue
        body = str(doc.get("content") or "").strip()
        if not body:
            docs_skipped += 1
            continue

        if sanitize:
            body, st = sanitize_markdown(body)
            for k in agg_san:
                agg_san[k] += int(st.get(k, 0))
            body = body.strip()
            if not body:
                docs_skipped += 1
                continue

        raw_title = str(doc.get("title") or meta.get("title") or path)
        raw_url = str(doc.get("url") or meta.get("url") or "")
        matched_sec = doc.get("matched_section")
        raw_sec_label = (
            str(matched_sec.get("title") or matched_sec.get("slug") or "")
            if isinstance(matched_sec, dict)
            else ""
        )

        safe_title = _sanitize_meta_text(raw_title, sanitize=sanitize, max_len=160)
        safe_path = _sanitize_meta_text(path, sanitize=sanitize, max_len=160)
        safe_sec = _sanitize_meta_text(raw_sec_label, sanitize=sanitize, max_len=120)
        safe_url = _sanitize_meta_url(raw_url, sanitize=sanitize)

        sec_suffix = f" ({safe_sec})" if safe_sec else ""
        head_label = f"[{safe_title}]({safe_url})" if safe_url else safe_title
        base_header = f"### {head_label}{sec_suffix} — `{safe_path}`"
        sep_chars = 2 if blocks else 0
        header_overhead_toks = estimate_tokens(f"{base_header} (~999999 tok)\n\n") + (1 if blocks else 0)
        header_overhead_chars = len(base_header) + 20 + sep_chars

        rem_tokens = content_tok_budget - used_content_tokens - header_overhead_toks
        rem_chars = (content_char_budget - used_content_chars - header_overhead_chars) if char_budget > 0 else 0

        if rem_tokens < _MIN_TRUNCATE_TOKENS or (char_budget > 0 and rem_chars < 32):
            docs_skipped += 1
            continue

        fitted, was_trunc = _truncate_to_budget(body, rem_tokens, rem_chars)
        if not fitted:
            docs_skipped += 1
            continue
        body_toks = estimate_tokens(fitted)
        block = f"{base_header} (~{body_toks} tok)\n\n{fitted}"

        cand_joined = "\n\n".join(blocks + [block])
        cand_toks = estimate_tokens(cand_joined)
        if cand_toks > content_tok_budget or (char_budget > 0 and len(cand_joined) > content_char_budget):
            docs_skipped += 1
            continue

        blocks.append(block)
        used_content_tokens = cand_toks
        used_content_chars = len(cand_joined)
        if was_trunc:
            docs_truncated += 1
        citations.append(
            {
                "path": safe_path if sanitize else path,
                "title": safe_title if sanitize else raw_title,
                "url": safe_url if sanitize else raw_url,
                "section": safe_sec or str(doc.get("section") or ""),
                "tokens": body_toks,
                "truncated": was_trunc,
            }
        )

    footer = (
        f"\n\n---\n_Packed {len(citations)} doc(s) (~{used_content_tokens}/{tok_budget} tokens"
        f", truncated={docs_truncated}, skipped={docs_skipped}, sanitized={bool(sanitize)})._"
    )
    context_md = ("\n\n".join(blocks) + footer) if blocks else footer.lstrip()
    if char_budget > 0 and len(context_md) > char_budget:
        context_md = context_md[:char_budget]
    total_tokens = estimate_tokens(context_md)
    return {
        "query": clean_query,
        "source": source or "*",
        "section": clean_section,
        "max_tokens": tok_budget,
        "max_chars": char_budget,
        "total_tokens": total_tokens,
        "total_chars": len(context_md),
        "docs_included": len(citations),
        "docs_truncated": docs_truncated,
        "docs_skipped": docs_skipped,
        "sanitized": bool(sanitize),
        "sanitized_stats": agg_san,
        "citations": citations,
        "context_markdown": context_md,
    }
