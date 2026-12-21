"""readiness.py — Google Cloud & Markdown-for-Agents (`Accept: text/markdown` + `llms.txt`) site probe."""

from __future__ import annotations

import urllib.error
from typing import Any
from urllib.parse import urlparse

from llms_txt_index.http_client import (
    DEFAULT_HTML_ACCEPT,
    DEFAULT_MARKDOWN_ACCEPT,
    FetchResult,
    FetchSecurityError,
    fetch_url,
    has_vary_accept,
    is_markdown_content_type,
    looks_like_html,
)
from llms_txt_index.validator import validate_manifest


def estimate_tokens(text: str) -> int:
    """Deterministic ~4-chars-per-token estimator matching `packer.py` / `generator.py`."""
    return max(1, (len(text) + 3) // 4) if text else 0


def measure_markdown_savings(html_text: str, markdown_text: str) -> dict[str, Any]:
    """Compare HTML vs negotiated Markdown payload byte & token efficiency."""
    html_bytes = len(html_text.encode("utf-8"))
    md_bytes = len(markdown_text.encode("utf-8"))
    html_tokens = estimate_tokens(html_text)
    md_tokens = estimate_tokens(markdown_text)

    byte_savings = ((html_bytes - md_bytes) / html_bytes * 100.0) if html_bytes > 0 else 0.0
    token_savings = ((html_tokens - md_tokens) / html_tokens * 100.0) if html_tokens > 0 else 0.0
    ratio = (html_bytes / md_bytes) if md_bytes > 0 else 0.0

    return {
        "html_bytes": html_bytes,
        "markdown_bytes": md_bytes,
        "byte_savings_pct": round(byte_savings, 2),
        "estimated_html_tokens": html_tokens,
        "estimated_markdown_tokens": md_tokens,
        "token_savings_pct": round(token_savings, 2),
        "compression_ratio": round(ratio, 2),
    }


def _manifest_candidates(target_url: str, filename: str) -> list[str]:
    """Return ordered unique candidate URLs for `llms.txt` or `llms-full.txt`."""
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    clean = target_url.rstrip("/")
    cands: list[str] = []
    if clean.endswith(f"/{filename}"):
        cands.append(clean)
    else:
        path = parsed.path or ""
        if path and not path.endswith("/"):
            # If pointing to a nested doc section like /docs/guide, try /docs/<file> then /<file>.
            parent = path.rsplit("/", 1)[0]
            if parent and parent != "/":
                cands.append(f"{origin}{parent}/{filename}")
        elif path and path != "/":
            cands.append(f"{origin}{path.rstrip('/')}/{filename}")
        cands.append(f"{origin}/{filename}")
    seen: set[str] = set()
    uniq: list[str] = []
    for u in cands:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq


def _probe_manifest_file(
    candidates: list[str],
    *,
    proxies: list[str] | None,
    timeout: int,
    allow_private: bool,
) -> tuple[FetchResult | None, str, bool, str]:
    """Fetch first non-HTML manifest from candidates; returns `(res, url, html_soft_404, error)`."""
    last_err = ""
    saw_soft_404 = False
    tried_url = candidates[0] if candidates else ""
    for url in candidates:
        tried_url = url
        try:
            res = fetch_url(
                url,
                proxies=proxies,
                timeout=timeout,
                max_tries=2,
                accept=DEFAULT_MARKDOWN_ACCEPT,
                allow_private=allow_private,
            )
        except FetchSecurityError:
            raise
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            continue
        except (OSError, ValueError) as exc:
            last_err = str(exc)
            continue

        if looks_like_html(res.text, res.content_type):
            saw_soft_404 = True
            last_err = "HTML soft-404 returned instead of Markdown"
            continue
        if res.text.strip():
            return res, res.url, False, ""
        last_err = "Empty response body"
    return None, tried_url, saw_soft_404, last_err


def _score_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def probe_site_readiness(
    url: str,
    *,
    proxies: list[str] | None = None,
    timeout: int = 20,
    allow_private: bool = False,
    compare_html: bool = True,
    strict_manifest: bool = False,
) -> dict[str, Any]:
    """Probe a site for Google Cloud / Cloudflare AI-crawler readiness (`Accept: text/markdown` + `llms.txt`)."""
    parsed = urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""

    # 1. Probe target URL with `Accept: text/markdown`
    neg: dict[str, Any] = {
        "url": url,
        "final_url": url,
        "status": 0,
        "content_type": "",
        "is_markdown": False,
        "looks_like_html": False,
        "vary": "",
        "vary_accept": False,
        "x_markdown_tokens": None,
        "content_signal": "",
        "markdown_bytes": 0,
        "estimated_tokens": 0,
        "same_payload_as_html": None,
        "savings": None,
        "error": "",
    }
    md_res: FetchResult | None = None
    try:
        md_res = fetch_url(
            url,
            proxies=proxies,
            timeout=timeout,
            max_tries=2,
            accept=DEFAULT_MARKDOWN_ACCEPT,
            allow_private=allow_private,
        )
        is_html = looks_like_html(md_res.text, md_res.content_type)
        is_md = is_markdown_content_type(md_res.content_type) and not is_html
        neg.update(
            {
                "final_url": md_res.url,
                "status": md_res.status,
                "content_type": md_res.content_type,
                "is_markdown": is_md,
                "looks_like_html": is_html,
                "vary": md_res.vary,
                "vary_accept": has_vary_accept(md_res.vary),
                "x_markdown_tokens": md_res.x_markdown_tokens,
                "content_signal": md_res.content_signal,
                "markdown_bytes": len(md_res.text.encode("utf-8")),
                "estimated_tokens": estimate_tokens(md_res.text),
            }
        )
    except FetchSecurityError:
        raise
    except (OSError, ValueError, urllib.error.URLError) as exc:
        neg["error"] = str(exc)

    if compare_html and md_res is not None:
        try:
            html_res = fetch_url(
                url,
                proxies=proxies,
                timeout=timeout,
                max_tries=2,
                accept=DEFAULT_HTML_ACCEPT,
                allow_private=allow_private,
            )
            neg["same_payload_as_html"] = html_res.text == md_res.text
            if neg["is_markdown"]:
                neg["savings"] = measure_markdown_savings(html_res.text, md_res.text)
        except FetchSecurityError:
            raise
        except (OSError, ValueError, urllib.error.URLError):
            pass

    # 2. Discover & validate `/llms.txt`
    llms_res, llms_url, llms_soft_404, llms_err = _probe_manifest_file(
        _manifest_candidates(url, "llms.txt"),
        proxies=proxies,
        timeout=timeout,
        allow_private=allow_private,
    )
    llms_info: dict[str, Any] = {
        "present": False,
        "url": llms_url,
        "html_soft_404": llms_soft_404,
        "valid": False,
        "links": 0,
        "markdown_links": 0,
        "sections": 0,
        "error_count": 0,
        "warning_count": 0,
        "hygiene_findings": 0,
        "error": llms_err,
    }
    manifest_axioms: list[dict[str, str]] = []
    if llms_res is not None:
        val = validate_manifest(
            llms_res.text,
            path=llms_url,
            base_url=origin,
            strict=strict_manifest,
            allow_private=allow_private,
            include_hygiene=True,
        )
        hygiene_count = sum(1 for f in val["findings"] if str(f.get("rule_id", "")).startswith("LTI-INJ-"))
        s = val["summary"]
        llms_info.update(
            {
                "present": True,
                "valid": bool(val["valid"]),
                "links": s["links"],
                "markdown_links": s.get("markdown_links", 0),
                "sections": s["sections"],
                "error_count": s["error_count"],
                "warning_count": s["warning_count"],
                "hygiene_findings": hygiene_count,
                "error": "",
            }
        )
        manifest_axioms = list(val.get("unchecked_assumptions") or [])

    # 3. Discover `/llms-full.txt`
    full_res, full_url, full_soft_404, full_err = _probe_manifest_file(
        _manifest_candidates(url, "llms-full.txt"),
        proxies=proxies,
        timeout=timeout,
        allow_private=allow_private,
    )
    full_info: dict[str, Any] = {
        "present": full_res is not None,
        "url": full_url,
        "html_soft_404": full_soft_404,
        "bytes": len(full_res.text.encode("utf-8")) if full_res is not None else 0,
        "estimated_tokens": estimate_tokens(full_res.text) if full_res is not None else 0,
        "error": "" if full_res is not None else full_err,
    }

    # 4. Compute deterministic AI-Readiness score & concrete recommendations
    checks = {
        "llms_txt_present": bool(llms_info["present"]),
        "llms_txt_valid": bool(llms_info["present"] and llms_info["valid"]),
        "llms_txt_hygiene_clean": bool(llms_info["present"] and llms_info["hygiene_findings"] == 0),
        "llms_full_present": bool(full_info["present"]),
        "markdown_negotiated": bool(neg["is_markdown"]),
        "vary_accept": bool(neg["is_markdown"] and neg["vary_accept"]),
        "agent_signals": bool(
            neg["x_markdown_tokens"] is not None
            or bool(neg["content_signal"])
            or llms_info["markdown_links"] > 0
        ),
    }
    weights = {
        "llms_txt_present": 25,
        "llms_txt_valid": 15,
        "llms_txt_hygiene_clean": 10,
        "llms_full_present": 10,
        "markdown_negotiated": 25,
        "vary_accept": 10,
        "agent_signals": 5,
    }
    score = sum(w for key, w in weights.items() if checks[key])

    recs: list[str] = []
    if not checks["llms_txt_present"]:
        if llms_soft_404:
            recs.append(
                f"Serve a real Markdown `/llms.txt` at {llms_url} (currently returning an HTML soft-404 shell)."
            )
        else:
            recs.append(f"Publish an llmstxt.org-compliant `/llms.txt` index at {llms_url}.")
    else:
        if not checks["llms_txt_valid"]:
            recs.append(
                f"Fix {llms_info['error_count']} error(s) and {llms_info['warning_count']} warning(s) in {llms_url} (`llms-txt-index validate`)."
            )
        if not checks["llms_txt_hygiene_clean"]:
            recs.append(
                f"Remove {llms_info['hygiene_findings']} prompt-injection / hygiene finding(s) detected in {llms_url}."
            )
    if not checks["llms_full_present"]:
        recs.append("Publish `/llms-full.txt` so agents can ingest full documentation in a single request.")
    if not checks["markdown_negotiated"]:
        recs.append(
            "Support `Accept: text/markdown` content negotiation returning `Content-Type: text/markdown; charset=utf-8`."
        )
    elif not checks["vary_accept"]:
        recs.append(
            "Add `Vary: Accept` header on negotiated Markdown responses so CDNs isolate human HTML and AI Markdown caches."
        )
    if not checks["agent_signals"]:
        recs.append(
            "Expose `x-markdown-tokens` / `Content-Signal` headers or link `.md` endpoints directly in `llms.txt`."
        )

    axioms = list(manifest_axioms)
    if not compare_html:
        axioms.append(
            {
                "axiom_id": "AXIOM-LTI-NO-HTML-BASELINE",
                "scope": "readiness_probe",
                "summary": "Skipped `Accept: text/html` baseline fetch; byte/token savings ratio was not measured.",
                "remediation": "Re-run `probe` without `--no-compare-html` to compute HTML-vs-Markdown savings.",
            }
        )
    if allow_private and not any(a.get("axiom_id") == "AXIOM-LTI-PRIVATE-ALLOWED" for a in axioms):
        axioms.append(
            {
                "axiom_id": "AXIOM-LTI-PRIVATE-ALLOWED",
                "scope": "ssrf_policy",
                "summary": "Private, loopback, and RFC1918 targets were explicitly permitted during probe.",
                "remediation": "Omit `--allow-private` when probing untrusted external domains.",
            }
        )

    return {
        "url": url,
        "score": score,
        "grade": _score_grade(score),
        "checks": checks,
        "negotiation": neg,
        "llms_txt": llms_info,
        "llms_full_txt": full_info,
        "recommendations": recs,
        "axiom_count": len(axioms),
        "unchecked_assumptions": axioms,
    }


__all__ = ["estimate_tokens", "measure_markdown_savings", "probe_site_readiness"]
