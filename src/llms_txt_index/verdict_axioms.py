"""verdict_axioms.py — Proof-carrying unchecked-assumption accounting for llms.txt validation."""

from __future__ import annotations

__all__ = ["derive_manifest_axioms"]


def _ax(axiom_id: str, scope: str, summary: str, remediation: str) -> dict[str, str]:
    return {
        "axiom_id": axiom_id,
        "scope": scope,
        "summary": summary,
        "remediation": remediation,
    }


def derive_manifest_axioms(
    *,
    links_count: int,
    relative_links: int = 0,
    base_url: str = "",
    allow_private: bool = False,
    include_hygiene: bool = True,
    strict: bool = False,
    warning_count: int = 0,
) -> list[dict[str, str]]:
    """Derive explicit unchecked assumptions for a static `llms.txt` validation verdict."""
    axioms: list[dict[str, str]] = []

    if links_count > 0:
        axioms.append(
            _ax(
                "AXIOM-LTI-STATIC-LINKS",
                "network_content",
                (
                    f"Validated {links_count} manifest link(s) syntactically only; remote HTTP "
                    "reachability, redirect chains, and linked Markdown bodies were not fetched."
                ),
                "Run `llms-txt-index sync` followed by `llms-txt-index audit` on fetched docs.",
            )
        )
        axioms.append(
            _ax(
                "AXIOM-LTI-NO-DNS-RESOLUTION",
                "ssrf_dns",
                (
                    "Screened URL hostnames statically without live DNS resolution; DNS rebinding "
                    "to private or link-local IP ranges was not tested offline."
                ),
                "Enforce live DNS/IP SSRF guards (`validate_url` + proxy egress) during fetch.",
            )
        )

    if relative_links > 0 and not base_url:
        axioms.append(
            _ax(
                "AXIOM-LTI-NO-BASE-URL",
                "url_resolution",
                (
                    f"Found {relative_links} relative link(s) without `--base-url`; origin host "
                    "and cross-origin SSRF boundaries could not be resolved."
                ),
                "Pass `--base-url https://docs.example.com` to resolve relative manifest links.",
            )
        )

    if allow_private:
        axioms.append(
            _ax(
                "AXIOM-LTI-PRIVATE-ALLOWED",
                "ssrf_policy",
                "Private, loopback, and RFC1918 host URLs were explicitly permitted.",
                "Omit `--allow-private` before publishing or ingesting untrusted manifests.",
            )
        )

    if not include_hygiene:
        axioms.append(
            _ax(
                "AXIOM-LTI-HYGIENE-SKIPPED",
                "prompt_hygiene",
                "Indirect prompt-injection scanning (`LTI-INJ-001..008`) was explicitly disabled.",
                "Re-enable hygiene scanning (omit `--no-hygiene`) before feeding docs to agents.",
            )
        )

    if not strict and warning_count > 0:
        axioms.append(
            _ax(
                "AXIOM-LTI-WARNINGS-WAIVED",
                "strictness",
                f"Non-strict mode waived {warning_count} spec/hygiene warning(s) without failing.",
                "Run with `--strict` in CI gates to fail on spec and medium-severity warnings.",
            )
        )

    return axioms
