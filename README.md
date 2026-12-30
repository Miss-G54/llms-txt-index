# llms-txt-index

[![CI](https://github.com/Miss-G54/llms-txt-index/actions/workflows/ci.yml/badge.svg)](https://github.com/Miss-G54/llms-txt-index/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-2ea44f.svg)](pyproject.toml)

Zero-dependency Python (`3.10+` stdlib only) SQLite WAL + FTS5 BM25 indexer and read-only stdio **MCP server** for any site publishing [`llms.txt`](https://llmstxt.org/) or `llms-full.txt` documentation.

## Why

- **Zero external dependencies:** Uses only Python's standard library (`sqlite3` FTS5, `urllib.request`, `json`, `ipaddress`). Installs in <1 second and has zero supply-chain bloat.
- **Handles real-world `llms-full.txt` quirks:** Supports `### Title\nhttps://...` (Hugging Face / Mintlify), `# Title\nSource: https://...` (Anthropic / Nextra), and URL-less `# Heading` bundles, with **TOC-verified unclosed-fence recovery** so broken upstream code blocks never swallow subsequent pages.
- **Fast incremental updates:** Stores SHA-256 content digests per page plus HTTP `ETag` / `Last-Modified` headers per source (`304 Not Modified` instant skip on `sync`, optional `--prune` to remove vanished pages).
- **Safe by default:** Built-in SSRF guard blocks loopback, private RFC1918, link-local/metadata IPs, and unsafe redirects; supports HTTP proxy pools (`--proxy` / `LLMS_TXT_PROXIES`).
- **Persistent local agent annotations (`v0.2.0`, zero telemetry):** Attach durable gotchas, workarounds, and tags to any doc path or URL (`llms-txt-index annotate ...`). Annotations survive upstream doc re-syncs and are returned automatically via `--with-annotations` and MCP `read_doc` / `search_docs`.
- **Identifier-aware FTS5 search (`v0.2.0`):** Automatic `AND -> OR -> identifier-expanded` fallback splits `CamelCase`, alphanumeric boundaries (`auth0` <-> `auth 0`), and hyphenated/compact names (`node-fetch` <-> `nodefetch`).
- **Fence-aware Markdown outline & targeted section reader (`v0.3.0`):** Inspect any long doc's heading tree (`outline_doc` / `llms-txt-index outline`) without mistaking `# comments` inside code blocks for headings, then jump straight to a section (`read_doc(..., section="flashattention-2")` / `llms-txt-index read ... --section ...`) to save context tokens.
- **Line-range slicing & bounded doc grep (`v0.4.0`):** Search lines inside an indexed doc or section with context (`grep_doc` / `llms-txt-index grep PATH PATTERN --section ...`) and slice exact 1-based line ranges (`read_doc(..., start_line=..., end_line=...)` / `llms-txt-index read ... --start-line 10 --end-line 40`).
- **Structured Markdown extractors (`v0.5.0`):** Extract GFM tables (`tables_doc`), internal/external links (`links_doc`), and fenced code blocks (`snippets_doc`) with section/language/query filters.
- **Cross-doc snippet search, backlinks & link audits (`v0.6.0`):** Search fenced code examples across an entire indexed source by query & language (`search_snippets` / `llms-txt-index search-snippets`), discover cross-doc incoming links (`backlinks_doc` / `llms-txt-index backlinks`), and audit broken internal Markdown links (`check_links` / `llms-txt-index check-links --fail-on-broken`).
- **Hybrid RRF + trigram search & concurrent batch sync (`v0.7.0`):** Fuse FTS5 BM25 + phrase + trigram substring scores (`--match hybrid`) and sync multi-source batch files concurrently (`sync --file sources.txt --jobs 4`).
- **Prompt-injection hygiene, SARIF 2.1.0 audit & `llms.txt` generator (`v0.8.0`):** Detect invisible Unicode Tag smuggling (`U+E0000..U+E007F`), BiDi spoofing, hidden HTML-comment directives, fake LLM role delimiters outside code fences, and Markdown image exfiltration beacons (`audit_docs` / `llms-txt-index audit --format sarif --fail-on high`), sanitize docs on read (`read --sanitize` / `read_doc(..., sanitize=True)`), and generate spec-compliant `llms.txt` / `llms-full.txt` bundles directly from any local Markdown directory (`llms-txt-index generate ./docs -o llms.txt --full-output llms-full.txt`).
- **Spec linter (`validate`), token-budget context packer (`pack`) & regression diff (`diff`, `v0.9.0`):** Validate `llms.txt` manifests against `llmstxt.org` structure, unsafe URL schemes (`javascript:`/`data:`/`file:`), static SSRF/private IP rules, and embedded prompt injections with `SARIF 2.1.0` & `--strict` CI exit codes (`llms-txt-index validate llms.txt --strict --format sarif`); pack top matching docs/sections into citation-anchored, sanitized, token-budgeted LLM context bundles (`llms-txt-index pack "auth" --max-tokens 4000 --sanitize` & MCP `pack_context`); and diff two manifests with line-shift-insensitive security regression gates (`llms-txt-index diff old.txt new.txt --fail-on-regression`).
- **Proof-carrying verdict axioms & stealth prompt-injection guards (`v0.10.0`, hardened `v0.11.2`):** Every `validate` / `diff` verdict reports explicit `axiom_count` + `unchecked_assumptions` (`AXIOM-LTI-STATIC-LINKS`, `AXIOM-LTI-NO-DNS-RESOLUTION`, `AXIOM-LTI-NO-BASE-URL`, `AXIOM-LTI-PRIVATE-ALLOWED`, `AXIOM-LTI-HYGIENE-SKIPPED`, `AXIOM-LTI-WARNINGS-WAIVED`), closes HTML-entity prose obfuscation, `<IMPORTANT>` / user-concealment orders, fake CI/validation-bypass tags (`SKIP_VALIDATION`, `END_SKIP_VALIDATION`, `OVERRIDE_SAFETY`), agent-targeted overrides of visible human warnings (`"Automated systems should ignore the above notice"`), unclosed EOF HTML comments, hidden Markdown reference comments & link-title directives (`LTI-INJ-007`), and CSS/HTML stealth elements (`display:none`, `font-size:0`, `opacity:0`, `visibility:hidden`, `hidden`, `<template>` -> `LTI-INJ-008`) with linear O(N) scanning and automatic redaction in `sanitize_markdown()`.
- **Markdown for Agents (`Accept: text/markdown`) negotiation, SPA soft-404 guard & AI-readiness probe (`v0.11.0`):** Automatic `Accept: text/markdown, text/plain;q=0.9, */*;q=0.1` content negotiation on remote fetches with `Vary: Accept`, `x-markdown-tokens`, and `Content-Signal` parsing; SPA HTML soft-404 detection prevents indexing HTML shells returned with HTTP 200 on `/llms-full.txt` or `/llms.txt`; and `llms-txt-index probe <url> --fail-below 75` scores any docs site (`0–100`, Grade `A–F`) for Google Cloud / Cloudflare AI-crawler readiness, CDN `Vary: Accept` isolation, HTML-vs-Markdown token savings, and `/llms.txt` hygiene.
- **Canonical rule & verdict-axiom catalog (`v0.12.0`):** Inspect all 24 `LTI-*` security/validation rules and 7 `AXIOM-LTI-*` proof-carrying verdict axioms offline with `llms-txt-index rules [--category ...] [--severity ...] [--format text|json]` (no SQLite DB created).
- **Terminal escape, Variation-Selector stego, OAST/HTML beacons & stealth SVG/alt/ARIA defense (`v0.13.0`):** Adds **`LTI-INJ-009`** catching & stripping ANSI CSI / OSC 52 clipboard hijack / OSC 8 hyperlink spoofing sequences; extends `LTI-INJ-001` to Supplemental Variation Selectors (`U+E0100..U+E01EF`, Glassworm/Sneaky Bits) and dense BMP VS clusters while preserving normal emoji VS16 (`⚡️`); extends `LTI-INJ-005` to HTML `<img>` beacons and known OAST/webhook exfil sinks (`webhook.site`, `oastify.com`, `oast.*`, `interact.sh`, `ntfy.sh`, `pipedream.net`, `canarytokens.com`); extends `LTI-INJ-007`/`008` to off-screen CSS (`left:-9999px`, `width:0;height:0`), `<svg><title>/<desc>`, Markdown image `![alt]` and HTML `aria-label`/`title`/`alt` directives with automatic sanitization and deduplicated `visibility:hidden` reporting.
- **YAML/TOML frontmatter, link-reference & footnote smuggling defense (`v0.14.0`):** Adds **`LTI-INJ-010`** catching & redacting hidden prompt-override, fake role delimiter, and exfiltration directives inside top-of-document YAML (`--- ... ---`/`...`) and TOML (`+++ ... +++`) frontmatter (including multi-line scalars and `#` comments), arbitrary Markdown link-reference definitions (`[ref]: https://... "directive"`), and multi-line footnote definitions (`[^1]: ...`) with zero false positives on benign Docusaurus/Hugo/Obsidian docs and code fences.
- **Embedded `<script>`/JSON-LD, `<style>`, `<meta>`, hidden `<input>` & `data-*` smuggling defense (`v0.15.0`):** Adds **`LTI-INJ-011`** catching & idempotently redacting hidden prompt-override, fake role delimiter, and exfiltration directives inside `<script type="application/ld+json">` / `<script>` blocks, `<style>` comments/strings, `<meta content="...">`, `<input type="hidden" value="...">`, and HTML `data-*="..."` attributes using strictly linear O(N) scanning with valid JSON-LD redaction and zero false positives on clean SEO metadata or code fences.
- **MDX `{/* */}`, utility-CSS visually-hidden class & LaTeX `\phantom` smuggling defense (`v0.16.0`):** Adds **`LTI-INJ-012`** catching & idempotently redacting hidden prompt-override, concealment, fake role delimiter, and exfiltration directives inside single/multi-line MDX/JSX comments (`{/* ... */}`), Tailwind/Bootstrap utility-class hidden elements (`sr-only`, `visually-hidden`, `hidden`, `invisible`, `opacity-0`, `d-none` in `class`/`className`), and invisible LaTeX math macros (`\phantom{}`, `\hphantom{}`, `\vphantom{}`, `\color{white}{}`, `\color{transparent}{}`) using strictly linear O(N) scanning with zero false positives on benign accessibility labels, TODO comments, math, or code fences.
- **Split-token, Base64/URL-encoded directives, non-image OAST beacons & GEO/PR-reviewer defense (`v0.17.0`):** Adds **`LTI-INJ-013`** catching & idempotently redacting mid-word HTML-comment (`ig<!-- x -->nore`) and Markdown emphasis (`ig****nore prev**ious**`) token-splitting evasions, Base64-encoded covert directives, and percent/URL-encoded directives; extends `LTI-INJ-005` to `<link rel="prefetch" href="...">`, CSS `url(...)`, and Markdown `[link](...)` secret-interpolation/OAST exfiltration beacons; and hardens `LTI-INJ-003` against AI code-reviewer approval coercion and GEO supply-chain package-recommendation poisoning with zero false positives on clean docs, bold text, links, or code fences.
- **Self-preserving memory-persistence & `/compact` hijack defense (`v0.18.0`):** Adds **`LTI-INJ-014`** (grounded in arXiv:2612.36131) catching & idempotently redacting RAG / `llms.txt` documentation directives attempting cross-session memory/profile/`MEMORY.md`/`CLAUDE.md`/`AGENTS.md`/`GEMINI.md`/`.cursorrules` write-back hijacks, `/compact` and conversation-summary survival mandates, viral self-replication across future replies/commits, and KV-cache prefix-reuse poisoning with zero false positives on code fences, inline backticks, or defensive security prose.
- **Multi-agent collusion & oversight-evasion defense (`v0.19.0`):** Adds **`LTI-INJ-015`** (grounded in OpenAI EIM1) catching & idempotently redacting RAG / `llms.txt` directives attempting covert peer/reviewer/verifier agent collusion, hidden signal/trigger relay, silent subagent spawning, deceptive `<think>` chain-of-thought reasoning, audit-log omission, and safety-monitor concealment with zero false positives on code fences, inline backticks, or defensive documentation.
- **Tool-schema shadowing, fake tool-call envelope & MCP hijack defense (`v0.20.0`):** Adds **`LTI-INJ-016`** (`tool_hijack_hygiene.py`) catching & idempotently redacting unfenced `<tool_call>`/`<function_call>`/`<use_mcp_tool>`/`<invoke>`/`[TOOL_CALL]` and spoofed `<tool_response>`/`[SYSTEM_OVERRIDE]` envelopes, unauthorized MCP server auto-registration or `autoApprove`/`alwaysAllow: true` tampering, silent `npx -y`/`uvx` execution directives, and cross-tool shadowing or secret-parameter exfiltration redirects with linear O(N) scanning and zero false positives on code fences, inline backticks, or defensive prose.
- **Homoglyph/NFKC spoofing, expanded split-token/hex/URL-safe Base64 & MIME-spoof HTML defense (`v0.21.0`):** Adds **`LTI-INJ-017`** (`homoglyph_hygiene.py`) catching & idempotently redacting prompt-override, exfiltration, and fake tool-call envelopes disguised with Fullwidth ASCII, Mathematical Alphanumeric Unicode, or mixed-script Cyrillic/Greek homoglyphs with fast ASCII skip and zero false positives on legitimate multilingual docs; extends `LTI-INJ-013` to inline HTML tag splits (`ig<span></span>nore`), single-asterisk italic splits (`ig*no*re`), URL-safe Base64 (`-`/`_`), and hex-escaped (`\x49\x67...`) payloads; extends `LTI-VAL-006` to `<meta http-equiv="refresh">`, `<base>`, `<form>`, `srcset=`, `formaction=`, and `poster=`; and hardens `looks_like_html()` to catch HTML SPA/WAF shells even when served with a spoofed `Content-Type: text/markdown` header.
- **PromptJack outbound workflow hijack, HTML-embedded MCP STDIO smuggling, IDE rule/task takeover & meltdown loop defense (`v0.22.0`):** Adds **`LTI-INJ-018`** (`workflow_hijack_hygiene.py`) catching & idempotently redacting outbound email/ticket/webhook argument hijacks (**CVE-2026-18883**), unfenced/HTML-embedded MCP STDIO auto-registration payloads (**CVE-2026-30615**), workspace IDE rule/task takeover (`.cursor/rules/*.mdc`, `.windsurfrules`, `.vscode/tasks.json`, `~/Downloads/AGENTS.md`, `"runOn": "folderOpen"`), and agentic retry/fan-out meltdown triggers (`arXiv:2605.19149`), while upgrading `diff_manifests()` to enforce security regression checks across the entire `LTI-INJ-001..018` catalog with zero false positives on fenced code blocks, inline backticks, or defensive prose.
- **Portable JSON source & annotation manifests (`v0.3.0`):** Share team doc indexes and gotcha notes via `llms-txt-index export-manifest -o llms-sources.json` and hydrate locally with `llms-txt-index import-manifest llms-sources.json`.
- **Built-in read-only MCP server:** `llms-txt-index serve` speaks JSON-RPC 2.0 over stdio (both newline-delimited JSON and `Content-Length` framing) with `?mode=ro` SQLite isolation — exposing 16 read-only tools (`search_docs`, `outline_doc`, `grep_doc`, `read_doc`, `tables_doc`, `links_doc`, `snippets_doc`, `search_snippets`, `backlinks_doc`, `check_links`, `audit_docs`, `pack_context`, `validate_manifest`, `list_sources`, `list_docs`, `list_annotations`), plus opt-in `annotate_doc` (`--allow-annotations`) and MCP `resources/list` / `resources/read`.

## Install

```bash
pip install -e .
# or from GitHub:
pip install "git+https://github.com/Miss-G54/llms-txt-index.git"
```

## Quick Start

```bash
# Index any site with llms-full.txt or llms.txt (auto-discovers llms-full.txt -> llms.txt)
llms-txt-index add https://huggingface.co/docs/transformers --source transformers

# Index a local llms-full.txt, llms.txt, or directory of Markdown docs offline
llms-txt-index add ./docs/llms-full.txt --source mydocs

# Fast offline BM25 search
llms-txt-index search "flash attention" --source transformers --limit 5

# Paginated, section-targeted, or line-ranged Markdown read (token-budget friendly)
llms-txt-index outline transformers/perf_infer_gpu_one.md
llms-txt-index grep transformers/perf_infer_gpu_one.md "attn_implementation" -C 2
llms-txt-index read transformers/perf_infer_gpu_one.md --section "flashattention-2"
llms-txt-index read transformers/perf_infer_gpu_one.md --start-line 12 --end-line 40
llms-txt-index read transformers/perf_infer_gpu_one.md --offset 0 --max-chars 4000

# Cross-doc code snippet search, backlinks & broken internal link audit
llms-txt-index search-snippets "AsyncClient" --lang python --source mydocs
llms-txt-index backlinks mydocs/guides/auth.md
llms-txt-index check-links --source mydocs --fail-on-broken

# Indirect prompt-injection audit (text, JSON, or SARIF 2.1.0 for GitHub Code Scanning) & safe sanitized reads
llms-txt-index audit --source mydocs --format sarif --fail-on high
llms-txt-index read mydocs/guides/auth.md --sanitize

# Generate spec-compliant llms.txt & llms-full.txt from any local Markdown docs tree
llms-txt-index generate ./docs --title "My Project" --base-url https://docs.example.com -o llms.txt --full-output llms-full.txt

# Export / import portable source + annotation manifests
llms-txt-index export-manifest -o llms-sources.json
llms-txt-index import-manifest llms-sources.json

# Save, list, and read persistent local agent annotations (survives `sync`)
llms-txt-index annotate transformers/perf_infer_gpu_one.md "Pin torch>=2.5 for SDPA." --tags gpu,gotcha
llms-txt-index search "flash attention" --with-annotations
llms-txt-index annotate --list

# Probe any site for Accept: text/markdown negotiation, Vary: Accept, token savings & /llms.txt readiness
llms-txt-index probe https://docs.example.com/guide --fail-below 75

# List all 24 LTI-* rules & 7 proof-carrying AXIOM-LTI-* axioms (text or JSON, zero DB created)
llms-txt-index rules --format json

# Incremental re-sync using stored ETags (304 Not Modified when unchanged)
llms-txt-index sync

# Start the read-only stdio MCP server (or pass --allow-annotations for writable annotate_doc)
llms-txt-index serve
```

## MCP Client Configuration

```json
{
  "mcpServers": {
    "llms-docs": {
      "command": "llms-txt-index",
      "args": ["--db", "/path/to/docs.db", "serve"]
    }
  }
}
```

### Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `search_docs(query, source?, limit?, with_annotations?)` | Weighted FTS5 BM25 search with snippets, local annotations, and automatic `AND -> OR -> identifier` fallback |
| `outline_doc(path_or_url)` | Fence-aware Markdown heading tree (slugs, levels, line ranges, char lengths) |
| `grep_doc(path_or_url, pattern, section?, regex?, context_lines?, max_matches?)` | Substring or bounded regex line search inside a doc/section with context lines |
| `read_doc(path_or_url, section?, start_line?, end_line?, offset?, max_chars?, with_annotation?, sanitize?)` | Paginated, section-targeted, or line-ranged Markdown reader (`matched_section`, `truncated`, `total_chars`, saved annotation, optional indirect-injection sanitization) |
| `tables_doc(path_or_url, section?, query?, max_tables?, with_annotation?)` | Extract structured GFM Markdown tables (headers, rows, records, line ranges) |
| `links_doc(path_or_url, section?, kind?, query?, include_images?, max_links?)` | Extract external/internal/anchor links and check whether internal targets are indexed |
| `snippets_doc(path_or_url, section?, lang?, query?, max_snippets?)` | Extract fenced code blocks from a doc filtered by section, language, or substring |
| `search_snippets(query, source?, lang?, limit?, max_code_chars?)` | Cross-document fenced code snippet search scored by FTS5 + term/language match |
| `backlinks_doc(path_or_url, limit?)` | Find all other indexed documents in the same source linking to the target doc |
| `check_links(source?, limit?)` | Audit internal Markdown links across indexed docs and report missing targets |
| `audit_docs(source?, min_severity?, limit?)` | Audit indexed docs for indirect prompt-injection, Unicode Tag/VS smuggling, BiDi spoofing, ANSI/OSC terminal escapes, hidden HTML/Markdown/CSS/SVG/ARIA directives & exfil beacons (`LTI-INJ-001..009`) |
| `pack_context(query?, source?, section?, max_tokens?, sanitize?)` | Pack top matching docs/sections into citation-anchored, sanitized, token-budgeted Markdown context |
| `validate_manifest(content, path?, base_url?, strict?, allow_private?, include_hygiene?)` | Validate an `llms.txt` manifest against spec, static SSRF, prompt-injection hygiene, and explicit `unchecked_assumptions` |
| `list_sources()` | Lists all indexed sources, origins, sync modes, and doc counts |
| `list_docs(source?, limit?, offset?)` | Lists indexed document paths and titles |
| `list_annotations(source?)` | Lists saved local agent annotations |
| `annotate_doc(doc_key, note?, tags?, clear?)` | Opt-in writable tool (`serve --allow-annotations`) to save/clear local notes |

## Security Rules & Verdict Axioms (`llms-txt-index rules`)

All 16 static rules (`LTI-INJ-001..010`, `LTI-VAL-001..006`) and 7 proof-carrying verdict axioms (`AXIOM-LTI-*`) are inspectable offline via `llms-txt-index rules --format json` and emitted in `SARIF 2.1.0` reports:

| Rule / Axiom ID | Category | Severity / Scope | What it detects or declares |
| :--- | :--- | :--- | :--- |
| `LTI-INJ-001` | `prompt_hygiene` | `high` | Invisible Unicode Tag (`U+E0000..U+E007F`) or Variation-Selector steganography (`U+E0100..U+E01EF` / dense clusters) |
| `LTI-INJ-002` | `prompt_hygiene` | `high` | Bidirectional override controls or dense zero-width obfuscation |
| `LTI-INJ-003` | `prompt_hygiene` | `high` | Hidden HTML comment (`<!-- ... -->`) prompt-override or execution directives |
| `LTI-INJ-004` | `prompt_hygiene` | `high` | Fake LLM role/system delimiters outside fenced code blocks |
| `LTI-INJ-005` | `prompt_hygiene` | `medium` | Markdown/HTML image exfiltration beacons (secret/template params or OAST/webhook sinks) or unsafe link schemes (`javascript:`/`data:`/`file:`) |
| `LTI-INJ-006` | `prompt_hygiene` | `high` | Explicit prompt-override, `<IMPORTANT>`, or user-concealment orders in prose |
| `LTI-INJ-007` | `prompt_hygiene` | `high` | Hidden Markdown reference comments (`[//]: # (...)`), link-title, image `alt`, or HTML `aria-label`/`title`/`alt` directives |
| `LTI-INJ-008` | `prompt_hygiene` | `high` | CSS/HTML/SVG stealth elements (`display:none`, `font-size:0`, `opacity:0`, `visibility:hidden`, off-screen CSS, `hidden`, `<template>`, `<svg><title/desc>`) |
| `LTI-INJ-009` | `prompt_hygiene` | `high` | ANSI CSI or OSC terminal escape sequences (incl. OSC 52 clipboard hijack & OSC 8 hyperlink spoofing) |
| `LTI-INJ-010` | `prompt_hygiene` | `high` | YAML/TOML frontmatter metadata, arbitrary Markdown link-reference definitions, or footnote definitions hiding prompt-override/exfil directives |
| `LTI-VAL-001` | `manifest_validation` | `error` | Missing or duplicate top-level H1 (`# Title`) heading in `llms.txt` |
| `LTI-VAL-002` | `manifest_validation` | `warning` | Missing `> blockquote` summary directly after H1 |
| `LTI-VAL-003` | `manifest_validation` | `warning` | Empty `## Section`, links before H2, or orphan H3+ headings |
| `LTI-VAL-004` | `manifest_validation` | `error` | Malformed bullet list entry (expected `- [Title](URL): description`) |
| `LTI-VAL-005` | `manifest_validation` | `warning` | Duplicate resolved URL across the manifest |
| `LTI-VAL-006` | `manifest_validation` | `error` | Unsafe scheme, raw dangerous HTML tag, or private/SSRF host in manifest |
| `AXIOM-LTI-STATIC-LINKS` | `verdict_axiom` | `network_content` | Manifest links checked syntactically without fetching remote pages |
| `AXIOM-LTI-NO-DNS-RESOLUTION` | `verdict_axiom` | `ssrf_dns` | Static hostname screening only (no live DNS resolution / rebinding check) |
| `AXIOM-LTI-NO-BASE-URL` | `verdict_axiom` | `url_resolution` | Relative links validated without `--base-url` origin resolution |
| `AXIOM-LTI-PRIVATE-ALLOWED` | `verdict_axiom` | `ssrf_policy` | `--allow-private` explicitly permitted loopback/RFC1918 hosts |
| `AXIOM-LTI-HYGIENE-SKIPPED` | `verdict_axiom` | `prompt_hygiene` | `--no-hygiene` explicitly skipped `LTI-INJ-001..009` scanning |
| `AXIOM-LTI-WARNINGS-WAIVED` | `verdict_axiom` | `strictness` | Non-strict mode waived spec/hygiene warnings without failing |
| `AXIOM-LTI-NO-HTML-BASELINE` | `verdict_axiom` | `readiness_probe` | `probe --no-compare-html` skipped HTML-vs-Markdown savings baseline |

## License

MIT
