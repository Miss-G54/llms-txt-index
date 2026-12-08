# Security Policy

## Scope

`llms-txt-index` is designed to fetch and index untrusted third-party documentation bundles safely:

- **SSRF protection by default:** `validate_url()` blocks non-`http`/`https` schemes, `localhost`, `.local`, loopback, RFC1918 private, link-local/cloud metadata (`169.254.169.254`), multicast, and reserved IP ranges, including across HTTP redirects. Use `--allow-private` only for trusted local servers.
- **Response size cap:** HTTP fetches enforce a default `64 MiB` cap to prevent memory exhaustion.
- **Path traversal prevention:** Relative export paths are normalized and verified to remain inside `--export-dir`.
- **Read-only MCP server:** `llms-txt-index serve` opens SQLite with `?mode=ro` and exposes no network-fetching or write tools to LLM prompts.

## Reporting a Vulnerability

Please report security issues privately via email to `gemas54@keemail.me` or via GitHub Security Advisories on `Miss-G54/llms-txt-index`.
