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
- **Built-in read-only MCP server:** `llms-txt-index serve` speaks JSON-RPC 2.0 over stdio (both newline-delimited JSON and `Content-Length` framing) with `?mode=ro` SQLite isolation — exposing `search_docs`, `read_doc` (paginated), `list_sources`, `list_docs`, plus MCP `resources/list` and `resources/read`.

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

# Paginated full-document read (token-budget friendly)
llms-txt-index read transformers/perf_infer_gpu_one.md --offset 0 --max-chars 4000

# Incremental re-sync using stored ETags (304 Not Modified when unchanged)
llms-txt-index sync

# Start the read-only stdio MCP server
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
| `search_docs(query, source?, limit?)` | Weighted FTS5 BM25 search (`title`, `summary`, `section`, `content`, `source`) with snippets and automatic `AND -> OR` fallback |
| `read_doc(path_or_url, offset?, max_chars?)` | Paginated full Markdown reader (`truncated` + `total_chars` metadata) |
| `list_sources()` | Lists all indexed sources, origins, sync modes, and doc counts |
| `list_docs(source?, limit?, offset?)` | Lists indexed document paths and titles |

## License

MIT
