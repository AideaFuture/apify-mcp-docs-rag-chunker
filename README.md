# MCP Docs-to-RAG Clean Markdown & Semantic Chunker

**Zero-browser, zero-dependency** Apify Actor & MCP tool built for **Claude Code, Cursor, LangGraph, LlamaIndex, n8n, and custom AI coding agents**.

Point it at any public documentation site (`urls`, nested `sitemap.xml`, or RSS/Atom feeds) — or pass inline HTML/Markdown directly — and get back **high-fidelity, code-safe Markdown** split into **structure-aware RAG chunks** with:

- **Noise stripping** — prioritizes `<main>` / `<article>`, removes `<nav>`, `<header>`, `<footer>`, `<aside>`, `<script>`, `<style>`, `aria-hidden`, sidebars, breadcrumbs, and cookie banners.
- **Verbatim code block protection** — detects `language-*` / `lang-*` / `data-lang`, dynamically expands backtick fences when snippets contain triple backticks, keeps `<script>` examples inside `<pre>` intact, and never truncates fenced code mid-snippet (`preserveCodeBlocks: true`).
- **Structure-aware semantic chunking** — respects `maxTokens` (default `512`) and `overlapTokens` (default `64`), splits at heading/paragraph boundaries, resets overlap cleanly across headings, and repeats GFM table header rows when splitting large tables.
- **Breadcrumb context headers** — prepends `Source:` and `Section: H1 > H2 > H3` to each chunk's `text` field for higher retrieval recall.
- **Incremental vector DB sync** — emits deterministic `chunkId` and `contentHash` (SHA-256 of the normalized chunk body) plus automatic cross-page exact-hash deduplication.
- **Strict SSRF hardening** — blocks `localhost`, RFC1918/CGNAT/link-local/cloud metadata IPs, IPv4-mapped IPv6, numeric IP encodings, unsafe schemes, embedded credentials, and unsafe redirects; validates DNS resolution on live fetches.

## Pricing (Pay-Per-Event)

| Event | Price | When charged |
|---|---|---|
| `actor-start` | `$0.001` | Once per run |
| `page-processed` | `$0.01` | Once per successfully processed page producing `>= 1` extractable chunk |

**Honest billing guarantee:** network errors, timeouts, HTTP 4xx/5xx responses, SSRF-blocked URLs, and empty boilerplate pages are **never charged**.

## Quick Input Examples

### 1. Crawl a docs section via `sitemap.xml`
```json
{
  "sitemapUrls": ["https://docs.example.com/sitemap.xml"],
  "includePrefixes": ["/docs/"],
  "excludePrefixes": ["/docs/legacy/"],
  "maxPages": 40,
  "maxTokens": 512,
  "overlapTokens": 64,
  "preserveCodeBlocks": true,
  "includeBreadcrumbHeader": true,
  "deduplicateChunks": true,
  "outputMode": "chunks"
}
```

### 2. Zero-network inline HTML / Markdown (ideal for MCP tools)
```json
{
  "rawHtml": "<main><h1>Auth</h1><pre><code class=\"language-ts\">export const ok = true;</code></pre></main>",
  "baseUrl": "https://docs.example.com/auth",
  "maxTokens": 256,
  "outputMode": "chunks"
}
```

## Sample Chunk Output (`outputMode: "chunks"`)

```json
{
  "chunkId": "9a1c3f4e8b2d7012",
  "chunkIndex": 0,
  "totalChunks": 2,
  "sourceUrl": "https://example.com/docs/auth/oauth",
  "title": "OAuth 2.0 Quickstart - Example Docs",
  "headingPath": ["OAuth 2.0 Quickstart", "Token Exchange"],
  "headingBreadcrumb": "OAuth 2.0 Quickstart > Token Exchange",
  "charRange": { "start": 0, "end": 412 },
  "estimatedTokens": 118,
  "wordCount": 52,
  "hasCode": true,
  "codeLanguages": ["bash"],
  "oversizedCodeBlock": false,
  "codeSplit": false,
  "contentHash": "e3b0c442...",
  "content": "# OAuth 2.0 Quickstart\n\n...",
  "text": "Source: https://example.com/docs/auth/oauth\nSection: OAuth 2.0 Quickstart > Token Exchange\n\n# OAuth 2.0 Quickstart\n\n..."
}
```

## Use with MCP Clients (Claude Code / Cursor / LangGraph)

Connect your MCP client to Apify's MCP server (`https://mcp.apify.com`) with this Actor enabled (`AideaFuture/apify-mcp-docs-rag-chunker`). See `mcp-manifest.json` for the complete tool schema (`chunk_docs_for_rag`).

## Local Development & Verification

Requires **Node.js 20+** — zero `npm install` needed!

```bash
npm run check   # ESM syntax check
npm test        # 23 zero-dependency offline unit tests
npm run local   # Run built-in offline HTML -> RAG chunk demo
```

## License

MIT © 2026 AideaFuture
