import test from "node:test";
import assert from "node:assert/strict";

import {
  normalizeAndValidateUrl,
  assertSafeUrlWithDns,
  isBlockedIp,
  safeFetchText,
} from "../src/ssrf-guard.mjs";
import {
  parseSitemapXml,
  parseFeedXml,
  matchesUrlFilters,
  discoverSources,
} from "../src/discovery.mjs";
import { htmlToMarkdown, normalizeMarkdown, decodeHtmlEntities } from "../src/html-to-markdown.mjs";
import { estimateTokens, chunkMarkdown } from "../src/chunker.mjs";
import { runDocsRagPipeline } from "../src/pipeline.mjs";
import { runDocsRagChunker, createApifyRestClient, CHARGE_EVENT_NAME, DEFAULT_LOCAL_INPUT } from "../src/main.mjs";

function makeResponse(body, { status = 200, headers = {} } = {}) {
  const map = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: { get: (k) => map.get(String(k).toLowerCase()) ?? null },
    text: async () => body,
    json: async () => JSON.parse(body),
  };
}

// 1. SSRF blocking of private, loopback, metadata, alternate encodings, credentials, schemes
test("SSRF guard blocks localhost, private IPs, IPv4-mapped IPv6, metadata, numeric hosts, credentials, and non-HTTP schemes", () => {
  const badUrls = [
    "http://localhost:8080/admin",
    "http://sub.localhost/docs",
    "http://127.0.0.1/secret",
    "http://10.0.0.5/internal",
    "http://172.16.4.2/internal",
    "http://192.168.1.10/router",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/cgnat",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://[::1]/loopback",
    "http://[::ffff:127.0.0.1]/mapped",
    "http://[::ffff:169.254.169.254]/mapped-meta",
    "http://[fc00::1]/ula",
    "http://[fe80::1]/link-local",
    "http://[64:ff9b::10.0.0.1]/nat64",
    "http://2130706433/",
    "http://0x7f000001/",
    "https://user:pass@docs.example.com/private",
    "file:///etc/passwd",
    "ftp://docs.example.com/file",
  ];
  for (const url of badUrls) {
    assert.throws(
      () => normalizeAndValidateUrl(url),
      (err) => err.code === "SSRF_BLOCKED",
      `Expected SSRF_BLOCKED for ${url}`,
    );
  }
  assert.equal(isBlockedIp("8.8.8.8"), false);
  assert.equal(isBlockedIp("2606:2800:220:1:248:1893:25c8:1946"), false);
});

// 2. SSRF guard rejects DNS resolving to private IP & strips fragments/utm_*
test("SSRF guard rejects hostnames resolving to private IPs and normalizes public URLs", async () => {
  const normalized = normalizeAndValidateUrl(
    "https://docs.example.com/guide?utm_source=x&version=2#install",
  );
  assert.equal(normalized, "https://docs.example.com/guide?version=2");

  await assert.rejects(
    () =>
      assertSafeUrlWithDns("https://evil.example.com/docs", {
        dnsResolver: async () => [{ address: "10.1.2.3", family: 4 }],
      }),
    (err) => err.code === "SSRF_BLOCKED",
  );

  const safe = await assertSafeUrlWithDns("https://docs.example.com/ok", {
    dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
  });
  assert.equal(safe, "https://docs.example.com/ok");
});

// 3. Safe redirect validation & response size cap
test("safeFetchText follows safe redirects, blocks redirect to private IP, and enforces maxResponseBytes", async () => {
  const fetchMock = async (url) => {
    if (url === "https://docs.example.com/old") {
      return makeResponse("", { status: 301, headers: { location: "/new" } });
    }
    if (url === "https://docs.example.com/new") {
      return makeResponse("<main><h1>Moved</h1><p>Content</p></main>", {
        headers: { "content-type": "text/html" },
      });
    }
    if (url === "https://docs.example.com/ssrf-redir") {
      return makeResponse("", { status: 302, headers: { location: "http://169.254.169.254/latest/" } });
    }
    if (url === "https://docs.example.com/huge") {
      return makeResponse("a".repeat(5000), {
        headers: { "content-type": "text/plain", "content-length": "5000" },
      });
    }
    return makeResponse("missing", { status: 404 });
  };

  const moved = await safeFetchText("https://docs.example.com/old", { fetchImpl: fetchMock });
  assert.equal(moved.url, "https://docs.example.com/new");
  assert.match(moved.body, /Moved/);

  await assert.rejects(
    () => safeFetchText("https://docs.example.com/ssrf-redir", { fetchImpl: fetchMock }),
    (err) => err.code === "SSRF_BLOCKED",
  );

  await assert.rejects(
    () => safeFetchText("https://docs.example.com/huge", { fetchImpl: fetchMock, maxResponseBytes: 2048 }),
    (err) => err.code === "RESPONSE_TOO_LARGE",
  );
});

// 4. Nested sitemapindex + urlset parsing with XML entities & CDATA
test("parseSitemapXml parses nested sitemapindex and urlset with CDATA and XML entities", () => {
  const indexXml = `<?xml version="1.0" encoding="UTF-8"?>
  <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
    <sitemap><loc><![CDATA[https://docs.example.com/sitemap-docs.xml]]></loc></sitemap>
    <sitemap><loc>https://docs.example.com/sitemap-api.xml</loc></sitemap>
  </sitemapindex>`;
  const idx = parseSitemapXml(indexXml);
  assert.equal(idx.isIndex, true);
  assert.deepEqual(idx.childSitemaps, [
    "https://docs.example.com/sitemap-docs.xml",
    "https://docs.example.com/sitemap-api.xml",
  ]);

  const urlsetXml = `<urlset>
    <url><loc>https://docs.example.com/docs/a?x=1&amp;y=2</loc></url>
    <url><loc><![CDATA[https://docs.example.com/docs/b]]></loc></url>
  </urlset>`;
  const set = parseSitemapXml(urlsetXml);
  assert.equal(set.isIndex, false);
  assert.deepEqual(set.pageUrls, [
    "https://docs.example.com/docs/a?x=1&y=2",
    "https://docs.example.com/docs/b",
  ]);
});

// 5. RSS 2.0 and Atom feed parsing
test("parseFeedXml extracts RSS 2.0 <item><link> and Atom alternate href links", () => {
  const rss = `<rss version="2.0"><channel>
    <item><title>V2</title><link>https://docs.example.com/changelog/v2</link></item>
    <item><title>V3</title><feedburner:origLink><![CDATA[https://docs.example.com/changelog/v3]]></feedburner:origLink><link>https://tracker.example.com/3</link></item>
  </channel></rss>`;
  assert.deepEqual(parseFeedXml(rss), [
    "https://docs.example.com/changelog/v2",
    "https://docs.example.com/changelog/v3",
  ]);

  const atom = `<feed xmlns="http://www.w3.org/2005/Atom">
    <entry>
      <link rel="self" href="/self"/>
      <link rel="alternate" href="/docs/release-1"/>
    </entry>
  </feed>`;
  assert.deepEqual(parseFeedXml(atom, "https://docs.example.com/feed.xml"), [
    "https://docs.example.com/docs/release-1",
  ]);
});

// 6. Discovery: sitemap cycles, prefix/domain filtering, deduplication, and maxPages
test("discoverSources handles nested sitemaps with cycles, prefix filters, allowedDomains, and maxPages", async () => {
  const fixtures = {
    "https://docs.example.com/sitemap.xml": `<sitemapindex>
      <sitemap><loc>https://docs.example.com/sitemap.xml</loc></sitemap>
      <sitemap><loc>https://docs.example.com/sitemap-child.xml</loc></sitemap>
    </sitemapindex>`,
    "https://docs.example.com/sitemap-child.xml": `<urlset>
      <url><loc>https://docs.example.com/docs/intro#top</loc></url>
      <url><loc>https://docs.example.com/docs/intro?utm_source=nav</loc></url>
      <url><loc>https://docs.example.com/docs/legacy/old</loc></url>
      <url><loc>https://other.example.org/docs/external</loc></url>
      <url><loc>http://127.0.0.1/docs/secret</loc></url>
      <url><loc>https://docs.example.com/docs/auth</loc></url>
      <url><loc>https://docs.example.com/docs/webhooks</loc></url>
    </urlset>`,
  };
  const mockFetch = async (u) => fixtures[u] ? makeResponse(fixtures[u], { headers: { "content-type": "application/xml" } }) : makeResponse("", { status: 404 });

  const discovered = await discoverSources(
    {
      sitemapUrls: ["https://docs.example.com/sitemap.xml"],
      includePrefixes: ["/docs/"],
      excludePrefixes: ["/docs/legacy/"],
      allowedDomains: ["docs.example.com"],
      maxPages: 2,
    },
    { fetchImpl: mockFetch },
  );

  assert.deepEqual(discovered.urls, [
    "https://docs.example.com/docs/intro",
    "https://docs.example.com/docs/auth",
  ]);
  assert.ok(discovered.warnings.some((w) => w.includes("127.0.0.1")));
  assert.equal(matchesUrlFilters("https://sub.docs.example.com/docs/x", { allowedDomains: ["docs.example.com"], includePrefixes: ["/docs/"] }), true);
});

// 7. Discovery: rawDocuments / rawHtml / rawMarkdown
test("discoverSources supports inline rawDocuments, rawHtml, and rawMarkdown", async () => {
  const res = await discoverSources({
    rawDocuments: [{ url: "https://example.com/a", html: "<h1>A</h1>" }],
    rawHtml: "<h1>B</h1>",
    rawMarkdown: "# C",
    baseUrl: "https://example.com/inline",
  });
  assert.equal(res.rawDocuments.length, 3);
  assert.equal(res.rawDocuments[0].format, "html");
  assert.equal(res.rawDocuments[2].format, "markdown");
});

// 8. HTML -> Markdown strips boilerplate chrome and prefers <main>
test("htmlToMarkdown extracts <main> and strips nav, header, footer, aside, script, style, aria-hidden, and cookie banners", () => {
  const html = `<!doctype html>
  <html lang="en">
  <head>
    <title>API Guide</title>
    <meta name="description" content="Official API guide"/>
    <link rel="canonical" href="/docs/api"/>
    <style>body{color:red}</style>
  </head>
  <body>
    <header><nav><a href="/">Navbar Link</a></nav></header>
    <aside class="sidebar"><a href="/other">Sidebar Link</a></aside>
    <main>
      <div class="cookie-banner">Accept cookies?</div>
      <div aria-hidden="true">Screen reader hidden noise</div>
      <h1>API Guide <a href="#api-guide">#</a></h1>
      <p>Use <a href="/docs/auth">Authentication</a> and skip <a href="javascript:alert(1)">bad link</a>.</p>
      <script>console.log("tracking")</script>
      <footer>Page footer noise</footer>
    </main>
  </body>
  </html>`;

  const conv = htmlToMarkdown(html, { baseUrl: "https://docs.example.com/docs/api" });
  assert.equal(conv.title, "API Guide");
  assert.equal(conv.description, "Official API guide");
  assert.equal(conv.language, "en");
  assert.equal(conv.canonicalUrl, "https://docs.example.com/docs/api");
  assert.match(conv.markdown, /^# API Guide$/m);
  assert.match(conv.markdown, /\[Authentication\]\(https:\/\/docs\.example\.com\/docs\/auth\)/);
  assert.doesNotMatch(conv.markdown, /Navbar Link|Sidebar Link|Accept cookies|hidden noise|tracking|Page footer noise|javascript:/);
});

// 9. HTML -> Markdown preserves code blocks verbatim including embedded <script> & triple backticks
test("htmlToMarkdown preserves fenced code language tags, embedded <script>, and expands fence length for nested backticks", () => {
  const html = `<main>
    <h2>Snippet</h2>
    <pre><code class="language-markdown">Example:\n\`\`\`js\nconst x = 1;\n\`\`\`</code></pre>
    <pre><code class="lang-html">&lt;script&gt;window.demo = true;&lt;/script&gt;</code></pre>
    <pre data-lang="python"><code>def hello():\n    return "hi &amp; bye"</code></pre>
  </main>`;

  const { markdown } = htmlToMarkdown(html);
  assert.match(markdown, /````markdown\nExample:\n```js\nconst x = 1;\n```\n````/);
  assert.match(markdown, /```html\n<script>window\.demo = true;<\/script>\n```/);
  assert.match(markdown, /```python\ndef hello\(\):\n    return "hi & bye"\n```/);
});

// 10. HTML -> Markdown table conversion & pipe escaping
test("htmlToMarkdown converts HTML tables into GFM Markdown and escapes literal pipes", () => {
  const html = `<article><table>
    <thead><tr><th>Flag</th><th>Values</th></tr></thead>
    <tbody><tr><td><code>--mode</code></td><td>fast | accurate</td></tr></tbody>
  </table></article>`;
  const { markdown } = htmlToMarkdown(html);
  assert.match(markdown, /\| Flag \| Values \|/);
  assert.match(markdown, /\| --- \| --- \|/);
  assert.match(markdown, /\| `--mode` \| fast \\\| accurate \|/);
});

// 11. HTML -> Markdown nested lists, blockquotes & entity decoding
test("htmlToMarkdown preserves nested ul/ol lists, blockquotes, and HTML entities", () => {
  const html = `<main>
    <blockquote><p>Note &mdash; read carefully &rarr; <strong>required</strong>.</p></blockquote>
    <ul>
      <li>Parent &#x2605;
        <ol>
          <li>First &amp; foremost</li>
          <li>Second</li>
        </ol>
      </li>
    </ul>
  </main>`;
  const { markdown } = htmlToMarkdown(html);
  assert.match(markdown, /^> Note — read carefully → \*\*required\*\*\./m);
  assert.match(markdown, /^- Parent ★/m);
  assert.match(markdown, /^  1\. First & foremost/m);
  assert.match(markdown, /^  2\. Second/m);
  assert.equal(decodeHtmlEntities("A &lt; B &amp; C &#65; &#x42;"), "A < B & C A B");
});

// 12. Raw Markdown normalization
test("normalizeMarkdown preserves fenced code blocks and extracts H1 title", () => {
  const raw = "# Guide Title\r\n\r\n\r\nParagraph line.   \r\n\r\n```ts\r\nconst a = 1;  \r\n\r\n\r\nconst b = 2;\r\n```\r\n";
  const norm = normalizeMarkdown(raw);
  assert.equal(norm.extractedTitle, "Guide Title");
  assert.match(norm.markdown, /# Guide Title\n\nParagraph line\.\n\n```ts\nconst a = 1;  \n\n\nconst b = 2;\n```/);
});

// 13. Token estimator across English prose, CJK, and source code
test("estimateTokens produces sensible estimates for prose, CJK, and code", () => {
  assert.equal(estimateTokens(""), 0);
  const en = estimateTokens("This is a clear English sentence for testing token estimation.");
  assert.ok(en >= 10 && en <= 25, `Unexpected English estimate: ${en}`);
  const cjk = estimateTokens("这是一个用于向量数据库检索增强生成的中文文档片段");
  assert.ok(cjk >= 20, `Unexpected CJK estimate: ${cjk}`);
  const code = estimateTokens("export async function fetchDocs(url: string): Promise<string[]> { return []; }");
  assert.ok(code >= 15 && code <= 45, `Unexpected code estimate: ${code}`);
});

// 14. Chunker respects maxTokens, overlapTokens, and exact charRange
test("chunkMarkdown splits long prose within maxTokens with trailing overlap and valid charRange", () => {
  const paras = Array.from({ length: 12 }, (_, idx) =>
    `Paragraph ${idx + 1} explains how distributed vector indexing improves semantic recall across large documentation repositories without losing context.`,
  );
  const md = `# Overview\n\n${paras.join("\n\n")}`;
  const chunks = chunkMarkdown(md, {
    sourceUrl: "https://docs.example.com/overview",
    maxTokens: 120,
    overlapTokens: 30,
    includeBreadcrumbHeader: false,
  });

  assert.ok(chunks.length >= 3, `Expected >= 3 chunks, got ${chunks.length}`);
  for (const c of chunks) {
    assert.ok(c.estimatedTokens <= 135, `Chunk ${c.chunkIndex} exceeded budget: ${c.estimatedTokens}`);
    assert.ok(c.charRange.start >= 0 && c.charRange.end > c.charRange.start);
    assert.equal(c.totalChunks, chunks.length);
  }
  // Verify paragraph overlap between chunk 0 and chunk 1.
  const overlapFound = paras.some((p) => chunks[0].content.includes(p) && chunks[1].content.includes(p));
  assert.equal(overlapFound, true, "Expected overlapping paragraph carried into next chunk");
});

// 15. Heading breadcrumb tracking & overlap reset across headings
test("chunkMarkdown maintains H1 > H2 > H3 breadcrumbs and resets overlap on heading changes", () => {
  const md = [
    "# Docs",
    "Intro paragraph about platform setup.",
    "## Auth",
    "Auth overview paragraph.",
    "### OAuth",
    "OAuth uses bearer tokens.",
    "## Billing",
    "Billing is billed per processed page.",
  ].join("\n\n");

  const chunks = chunkMarkdown(md, {
    sourceUrl: "https://docs.example.com/docs",
    maxTokens: 512,
    overlapTokens: 32,
    includeBreadcrumbHeader: true,
    overlapAcrossHeadings: false,
  });

  const oauthChunk = chunks.find((c) => c.headingBreadcrumb === "Docs > Auth > OAuth");
  const billingChunk = chunks.find((c) => c.headingBreadcrumb === "Docs > Billing");
  assert.ok(oauthChunk, "Missing Docs > Auth > OAuth chunk");
  assert.ok(billingChunk, "Missing Docs > Billing chunk");
  assert.match(oauthChunk.text, /^Source: https:\/\/docs\.example\.com\/docs\nSection: Docs > Auth > OAuth\n\n/);
  assert.doesNotMatch(billingChunk.content, /OAuth uses bearer tokens/);
});

// 16. Preserve oversized fenced code blocks verbatim
test("chunkMarkdown never truncates oversized fenced code blocks when preserveCodeBlocks=true", () => {
  const codeLines = Array.from({ length: 40 }, (_, i) => `export const value_${i} = ${i} * 2;`).join("\n");
  const md = `# SDK\n\n\`\`\`typescript\n${codeLines}\n\`\`\``;
  const chunks = chunkMarkdown(md, {
    sourceUrl: "https://docs.example.com/sdk",
    maxTokens: 90,
    preserveCodeBlocks: true,
  });

  assert.equal(chunks.length, 1);
  assert.equal(chunks[0].hasCode, true);
  assert.deepEqual(chunks[0].codeLanguages, ["typescript"]);
  assert.equal(chunks[0].oversizedCodeBlock, true);
  assert.equal(chunks[0].codeSplit, false);
  assert.ok(chunks[0].content.includes("value_0") && chunks[0].content.includes("value_39"));
});

// 17. Split oversized code block with re-fenced blocks when preserveCodeBlocks=false
test("chunkMarkdown splits oversized code cleanly with re-fenced blocks when preserveCodeBlocks=false", () => {
  const codeLines = Array.from({ length: 30 }, (_, i) => `const line_${i} = "payload_${i}";`).join("\n");
  const md = `# Code\n\n\`\`\`js\n${codeLines}\n\`\`\``;
  const chunks = chunkMarkdown(md, {
    sourceUrl: "https://docs.example.com/code",
    maxTokens: 80,
    overlapTokens: 0,
    preserveCodeBlocks: false,
  });

  assert.ok(chunks.length >= 2);
  for (const c of chunks) {
    assert.equal(c.hasCode, true);
    assert.match(c.content, /```js\n[\s\S]+\n```/);
  }
  assert.ok(chunks.some((c) => c.codeSplit === true));
});

// 18. Large GFM tables repeat header row when split
test("chunkMarkdown repeats GFM table header and separator rows across split chunks", () => {
  const rows = Array.from({ length: 20 }, (_, i) => `| \`FIELD_${i}\` | string | Description for field number ${i} |`).join("\n");
  const md = `# Schema\n\n| Field | Type | Description |\n| --- | --- | --- |\n${rows}`;
  const chunks = chunkMarkdown(md, {
    sourceUrl: "https://docs.example.com/schema",
    maxTokens: 110,
    overlapTokens: 0,
  });

  assert.ok(chunks.length >= 2);
  for (const c of chunks) {
    assert.match(c.content, /\| Field \| Type \| Description \|/);
    assert.match(c.content, /\| --- \| --- \| --- \|/);
  }
});

// 19. Deterministic SHA-256 contentHash independent of breadcrumb header setting
test("chunkMarkdown produces stable SHA-256 contentHash independent of includeBreadcrumbHeader", () => {
  const md = "# Title\n\nDeterministic content for incremental vector database sync.";
  const withHeader = chunkMarkdown(md, { sourceUrl: "https://a.example.com", includeBreadcrumbHeader: true });
  const withoutHeader = chunkMarkdown(md, { sourceUrl: "https://b.example.com", includeBreadcrumbHeader: false });
  assert.equal(withHeader[0].contentHash, withoutHeader[0].contentHash);
  assert.match(withHeader[0].contentHash, /^[0-9a-f]{64}$/);
  assert.notEqual(withHeader[0].chunkId, withoutHeader[0].chunkId);
});

// 20. Pipeline cross-page exact SHA-256 deduplication
test("runDocsRagPipeline deduplicates identical chunks across multiple pages", async () => {
  const shared = "This legal disclaimer paragraph appears verbatim on every documentation page.";
  const result = await runDocsRagPipeline({
    rawDocuments: [
      { url: "https://docs.example.com/p1", markdown: `# Page 1\n\n${shared}` },
      { url: "https://docs.example.com/p2", markdown: `# Page 1\n\n${shared}` },
    ],
    deduplicateChunks: true,
  });

  assert.equal(result.pages.length, 2);
  assert.equal(result.pages[0].chunkCount, 1);
  assert.equal(result.pages[1].chunkCount, 0);
  assert.equal(result.totalDeduplicated, 1);
});

// 21. Pipeline outputMode="pages" vs "chunks"
test("runDocsRagChunker supports both outputMode='chunks' and outputMode='pages'", async () => {
  const chunkRes = await runDocsRagChunker({ ...DEFAULT_LOCAL_INPUT, outputMode: "chunks" });
  assert.equal(chunkRes.pagesProcessed, 1);
  assert.ok(chunkRes.emittedCount >= 1);
  assert.ok(chunkRes.emittedItems[0].chunkId);
  assert.ok(chunkRes.emittedItems[0].contentHash);

  const pageRes = await runDocsRagChunker({ ...DEFAULT_LOCAL_INPUT, outputMode: "pages" });
  assert.equal(pageRes.pagesProcessed, 1);
  assert.equal(pageRes.emittedCount, 1);
  assert.ok(Array.isArray(pageRes.emittedItems[0].chunks));
  assert.match(pageRes.emittedItems[0].markdown, /```bash/);
});

// 22. Honest PPE billing: charges only successful non-empty pages & stops on charge limit
test("runDocsRagChunker never charges failed/SSRF/empty pages and halts on eventChargeLimitReached", async () => {
  const pages = {
    "https://docs.example.com/ok1": makeResponse("<main><h1>One</h1><p>Alpha content.</p></main>", { headers: { "content-type": "text/html" } }),
    "https://docs.example.com/ok2": makeResponse("<main><h1>Two</h1><p>Beta content.</p></main>", { headers: { "content-type": "text/html" } }),
    "https://docs.example.com/empty": makeResponse("<nav>Only nav</nav><footer>Bye</footer>", { headers: { "content-type": "text/html" } }),
    "https://docs.example.com/err500": makeResponse("boom", { status: 500 }),
  };
  const charges = [];
  const pushed = [];

  const summary = await runDocsRagChunker(
    {
      urls: [
        "https://docs.example.com/ok1",
        "https://docs.example.com/empty",
        "https://docs.example.com/err500",
        "http://127.0.0.1/blocked",
        "https://docs.example.com/ok2",
      ],
      concurrency: 2,
    },
    {
      fetchImpl: async (u) => pages[u] || makeResponse("nf", { status: 404 }),
      pushData: async (items) => pushed.push(...items),
      charge: async (ev) => {
        charges.push(ev);
        return { eventChargeLimitReached: charges.length === 1 };
      },
      log: { info: () => {}, warn: () => {} },
    },
  );

  assert.equal(charges.length, 1);
  assert.equal(charges[0].eventName, CHARGE_EVENT_NAME);
  assert.equal(summary.chargedCount, 1);
  assert.equal(summary.limitReached, true);
  assert.ok(summary.errors.some((e) => e.errorCode === "EMPTY_CONTENT"));
  assert.ok(summary.errors.some((e) => e.errorCode === "HTTP_ERROR"));
  assert.ok(summary.warnings.some((w) => w.includes("127.0.0.1")));
  assert.equal(pushed.length, 1);
});

// 23. Apify REST client sends Bearer auth + idempotency-key and handles 404 INPUT
test("createApifyRestClient sends auth/idempotency headers and handles 404 INPUT gracefully", async () => {
  const calls = [];
  const fakeFetch = async (url, init = {}) => {
    calls.push({ url, init });
    if (url.endsWith("/records/INPUT")) return makeResponse("", { status: 404 });
    if (url.endsWith("/charge")) {
      return makeResponse(JSON.stringify({ data: { eventChargeLimitReached: true, chargedCount: 1 } }));
    }
    return makeResponse("{}", { status: 201 });
  };

  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.com/",
      APIFY_TOKEN: "tok_test",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_1",
      APIFY_DEFAULT_DATASET_ID: "ds_1",
      APIFY_ACTOR_RUN_ID: "run_1",
    },
    fakeFetch,
  );

  assert.equal(client.isCloud, true);
  assert.equal(await client.getInput(), null);
  await client.pushData({ chunkId: "abc" });
  const chargeRes = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(chargeRes.eventChargeLimitReached, true);

  const chargeCall = calls.find((c) => c.url.endsWith("/charge"));
  assert.equal(chargeCall.init.headers.Authorization, "Bearer tok_test");
  assert.ok(chargeCall.init.headers["idempotency-key"], "Missing idempotency-key header");
});
