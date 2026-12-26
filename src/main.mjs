/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-docs-rag-chunker`.
 *
 * Talks directly to Apify REST API v2 via native Node.js `fetch`:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key`)
 *
 * Honest Pay-Per-Event billing:
 * - Charges `page-processed` ($0.01) ONCE per successfully extracted page producing >= 1 chunk.
 * - Network/timeout/HTTP/SSRF/empty-content errors are NEVER charged.
 *
 * Also supports local CLI execution via `--local` (optionally with `--input='<json>'`).
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { runDocsRagPipeline } from "./pipeline.mjs";

export const CHARGE_EVENT_NAME = "page-processed";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  rawDocuments: [
    {
      url: "https://example.com/docs/auth/oauth",
      format: "html",
      body: `<!doctype html>
<html lang="en">
<head><title>OAuth 2.0 Quickstart - Example Docs</title></head>
<body>
  <nav><a href="/">Home</a><a href="/pricing">Pricing</a></nav>
  <main>
    <h1>OAuth 2.0 Quickstart</h1>
    <p>Use OAuth 2.0 bearer tokens to authenticate API requests securely.</p>
    <h2>Token Exchange</h2>
    <p>Send a POST request to exchange your authorization code for an access token.</p>
    <pre><code class="language-bash">curl -X POST https://api.example.com/oauth/token \\
  -H "Content-Type: application/json" \\
  -d '{"code":"YOUR_AUTH_CODE","grant_type":"authorization_code"}'</code></pre>
    <table>
      <thead><tr><th>Field</th><th>Type</th><th>Description</th></tr></thead>
      <tbody>
        <tr><td>access_token</td><td>string</td><td>Short-lived bearer credential</td></tr>
        <tr><td>expires_in</td><td>integer</td><td>Lifetime in seconds</td></tr>
      </tbody>
    </table>
  </main>
  <footer>Copyright 2026 Example Inc.</footer>
</body>
</html>`,
    },
  ],
  maxTokens: 512,
  overlapTokens: 64,
  preserveCodeBlocks: true,
  includeBreadcrumbHeader: true,
  deduplicateChunks: true,
  outputMode: "chunks",
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      if (items.length === 0) return;
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset items (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false, chargedEventCount: 0 };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) throw new Error(`PPE charge failed (HTTP ${res.status})`);
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runDocsRagChunker(rawInput, deps = {}) {
  const input = rawInput || {};
  const hasSource =
    (Array.isArray(input.urls) && input.urls.length > 0) ||
    (Array.isArray(input.sitemapUrls) && input.sitemapUrls.length > 0) ||
    (Array.isArray(input.feedUrls) && input.feedUrls.length > 0) ||
    (Array.isArray(input.rawDocuments) && input.rawDocuments.length > 0) ||
    (typeof input.rawHtml === "string" && input.rawHtml.trim().length > 0) ||
    (typeof input.rawMarkdown === "string" && input.rawMarkdown.trim().length > 0);

  if (!hasSource) {
    throw new Error(
      "Provide at least one source via 'urls', 'sitemapUrls', 'feedUrls', 'rawDocuments', 'rawHtml', or 'rawMarkdown'.",
    );
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const log = deps.log || console;

  const pipeline = await runDocsRagPipeline(input, {
    fetchImpl: deps.fetchImpl,
    dnsResolver: deps.dnsResolver,
    timeoutMs: deps.timeoutMs,
    maxResponseBytes: deps.maxResponseBytes,
  });

  for (const w of pipeline.warnings) {
    log.warn?.(`[docs-rag-chunker] ${w}`);
  }
  for (const e of pipeline.errors) {
    log.warn?.(`[docs-rag-chunker] Skipped ${e.url} (${e.errorCode}): ${e.errorMessage}`);
  }

  const emittedItems = [];
  let pagesProcessed = 0;
  let chargedCount = 0;
  let limitReached = false;

  // Persist & charge sequentially per page so PPE eventChargeLimitReached halts cleanly.
  for (const page of pipeline.pages) {
    const items =
      pipeline.outputMode === "pages"
        ? [page]
        : page.chunks.map((chunk) => ({
            ...chunk,
            pageDescription: page.description,
            pageCanonicalUrl: page.canonicalUrl,
            pageLanguage: page.language,
          }));

    if (items.length > 0) {
      await pushData(items);
      emittedItems.push(...items);
    }

    pagesProcessed += 1;
    // Honest billing: only charge for pages that parsed cleanly and yielded non-empty chunks.
    const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
    chargedCount += 1;
    if (chargeRes?.eventChargeLimitReached) {
      limitReached = true;
      log.info?.(`[docs-rag-chunker] Charge limit reached after ${chargedCount} page(s); stopping.`);
      break;
    }
  }

  return {
    outputMode: pipeline.outputMode,
    pagesProcessed,
    emittedCount: emittedItems.length,
    emittedItems,
    deduplicatedCount: pipeline.totalDeduplicated,
    errors: pipeline.errors,
    warnings: pipeline.warnings,
    chargedCount,
    limitReached,
  };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runDocsRagChunker(input, {
      pushData: async (items) => console.log(JSON.stringify(items, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] pages=${summary.pagesProcessed} items=${summary.emittedCount} dedup=${summary.deduplicatedCount} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.pagesProcessed === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const summary = await runDocsRagChunker(input, {
    pushData: (items) => client.pushData(items),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] pages=${summary.pagesProcessed} items=${summary.emittedCount} dedup=${summary.deduplicatedCount} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
