/**
 * End-to-end Docs-to-RAG pipeline:
 * 1. Discover URLs / raw documents (urls, sitemap.xml, RSS/Atom, rawHtml/rawMarkdown)
 * 2. Fetch safely with SSRF protection & bounded concurrency
 * 3. Convert HTML -> Clean Markdown (or normalize raw Markdown)
 * 4. Chunk semantically with heading breadcrumbs, code protection, overlap & SHA-256 hashes
 * 5. Deduplicate identical chunks across pages (optional, default true)
 */

import { discoverSources } from "./discovery.mjs";
import { htmlToMarkdown, normalizeMarkdown } from "./html-to-markdown.mjs";
import { chunkMarkdown, estimateTokens } from "./chunker.mjs";
import { mapWithConcurrency, safeFetchText } from "./ssrf-guard.mjs";

function looksLikeMarkdown(contentType, url, body) {
  const ct = String(contentType || "").toLowerCase();
  if (ct.includes("text/markdown") || ct.includes("text/x-markdown")) return true;
  if (/\.mdx?(?:$|\?)/i.test(String(url || ""))) return true;
  if (ct.includes("text/plain") && !/<(?:html|body|div|p|main|article|h1)\b/i.test(body)) return true;
  return false;
}

export async function processSingleDocument(source, options = {}) {
  let url = source.url;
  let title = source.title || "";
  let description = "";
  let canonicalUrl = "";
  let language = "";
  let markdown = "";

  if (source.sourceType === "raw") {
    if (source.format === "markdown") {
      const norm = normalizeMarkdown(source.body);
      markdown = norm.markdown;
      title = title || norm.extractedTitle;
    } else {
      const conv = htmlToMarkdown(source.body, {
        baseUrl: url.startsWith("http") ? url : "",
        includeImages: Boolean(options.includeImages),
      });
      markdown = conv.markdown;
      title = title || conv.title;
      description = conv.description;
      canonicalUrl = conv.canonicalUrl;
      language = conv.language;
    }
  } else {
    const fetched = await safeFetchText(source.url, {
      fetchImpl: options.fetchImpl,
      dnsResolver: options.dnsResolver,
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      stripTrackingParams: options.stripTrackingParams,
    });
    url = fetched.url;

    const ct = fetched.contentType;
    if (ct && !ct.includes("text/") && !ct.includes("application/xhtml") && !ct.includes("application/xml")) {
      const err = new Error(`Unsupported content-type '${ct}' for ${url}`);
      err.code = "UNSUPPORTED_CONTENT_TYPE";
      throw err;
    }

    if (looksLikeMarkdown(ct, url, fetched.body)) {
      const norm = normalizeMarkdown(fetched.body);
      markdown = norm.markdown;
      title = title || norm.extractedTitle;
    } else {
      const conv = htmlToMarkdown(fetched.body, {
        baseUrl: url,
        includeImages: Boolean(options.includeImages),
      });
      markdown = conv.markdown;
      title = title || conv.title;
      description = conv.description;
      canonicalUrl = conv.canonicalUrl;
      language = conv.language;
    }
  }

  const chunks = chunkMarkdown(markdown, {
    sourceUrl: url,
    title,
    maxTokens: options.maxTokens,
    overlapTokens: options.overlapTokens,
    preserveCodeBlocks: options.preserveCodeBlocks,
    includeBreadcrumbHeader: options.includeBreadcrumbHeader,
    overlapAcrossHeadings: options.overlapAcrossHeadings,
  });

  return {
    url,
    title,
    description,
    canonicalUrl,
    language,
    markdown,
    markdownTokens: estimateTokens(markdown),
    chunks,
  };
}

export function applyChunkDeduplication(doc, seenHashes, enabled) {
  if (!enabled) return { kept: doc.chunks, deduplicatedCount: 0 };
  const kept = [];
  let deduplicatedCount = 0;
  for (const chunk of doc.chunks) {
    if (seenHashes.has(chunk.contentHash)) {
      deduplicatedCount += 1;
      continue;
    }
    seenHashes.add(chunk.contentHash);
    kept.push(chunk);
  }
  return { kept, deduplicatedCount };
}

export async function runDocsRagPipeline(rawInput = {}, options = {}) {
  const discovery = await discoverSources(rawInput, {
    fetchImpl: options.fetchImpl,
    dnsResolver: options.dnsResolver,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
  });

  const sources = [
    ...discovery.rawDocuments,
    ...discovery.urls.map((url) => ({ sourceType: "remote", url })),
  ];

  const concurrency = Math.max(1, Math.min(12, Number(rawInput.concurrency) || 4));
  const deduplicateChunks = rawInput.deduplicateChunks !== false;
  const outputMode = rawInput.outputMode === "pages" ? "pages" : "chunks";

  const docOptions = {
    fetchImpl: options.fetchImpl,
    dnsResolver: options.dnsResolver,
    timeoutMs: Math.max(1000, Math.min(25_000, Number(rawInput.timeoutMs) || 10_000)),
    maxResponseBytes: options.maxResponseBytes ?? rawInput.maxResponseBytes,
    stripTrackingParams: rawInput.stripTrackingParams !== false,
    includeImages: Boolean(rawInput.includeImages),
    maxTokens: rawInput.maxTokens,
    overlapTokens: rawInput.overlapTokens,
    preserveCodeBlocks: rawInput.preserveCodeBlocks !== false,
    includeBreadcrumbHeader: rawInput.includeBreadcrumbHeader !== false,
    overlapAcrossHeadings: Boolean(rawInput.overlapAcrossHeadings),
  };

  const outcomes = await mapWithConcurrency(sources, concurrency, async (source) => {
    try {
      const doc = await processSingleDocument(source, docOptions);
      return { ok: true, doc };
    } catch (err) {
      return {
        ok: false,
        error: {
          url: source.url,
          errorCode: err?.code || "ERROR",
          errorMessage: err?.message || String(err),
        },
      };
    }
  });

  const seenHashes = new Set();
  const pages = [];
  const errors = [];
  let totalDeduplicated = 0;

  for (const out of outcomes) {
    if (!out.ok) {
      errors.push(out.error);
      continue;
    }
    const { doc } = out;
    if (doc.chunks.length === 0) {
      errors.push({
        url: doc.url,
        errorCode: "EMPTY_CONTENT",
        errorMessage: "No extractable text or chunks found after boilerplate removal.",
      });
      continue;
    }

    const { kept, deduplicatedCount } = applyChunkDeduplication(doc, seenHashes, deduplicateChunks);
    totalDeduplicated += deduplicatedCount;

    pages.push({
      url: doc.url,
      title: doc.title,
      description: doc.description,
      canonicalUrl: doc.canonicalUrl,
      language: doc.language,
      markdown: doc.markdown,
      markdownTokens: doc.markdownTokens,
      chunkCount: kept.length,
      deduplicatedCount,
      totalEstimatedTokens: kept.reduce((acc, c) => acc + c.estimatedTokens, 0),
      chunks: kept,
    });
  }

  return {
    outputMode,
    pages,
    errors,
    warnings: discovery.warnings,
    totalDeduplicated,
  };
}
