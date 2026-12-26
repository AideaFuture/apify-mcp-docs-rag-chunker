/**
 * Multi-source documentation URL & raw-content discovery.
 * Supports: direct `urls[]`, XML `sitemap.xml` (including nested `<sitemapindex>`),
 * RSS 2.0 & Atom feeds, `rawDocuments[]`, `rawHtml`, `rawMarkdown`, and prefix/domain filters.
 */

import { normalizeAndValidateUrl, safeFetchText } from "./ssrf-guard.mjs";

export function decodeXmlEntities(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

function extractTagTexts(xml, tagName) {
  const re = new RegExp(`<(?:[\\w-]+:)?${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[\\w-]+:)?${tagName}>`, "gi");
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    const val = decodeXmlEntities(m[1]).trim();
    if (val) out.push(val);
  }
  return out;
}

export function parseSitemapXml(xmlText) {
  const xml = String(xmlText || "");
  const isIndex = /<(?:[\w-]+:)?sitemapindex(?:\s|>)/i.test(xml);
  const childSitemaps = [];
  const pageUrls = [];

  if (isIndex) {
    const sitemapBlocks = xml.match(/<(?:[\w-]+:)?sitemap(?:\s[^>]*)?>[\s\S]*?<\/(?:[\w-]+:)?sitemap>/gi) || [];
    for (const block of sitemapBlocks) {
      const locs = extractTagTexts(block, "loc");
      if (locs[0]) childSitemaps.push(locs[0]);
    }
  } else {
    const urlBlocks = xml.match(/<(?:[\w-]+:)?url(?:\s[^>]*)?>[\s\S]*?<\/(?:[\w-]+:)?url>/gi) || [];
    for (const block of urlBlocks) {
      const locs = extractTagTexts(block, "loc");
      if (locs[0]) pageUrls.push(locs[0]);
    }
    // Fallback if a minimal sitemap lacks <url> wrappers or uses bare <loc>.
    if (urlBlocks.length === 0) {
      pageUrls.push(...extractTagTexts(xml, "loc"));
    }
  }

  return { isIndex, childSitemaps, pageUrls };
}

function parseAttributes(attrString) {
  const attrs = {};
  const re = /([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let m;
  while ((m = re.exec(attrString || "")) !== null) {
    attrs[m[1].toLowerCase()] = decodeXmlEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}

export function parseFeedXml(xmlText, baseUrl = "") {
  const xml = String(xmlText || "");
  const links = [];

  // RSS 2.0 <item> blocks
  const items = xml.match(/<(?:[\w-]+:)?item(?:\s[^>]*)?>[\s\S]*?<\/(?:[\w-]+:)?item>/gi) || [];
  for (const item of items) {
    const orig = extractTagTexts(item, "origLink")[0];
    const direct = extractTagTexts(item, "link")[0];
    const raw = orig || direct;
    if (raw) {
      try {
        links.push(baseUrl ? new URL(raw, baseUrl).toString() : raw);
      } catch {
        // Skip invalid link entries.
      }
    }
  }

  // Atom <entry> blocks
  const entries = xml.match(/<(?:[\w-]+:)?entry(?:\s[^>]*)?>[\s\S]*?<\/(?:[\w-]+:)?entry>/gi) || [];
  for (const entry of entries) {
    const linkTags = entry.match(/<(?:[\w-]+:)?link\b[^>]*\/?>/gi) || [];
    let chosen = "";
    for (const tag of linkTags) {
      const attrs = parseAttributes(tag.slice(tag.indexOf(" ")));
      if (!attrs.href) continue;
      const rel = (attrs.rel || "alternate").toLowerCase();
      if (rel === "alternate") {
        chosen = attrs.href;
        break;
      }
      if (!chosen && rel !== "self" && rel !== "edit") {
        chosen = attrs.href;
      }
    }
    if (chosen) {
      try {
        links.push(baseUrl ? new URL(chosen, baseUrl).toString() : chosen);
      } catch {
        // Skip invalid link entries.
      }
    }
  }

  return links;
}

export function matchesUrlFilters(urlStr, filters = {}) {
  const { includePrefixes = [], excludePrefixes = [], allowedDomains = [] } = filters;
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }

  if (allowedDomains.length > 0) {
    const host = parsed.hostname.toLowerCase();
    const ok = allowedDomains.some((d) => {
      const norm = String(d || "").trim().toLowerCase().replace(/^\.+/, "");
      return norm && (host === norm || host.endsWith(`.${norm}`));
    });
    if (!ok) return false;
  }

  const matchesPrefix = (prefixRaw) => {
    const prefix = String(prefixRaw || "").trim();
    if (!prefix) return false;
    if (prefix.startsWith("/")) {
      return (parsed.pathname + parsed.search).startsWith(prefix);
    }
    return urlStr.startsWith(prefix);
  };

  if (excludePrefixes.length > 0 && excludePrefixes.some(matchesPrefix)) {
    return false;
  }
  if (includePrefixes.length > 0 && !includePrefixes.some(matchesPrefix)) {
    return false;
  }
  return true;
}

function asStringArray(val) {
  if (Array.isArray(val)) return val.map((v) => String(v || "").trim()).filter(Boolean);
  if (typeof val === "string" && val.trim()) return [val.trim()];
  return [];
}

export async function discoverSources(rawInput = {}, options = {}) {
  const maxPages = Math.max(1, Math.min(200, Number(rawInput.maxPages) || 50));
  const maxSitemapDepth = Math.max(1, Math.min(4, Number(rawInput.maxSitemapDepth) || 2));
  const maxSitemapsFetched = Math.max(1, Math.min(20, Number(rawInput.maxSitemapsFetched) || 10));
  const stripTrackingParams = rawInput.stripTrackingParams !== false;

  const filters = {
    includePrefixes: asStringArray(rawInput.includePrefixes),
    excludePrefixes: asStringArray(rawInput.excludePrefixes),
    allowedDomains: asStringArray(rawInput.allowedDomains),
  };

  const warnings = [];
  const rawDocuments = [];
  const discoveredUrls = [];
  const seenUrls = new Set();

  const tryAddUrl = (candidate, applyFilters = true) => {
    if (discoveredUrls.length + rawDocuments.length >= maxPages) return false;
    let normalized;
    try {
      normalized = normalizeAndValidateUrl(candidate, { stripTrackingParams });
    } catch (err) {
      warnings.push(`Skipped invalid/blocked URL '${candidate}': ${err.message}`);
      return false;
    }
    if (seenUrls.has(normalized)) return false;
    if (applyFilters && !matchesUrlFilters(normalized, filters)) return false;
    seenUrls.add(normalized);
    discoveredUrls.push(normalized);
    return true;
  };

  // 1. Raw inline documents (zero-network MCP use cases).
  if (Array.isArray(rawInput.rawDocuments)) {
    rawInput.rawDocuments.forEach((doc, idx) => {
      if (rawDocuments.length >= maxPages) return;
      if (!doc || typeof doc !== "object") return;
      const content = String(doc.html ?? doc.markdown ?? doc.body ?? doc.content ?? "");
      if (!content.trim()) return;
      const format = doc.format
        ? String(doc.format).toLowerCase()
        : doc.markdown !== undefined
          ? "markdown"
          : "html";
      rawDocuments.push({
        sourceType: "raw",
        url: String(doc.url || `inline://document-${idx + 1}`),
        title: doc.title ? String(doc.title) : "",
        format: format === "markdown" || format === "md" ? "markdown" : "html",
        body: content,
      });
    });
  }
  if (typeof rawInput.rawHtml === "string" && rawInput.rawHtml.trim() && rawDocuments.length < maxPages) {
    rawDocuments.push({
      sourceType: "raw",
      url: String(rawInput.baseUrl || "inline://raw-html"),
      title: rawInput.title ? String(rawInput.title) : "",
      format: "html",
      body: rawInput.rawHtml,
    });
  }
  if (typeof rawInput.rawMarkdown === "string" && rawInput.rawMarkdown.trim() && rawDocuments.length < maxPages) {
    rawDocuments.push({
      sourceType: "raw",
      url: String(rawInput.baseUrl || "inline://raw-markdown"),
      title: rawInput.title ? String(rawInput.title) : "",
      format: "markdown",
      body: rawInput.rawMarkdown,
    });
  }

  // 2. Explicit page URLs (always validated for SSRF; apply prefix/domain filters if configured).
  for (const u of asStringArray(rawInput.urls)) {
    tryAddUrl(u, true);
  }

  const fetchOpts = {
    fetchImpl: options.fetchImpl,
    dnsResolver: options.dnsResolver,
    timeoutMs: options.timeoutMs,
    maxResponseBytes: options.maxResponseBytes,
    stripTrackingParams,
    accept: "application/xml,text/xml,application/rss+xml,application/atom+xml;q=0.9,*/*;q=0.5",
  };

  // 3. XML sitemaps (supports nested <sitemapindex>).
  const visitedSitemaps = new Set();
  const queue = asStringArray(rawInput.sitemapUrls).map((url) => ({ url, depth: 0 }));
  while (queue.length > 0 && visitedSitemaps.size < maxSitemapsFetched && discoveredUrls.length + rawDocuments.length < maxPages) {
    const { url, depth } = queue.shift();
    let safeSitemapUrl;
    try {
      safeSitemapUrl = normalizeAndValidateUrl(url, { stripTrackingParams });
    } catch (err) {
      warnings.push(`Blocked sitemap URL '${url}': ${err.message}`);
      continue;
    }
    if (visitedSitemaps.has(safeSitemapUrl)) continue;
    visitedSitemaps.add(safeSitemapUrl);

    let fetched;
    try {
      fetched = await safeFetchText(safeSitemapUrl, fetchOpts);
    } catch (err) {
      warnings.push(`Failed to fetch sitemap '${safeSitemapUrl}': ${err.message}`);
      continue;
    }

    const parsed = parseSitemapXml(fetched.body);
    if (parsed.isIndex) {
      if (depth < maxSitemapDepth) {
        for (const child of parsed.childSitemaps) {
          if (!visitedSitemaps.has(child)) {
            queue.push({ url: child, depth: depth + 1 });
          }
        }
      } else {
        warnings.push(`Sitemap nesting depth limit (${maxSitemapDepth}) reached at '${safeSitemapUrl}'`);
      }
    } else {
      for (const pageUrl of parsed.pageUrls) {
        tryAddUrl(pageUrl, true);
        if (discoveredUrls.length + rawDocuments.length >= maxPages) break;
      }
    }
  }

  // 4. RSS 2.0 / Atom feeds.
  for (const feedUrl of asStringArray(rawInput.feedUrls)) {
    if (discoveredUrls.length + rawDocuments.length >= maxPages) break;
    let safeFeedUrl;
    try {
      safeFeedUrl = normalizeAndValidateUrl(feedUrl, { stripTrackingParams });
    } catch (err) {
      warnings.push(`Blocked feed URL '${feedUrl}': ${err.message}`);
      continue;
    }

    let fetched;
    try {
      fetched = await safeFetchText(safeFeedUrl, fetchOpts);
    } catch (err) {
      warnings.push(`Failed to fetch feed '${safeFeedUrl}': ${err.message}`);
      continue;
    }

    const links = parseFeedXml(fetched.body, fetched.url);
    for (const link of links) {
      tryAddUrl(link, true);
      if (discoveredUrls.length + rawDocuments.length >= maxPages) break;
    }
  }

  return { rawDocuments, urls: discoveredUrls, warnings };
}
