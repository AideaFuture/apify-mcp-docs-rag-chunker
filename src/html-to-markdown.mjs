/**
 * High-fidelity HTML -> Clean Markdown converter optimized for technical docs & RAG.
 * Zero external dependencies. Preserves heading hierarchy, fenced code blocks verbatim
 * (with dynamic backtick fences), GFM tables, nested lists, blockquotes, and safe links.
 */

const NAMED_ENTITIES = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ensp: " ",
  emsp: " ",
  thinsp: " ",
  ndash: "–",
  mdash: "—",
  hellip: "…",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  bull: "•",
  middot: "·",
  copy: "©",
  reg: "®",
  trade: "™",
  rarr: "→",
  larr: "←",
  uarr: "↑",
  darr: "↓",
  harr: "↔",
  times: "×",
  divide: "÷",
  plusmn: "±",
  le: "≤",
  ge: "≥",
  ne: "≠",
  laquo: "«",
  raquo: "»",
  para: "¶",
  sect: "§",
  deg: "°",
  euro: "€",
  pound: "£",
  yen: "¥",
  cent: "¢",
});

export function decodeHtmlEntities(input) {
  return String(input || "")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&([a-zA-Z]+);/g, (match, name) => NAMED_ENTITIES[name.toLowerCase()] ?? match);
}

const VOID_TAGS = new Set([
  "area", "base", "br", "col", "embed", "hr", "img", "input",
  "link", "meta", "param", "source", "track", "wbr",
]);

const ALWAYS_STRIP_TAGS = new Set([
  "script", "style", "noscript", "svg", "canvas", "iframe", "object",
  "embed", "form", "nav", "header", "footer", "aside", "template", "button",
  "select", "option", "textarea", "dialog",
]);

const NOISE_ROLES = new Set([
  "navigation", "banner", "contentinfo", "complementary", "search", "menubar", "dialog",
]);

const NOISE_CLASS_RE = /(?:^|[\s_-])(?:sidebar|sidenav|breadcrumb|breadcrumbs|cookie|consent|toc|table-of-contents|navbar|topbar|footer|header-nav|pagination|page-nav|prev-next|edit-page|skip-link|social-share|announcement|ad-banner)(?:$|[\s_-])/i;

function parseAttrs(raw) {
  const attrs = {};
  const re = /([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(raw || "")) !== null) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return attrs;
}

function findMatchingClose(html, startPos, tagName) {
  const lower = html.toLowerCase();
  const openRe = new RegExp(`<\\/?${tagName}\\b[^>]*>`, "gi");
  openRe.lastIndex = startPos;
  let depth = 1;
  let m;
  while ((m = openRe.exec(lower)) !== null) {
    const token = m[0];
    if (token.startsWith("</")) {
      depth -= 1;
      if (depth === 0) return { closeStart: m.index, closeEnd: m.index + token.length };
    } else if (!token.endsWith("/>") && !VOID_TAGS.has(tagName)) {
      depth += 1;
    }
  }
  return null;
}

function extractFirstBalancedElement(html, predicate) {
  const tagRe = /<([a-zA-Z][\w-]*)\b([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    const tag = m[1].toLowerCase();
    if (VOID_TAGS.has(tag) || m[0].endsWith("/>")) continue;
    const attrs = parseAttrs(m[2]);
    if (!predicate(tag, attrs)) continue;
    const end = findMatchingClose(html, m.index + m[0].length, tag);
    if (end) {
      return html.slice(m.index + m[0].length, end.closeStart);
    }
  }
  return null;
}

function extractMetadata(html) {
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const ogTitleMatch = html.match(/<meta\b[^>]*property=["']og:title["'][^>]*content=["']([^"']*)["'][^>]*>/i)
    || html.match(/<meta\b[^>]*content=["']([^"']*)["'][^>]*property=["']og:title["'][^>]*>/i);
  const descMatch = html.match(/<meta\b[^>]*name=["']description["'][^>]*content=["']([^"']*)["'][^>]*>/i)
    || html.match(/<meta\b[^>]*content=["']([^"']*)["'][^>]*name=["']description["'][^>]*>/i);
  const canonMatch = html.match(/<link\b[^>]*rel=["']canonical["'][^>]*href=["']([^"']*)["'][^>]*>/i)
    || html.match(/<link\b[^>]*href=["']([^"']*)["'][^>]*rel=["']canonical["'][^>]*>/i);
  const langMatch = html.match(/<html\b[^>]*\blang=["']([^"']*)["']/i);

  return {
    title: decodeHtmlEntities((titleMatch?.[1] || ogTitleMatch?.[1] || "").replace(/\s+/g, " ").trim()),
    description: decodeHtmlEntities((descMatch?.[1] || "").replace(/\s+/g, " ").trim()),
    canonicalUrl: decodeHtmlEntities((canonMatch?.[1] || "").trim()),
    language: decodeHtmlEntities((langMatch?.[1] || "").trim()),
  };
}

function stripNoiseElements(html) {
  // Remove HTML comments first.
  let out = html.replace(/<!--[\s\S]*?-->/g, "");
  let result = "";
  let i = 0;
  const tagRe = /<([a-zA-Z][\w-]*)\b([^>]*)>/g;

  while (i < out.length) {
    tagRe.lastIndex = i;
    const m = tagRe.exec(out);
    if (!m) {
      result += out.slice(i);
      break;
    }

    result += out.slice(i, m.index);
    const tag = m[1].toLowerCase();
    const rawAttrs = m[2];
    const selfClosing = m[0].endsWith("/>") || VOID_TAGS.has(tag);
    const attrs = parseAttrs(rawAttrs);

    const role = String(attrs.role || "").toLowerCase();
    const classOrId = `${attrs.class || ""} ${attrs.id || ""}`;
    const isHidden = String(attrs["aria-hidden"] || "").toLowerCase() === "true" || "hidden" in attrs;
    const isProtectedContainer = tag === "main" || tag === "article" || tag === "pre" || tag === "code" || tag === "body";
    const isNoise =
      ALWAYS_STRIP_TAGS.has(tag) ||
      (!isProtectedContainer && (NOISE_ROLES.has(role) || isHidden || NOISE_CLASS_RE.test(classOrId)));

    if (tag === "pre" && !selfClosing) {
      const close = findMatchingClose(out, m.index + m[0].length, "pre");
      if (close) {
        result += out.slice(m.index, close.closeEnd);
        i = close.closeEnd;
        continue;
      }
    }

    if (isNoise) {
      if (selfClosing) {
        i = m.index + m[0].length;
        continue;
      }
      const close = findMatchingClose(out, m.index + m[0].length, tag);
      i = close ? close.closeEnd : m.index + m[0].length;
      continue;
    }

    result += m[0];
    i = m.index + m[0].length;
  }

  return result;
}

function detectCodeLanguage(preAttrs = {}, codeAttrs = {}) {
  const candidates = [
    codeAttrs["data-lang"],
    codeAttrs["data-language"],
    preAttrs["data-lang"],
    preAttrs["data-language"],
    codeAttrs.class,
    preAttrs.class,
  ].filter(Boolean);

  for (const c of candidates) {
    const s = String(c);
    let m = s.match(/(?:^|\s)(?:language|lang)-([a-zA-Z0-9_+#.-]+)/i);
    if (m) return m[1].toLowerCase();
    m = s.match(/(?:^|\s)highlight-source-([a-zA-Z0-9_+#.-]+)/i);
    if (m) return m[1].toLowerCase();
    if (/^[a-zA-Z0-9_+#.-]+$/.test(s.trim()) && !/^(?:hljs|code|pre|highlight|notranslate)$/i.test(s.trim())) {
      return s.trim().toLowerCase();
    }
  }
  return "";
}

function buildFence(codeText) {
  const matches = codeText.match(/`+/g) || [];
  let maxLen = 2;
  for (const m of matches) {
    if (m.length > maxLen) maxLen = m.length;
  }
  return "`".repeat(Math.max(3, maxLen + 1));
}

function resolveSafeLink(href, baseUrl) {
  const raw = decodeHtmlEntities(String(href || "")).trim();
  if (!raw) return "";
  if (/^(?:javascript|vbscript|data):/i.test(raw)) return "";
  if (raw.startsWith("#")) return "";
  if (!baseUrl) return raw;
  try {
    const resolved = new URL(raw, baseUrl);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return "";
    return resolved.toString();
  } catch {
    return raw;
  }
}

function stripTagsRaw(html) {
  return decodeHtmlEntities(String(html || "").replace(/<[^>]+>/g, ""));
}

function cleanInlineWhitespace(str) {
  return str.replace(/[ \t\r\n]+/g, " ");
}

function convertTableToMarkdown(tableHtml, convertInline) {
  const rows = [];
  const trMatches = tableHtml.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) || [];
  for (const tr of trMatches) {
    const cells = [];
    const cellRe = /<(th|td)\b[^>]*>([\s\S]*?)<\/\1>/gi;
    let cm;
    while ((cm = cellRe.exec(tr)) !== null) {
      const content = cleanInlineWhitespace(convertInline(cm[2]))
        .trim()
        .replace(/\|/g, "\\|");
      cells.push(content);
    }
    if (cells.length > 0) rows.push(cells);
  }
  if (rows.length === 0) return "";
  const colCount = Math.max(...rows.map((r) => r.length));
  const pad = (r) => [...r, ...Array(colCount - r.length).fill("")];
  const header = pad(rows[0]);
  const sep = header.map(() => "---");
  const lines = [
    `| ${header.join(" | ")} |`,
    `| ${sep.join(" | ")} |`,
    ...rows.slice(1).map((r) => `| ${pad(r).join(" | ")} |`),
  ];
  return `\n\n${lines.join("\n")}\n\n`;
}

function convertLists(html, convertInline) {
  let out = "";
  let i = 0;
  const listRe = /<(ul|ol)\b[^>]*>/gi;
  while (i < html.length) {
    listRe.lastIndex = i;
    const m = listRe.exec(html);
    if (!m) {
      out += html.slice(i);
      break;
    }
    out += html.slice(i, m.index);
    const listTag = m[1].toLowerCase();
    const close = findMatchingClose(html, m.index + m[0].length, listTag);
    if (!close) {
      out += m[0];
      i = m.index + m[0].length;
      continue;
    }
    const inner = html.slice(m.index + m[0].length, close.closeStart);
    out += `\n\n${renderListItems(inner, listTag === "ol", 0, convertInline)}\n\n`;
    i = close.closeEnd;
  }
  return out;
}

function renderListItems(innerHtml, ordered, depth, convertInline) {
  const indent = "  ".repeat(depth);
  const lines = [];
  let idx = 1;
  let i = 0;
  const liRe = /<li\b[^>]*>/gi;

  while (i < innerHtml.length) {
    liRe.lastIndex = i;
    const m = liRe.exec(innerHtml);
    if (!m) break;
    const close = findMatchingClose(innerHtml, m.index + m[0].length, "li");
    if (!close) break;

    let itemBody = innerHtml.slice(m.index + m[0].length, close.closeStart);
    const nestedBlocks = [];

    // Extract nested ul/ol before rendering item text.
    let stripped = "";
    let j = 0;
    const subRe = /<(ul|ol)\b[^>]*>/gi;
    while (j < itemBody.length) {
      subRe.lastIndex = j;
      const sm = subRe.exec(itemBody);
      if (!sm) {
        stripped += itemBody.slice(j);
        break;
      }
      stripped += itemBody.slice(j, sm.index);
      const subTag = sm[1].toLowerCase();
      const subClose = findMatchingClose(itemBody, sm.index + sm[0].length, subTag);
      if (!subClose) {
        stripped += sm[0];
        j = sm.index + sm[0].length;
        continue;
      }
      const subInner = itemBody.slice(sm.index + sm[0].length, subClose.closeStart);
      nestedBlocks.push(renderListItems(subInner, subTag === "ol", depth + 1, convertInline));
      j = subClose.closeEnd;
    }

    const bullet = ordered ? `${idx}.` : "-";
    const text = cleanInlineWhitespace(convertInline(stripped)).trim();
    if (text || nestedBlocks.length > 0) {
      lines.push(`${indent}${bullet} ${text}`.trimEnd());
      for (const nb of nestedBlocks) {
        if (nb) lines.push(nb);
      }
    }
    idx += 1;
    i = close.closeEnd;
  }

  return lines.join("\n");
}

export function normalizeMarkdown(md) {
  const tokenPrefix = `__MD_FENCE_${Math.random().toString(36).slice(2, 8)}_`;
  const fences = [];
  const raw = String(md || "").replace(/\r\n?/g, "\n");

  const shielded = raw.replace(/(^|\n)(`{3,}|~{3,})([^\n]*)\n([\s\S]*?)\n\2[ \t]*(?=\n|$)/g, (_, lead, fence, info, code) => {
    const id = `${tokenPrefix}${fences.length}__`;
    fences.push(`${fence}${info}\n${code}\n${fence}`);
    return `${lead}${id}`;
  });

  let cleaned = shielded
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  cleaned = cleaned.replace(new RegExp(`${tokenPrefix}(\\d+)__`, "g"), (_, idx) => fences[Number(idx)] ?? "");

  const h1Match = cleaned.match(/^#\s+(.+)$/m);
  return {
    markdown: cleaned,
    extractedTitle: h1Match ? h1Match[1].trim() : "",
  };
}

export function htmlToMarkdown(rawHtml, options = {}) {
  const baseUrl = options.baseUrl || "";
  const fullHtml = String(rawHtml || "");
  const meta = extractMetadata(fullHtml);

  // Extract main content region when available (<main>, <article>, [role="main"], <body>).
  let bodyHtml =
    extractFirstBalancedElement(fullHtml, (tag) => tag === "main") ||
    extractFirstBalancedElement(fullHtml, (tag) => tag === "article") ||
    extractFirstBalancedElement(fullHtml, (_, attrs) => String(attrs.role || "").toLowerCase() === "main") ||
    extractFirstBalancedElement(fullHtml, (tag) => tag === "body") ||
    fullHtml;

  bodyHtml = stripNoiseElements(bodyHtml);

  // Protect fenced <pre> blocks before any tag stripping or whitespace normalization.
  const blockPlaceholders = [];
  const addBlock = (mdBlock) => {
    const key = `@@RAGBLOCK_${blockPlaceholders.length}@@`;
    blockPlaceholders.push(mdBlock);
    return `\n\n${key}\n\n`;
  };

  bodyHtml = bodyHtml.replace(/<pre\b([^>]*)>([\s\S]*?)<\/pre>/gi, (_, preAttrRaw, preInner) => {
    const preAttrs = parseAttrs(preAttrRaw);
    const codeMatch = preInner.match(/<code\b([^>]*)>([\s\S]*?)<\/code>/i);
    const codeAttrs = codeMatch ? parseAttrs(codeMatch[1]) : {};
    const rawCodeHtml = codeMatch ? codeMatch[2] : preInner;
    const lang = detectCodeLanguage(preAttrs, codeAttrs);
    const codeText = decodeHtmlEntities(
      rawCodeHtml
        .replace(/<br\s*\/?>/gi, "\n")
        .replace(/<\/(?:div|p)>/gi, "\n")
        .replace(/<[^>]+>/g, ""),
    ).replace(/\r\n?/g, "\n").replace(/\n+$/, "");
    if (!codeText.trim()) return "";
    const fence = buildFence(codeText);
    return addBlock(`${fence}${lang}\n${codeText}\n${fence}`);
  });

  // Inline code placeholders so entities/tags inside <code> are preserved literally.
  const inlinePlaceholders = [];
  const addInline = (mdInline) => {
    const key = `@@RAGINL_${inlinePlaceholders.length}@@`;
    inlinePlaceholders.push(mdInline);
    return key;
  };
  const restoreInline = (str) =>
    str.replace(/@@RAGINL_(\d+)@@/g, (_, idx) => inlinePlaceholders[Number(idx)] ?? "");

  const convertInline = (fragment) => {
    let s = String(fragment || "");
    s = s.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, inner) => {
      const code = stripTagsRaw(inner).replace(/\s+/g, " ").trim();
      if (!code) return "";
      const tick = code.includes("`") ? "``" : "`";
      return addInline(`${tick}${code}${tick}`);
    });
    s = s.replace(/<img\b([^>]*)\/?>/gi, (_, attrRaw) => {
      const attrs = parseAttrs(attrRaw);
      const alt = decodeHtmlEntities(attrs.alt || "").trim();
      const src = resolveSafeLink(attrs.src, baseUrl);
      if (!alt && !src) return "";
      return src && options.includeImages ? addInline(`![${alt}](${src})`) : "";
    });
    s = s.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_, attrRaw, inner) => {
      const attrs = parseAttrs(attrRaw);
      const text = cleanInlineWhitespace(convertInline(inner)).trim();
      const href = resolveSafeLink(attrs.href, baseUrl);
      if (!text) return "";
      if (!href || text === "#" || text === "¶") return text === "#" || text === "¶" ? "" : text;
      return addInline(`[${text}](${href})`);
    });
    s = s.replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
      const t = cleanInlineWhitespace(convertInline(inner)).trim();
      return t ? `**${t}**` : "";
    });
    s = s.replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
      const t = cleanInlineWhitespace(convertInline(inner)).trim();
      return t ? `*${t}*` : "";
    });
    s = s.replace(/<br\s*\/?>/gi, " ");
    s = s.replace(/<[^>]+>/g, "");
    s = decodeHtmlEntities(s);
    return s;
  };

  // Replace tables with protected blocks (resolve inline placeholders inside cells immediately
  // so blockPlaceholders stay opaque and <pre> code cannot collide with @@RAGINL_ tokens).
  bodyHtml = bodyHtml.replace(/<table\b[^>]*>[\s\S]*?<\/table>/gi, (tableHtml) => {
    const md = restoreInline(convertTableToMarkdown(tableHtml, convertInline)).trim();
    return md ? addBlock(md) : "";
  });

  // Replace headings h1..h6.
  bodyHtml = bodyHtml.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_, lvl, inner) => {
    const hashes = "#".repeat(Number(lvl));
    const text = cleanInlineWhitespace(convertInline(inner))
      .replace(/\s*[#¶]\s*$/, "")
      .trim();
    return text ? `\n\n${hashes} ${text}\n\n` : "\n\n";
  });

  // Blockquotes.
  bodyHtml = bodyHtml.replace(/<blockquote\b[^>]*>([\s\S]*?)<\/blockquote>/gi, (_, inner) => {
    const text = cleanInlineWhitespace(
      convertInline(inner.replace(/<\/?(?:p|div|br)\b[^>]*>/gi, "\n")),
    ).trim();
    if (!text) return "";
    return `\n\n${text.split(/\n+/).map((l) => `> ${l.trim()}`).join("\n")}\n\n`;
  });

  // Convert nested lists.
  bodyHtml = convertLists(bodyHtml, convertInline);

  // Horizontal rules and paragraph / block separators.
  bodyHtml = bodyHtml.replace(/<hr\s*\/?>/gi, "\n\n---\n\n");
  bodyHtml = bodyHtml.replace(/<br\s*\/?>/gi, "\n");
  bodyHtml = bodyHtml.replace(/<\/?(?:p|div|section|article|main|figure|figcaption|dl|dt|dd|tr|tbody|thead|tfoot)\b[^>]*>/gi, "\n\n");

  // Convert remaining inline tags & strip leftover markup.
  let markdown = convertInline(bodyHtml);

  // Restore inline and block placeholders (inline first in case blocks contain none; reverse order for safety).
  markdown = restoreInline(markdown);
  markdown = markdown
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, "").replace(/^[ \t]+(?=(?:[^-\d\s]|$))/g, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  markdown = markdown.replace(/@@RAGBLOCK_(\d+)@@/g, (_, idx) => blockPlaceholders[Number(idx)] ?? "");
  markdown = markdown.replace(/\n{3,}/g, "\n\n").trim();

  // Derive fallback title from first H1 if <title> was empty.
  const h1Match = markdown.match(/^#\s+(.+)$/m);
  const title = meta.title || (h1Match ? h1Match[1].trim() : "");

  return {
    markdown,
    title,
    description: meta.description,
    canonicalUrl: meta.canonicalUrl ? resolveSafeLink(meta.canonicalUrl, baseUrl) : "",
    language: meta.language,
  };
}
