/**
 * Structure-aware semantic RAG chunking engine.
 * - Preserves heading hierarchy breadcrumbs (`Docs > Auth > OAuth`)
 * - Protects fenced code blocks verbatim by default (never truncates mid-code)
 * - Repeats GFM table header rows when splitting oversized tables
 * - Estimates tokens accurately across English prose, CJK, and source code
 * - Emits deterministic SHA-256 `contentHash` & `chunkId` for incremental vector DB sync
 */

import crypto from "node:crypto";

export function estimateTokens(text) {
  const s = String(text || "");
  if (!s) return 0;

  let tokens = 0;
  // CJK ideographs, Hiragana, Katakana, Hangul ≈ 1 token per character.
  const cjkMatches = s.match(/[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]/g);
  const cjkCount = cjkMatches ? cjkMatches.length : 0;
  tokens += cjkCount;

  const rest = cjkCount > 0 ? s.replace(/[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]/g, " ") : s;
  // Split into words, numeric runs, and punctuation symbols.
  const parts = rest.match(/[A-Za-z0-9]+|[^\sA-Za-z0-9]/g) || [];
  for (const part of parts) {
    if (/^[A-Za-z0-9]+$/.test(part)) {
      // Average English word ~1.25 tokens; long identifiers split more finely.
      if (part.length <= 4) tokens += 1;
      else if (part.length <= 10) tokens += 1.3;
      else tokens += Math.ceil(part.length / 4);
    } else {
      // Symbols/operators in code/Markdown roughly 0.6 tokens each.
      tokens += 0.6;
    }
  }
  return Math.max(1, Math.ceil(tokens));
}

export function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function isTableSeparatorLine(line) {
  return /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(line);
}

/**
 * Parses clean Markdown into atomic structural blocks with exact `[start, end]` character offsets.
 */
export function parseMarkdownBlocks(markdown) {
  const src = String(markdown || "");
  const lines = src.split("\n");
  const blocks = [];

  let offset = 0;
  const lineOffsets = lines.map((line) => {
    const start = offset;
    offset += line.length + 1;
    return start;
  });

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // 1. Fenced code block (``` or ~~~)
    const fenceMatch = line.match(/^(`{3,}|~{3,})([^\n]*)$/);
    if (fenceMatch) {
      const fence = fenceMatch[1];
      const lang = fenceMatch[2].trim().split(/\s+/)[0] || "";
      const startLine = i;
      i += 1;
      while (i < lines.length && !new RegExp(`^${fence[0]}{${fence.length},}\\s*$`).test(lines[i])) {
        i += 1;
      }
      if (i < lines.length) i += 1; // include closing fence
      const text = lines.slice(startLine, i).join("\n");
      const start = lineOffsets[startLine];
      blocks.push({
        type: "code",
        language: lang.toLowerCase(),
        fence,
        text,
        start,
        end: start + text.length,
      });
      continue;
    }

    // 2. ATX Heading (# .. ######)
    const headingMatch = line.match(/^(#{1,6})\s+(.+?)\s*#*$/);
    if (headingMatch) {
      const start = lineOffsets[i];
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        headingText: headingMatch[2].trim(),
        text: line,
        start,
        end: start + line.length,
      });
      i += 1;
      continue;
    }

    // 3. GFM Table
    if (line.includes("|") && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1])) {
      const startLine = i;
      i += 2;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        i += 1;
      }
      const text = lines.slice(startLine, i).join("\n");
      const start = lineOffsets[startLine];
      blocks.push({
        type: "table",
        headerLines: lines.slice(startLine, startLine + 2),
        dataLines: lines.slice(startLine + 2, i),
        text,
        start,
        end: start + text.length,
      });
      continue;
    }

    // 4. Blockquote
    if (/^\s*>/.test(line)) {
      const startLine = i;
      while (i < lines.length && /^\s*>/.test(lines[i])) i += 1;
      const text = lines.slice(startLine, i).join("\n");
      const start = lineOffsets[startLine];
      blocks.push({ type: "blockquote", text, start, end: start + text.length });
      continue;
    }

    // 5. List block
    if (/^\s*(?:[-*+]|\d+\.)\s+/.test(line)) {
      const startLine = i;
      while (
        i < lines.length &&
        lines[i].trim() &&
        (/^\s*(?:[-*+]|\d+\.)\s+/.test(lines[i]) || /^\s{2,}\S/.test(lines[i]))
      ) {
        i += 1;
      }
      const text = lines.slice(startLine, i).join("\n");
      const start = lineOffsets[startLine];
      blocks.push({ type: "list", text, start, end: start + text.length });
      continue;
    }

    // 6. Paragraph (stops at blank line, fence, heading, quote, list, or table)
    const startLine = i;
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^(`{3,}|~{3,})/.test(lines[i]) &&
      !/^#{1,6}\s+/.test(lines[i]) &&
      !/^\s*>/.test(lines[i]) &&
      !/^\s*(?:[-*+]|\d+\.)\s+/.test(lines[i]) &&
      !(lines[i].includes("|") && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1]))
    ) {
      i += 1;
    }
    const text = lines.slice(startLine, i).join("\n");
    const start = lineOffsets[startLine];
    blocks.push({ type: "paragraph", text, start, end: start + text.length });
  }

  return blocks;
}

function splitLongTextBySentences(block, maxTokens) {
  const sentences = block.text.split(/(?<=[.!?。！？])\s+|\n+/);
  const parts = [];
  let buf = "";
  let curStart = block.start;

  const flush = () => {
    if (!buf.trim()) return;
    parts.push({
      type: block.type,
      text: buf.trim(),
      start: curStart,
      end: curStart + buf.trim().length,
    });
    curStart += buf.length + 1;
    buf = "";
  };

  for (const s of sentences) {
    if (!s.trim()) continue;
    const candidate = buf ? `${buf} ${s}` : s;
    if (estimateTokens(candidate) <= maxTokens) {
      buf = candidate;
      continue;
    }
    if (buf) flush();
    if (estimateTokens(s) <= maxTokens) {
      buf = s;
      continue;
    }
    // Hard word-boundary fallback for huge unbroken prose.
    const words = s.split(/\s+/);
    let wordBuf = "";
    for (const w of words) {
      const next = wordBuf ? `${wordBuf} ${w}` : w;
      if (wordBuf && estimateTokens(next) > maxTokens) {
        parts.push({ type: block.type, text: wordBuf, start: curStart, end: curStart + wordBuf.length });
        curStart += wordBuf.length + 1;
        wordBuf = w;
      } else {
        wordBuf = next;
      }
    }
    if (wordBuf) buf = wordBuf;
  }
  flush();
  return parts.length > 0 ? parts : [block];
}

function splitTableBlock(block, maxTokens) {
  const header = block.headerLines.join("\n");
  const headerTokens = estimateTokens(header);
  const parts = [];
  let rowsBuf = [];
  let curStart = block.start;

  for (const row of block.dataLines) {
    const candidateRows = [...rowsBuf, row];
    const candidate = `${header}\n${candidateRows.join("\n")}`;
    if (rowsBuf.length > 0 && estimateTokens(candidate) > maxTokens && headerTokens < maxTokens) {
      const text = `${header}\n${rowsBuf.join("\n")}`;
      parts.push({ type: "table", text, start: curStart, end: curStart + text.length });
      curStart += rowsBuf.join("\n").length + 1;
      rowsBuf = [row];
    } else {
      rowsBuf = candidateRows;
    }
  }
  if (rowsBuf.length > 0) {
    const text = `${header}\n${rowsBuf.join("\n")}`;
    parts.push({ type: "table", text, start: curStart, end: Math.min(block.end, curStart + text.length) });
  }
  return parts.length > 0 ? parts : [block];
}

function splitCodeBlockRefenced(block, maxTokens) {
  const lines = block.text.split("\n");
  const openFence = lines[0];
  const closeFence = block.fence;
  const inner = lines.slice(1, lines[lines.length - 1].startsWith(closeFence) ? -1 : undefined);
  const overhead = estimateTokens(`${openFence}\n${closeFence}`);
  const parts = [];
  let buf = [];
  let curStart = block.start;

  for (const line of inner) {
    const candidate = [...buf, line];
    if (buf.length > 0 && overhead + estimateTokens(candidate.join("\n")) > maxTokens) {
      const text = `${openFence}\n${buf.join("\n")}\n${closeFence}`;
      parts.push({
        type: "code",
        language: block.language,
        fence: block.fence,
        codeSplit: true,
        text,
        start: curStart,
        end: Math.min(block.end, curStart + text.length),
      });
      curStart += buf.join("\n").length + 1;
      buf = [line];
    } else {
      buf = candidate;
    }
  }
  if (buf.length > 0) {
    const text = `${openFence}\n${buf.join("\n")}\n${closeFence}`;
    parts.push({
      type: "code",
      language: block.language,
      fence: block.fence,
      codeSplit: parts.length > 0,
      text,
      start: curStart,
      end: block.end,
    });
  }
  return parts.length > 0 ? parts : [block];
}

function selectOverlapBlocks(blocks, overlapTokens) {
  if (overlapTokens <= 0 || blocks.length === 0) return [];
  const chosen = [];
  let acc = 0;
  for (let i = blocks.length - 1; i >= 0; i -= 1) {
    const b = blocks[i];
    // Never duplicate huge fenced code blocks in overlap windows.
    if (b.type === "code" && estimateTokens(b.text) > overlapTokens) break;
    const t = estimateTokens(b.text);
    if (chosen.length > 0 && acc + t > overlapTokens) break;
    if (t > overlapTokens && chosen.length === 0) {
      // Take tail sentences of the preceding paragraph to fit cleanly inside overlapTokens.
      const words = b.text.split(/\s+/);
      let tail = "";
      for (let w = words.length - 1; w >= 0; w -= 1) {
        const next = tail ? `${words[w]} ${tail}` : words[w];
        if (estimateTokens(next) > overlapTokens) break;
        tail = next;
      }
      if (tail) {
        chosen.unshift({ type: "overlap", text: tail, start: Math.max(b.start, b.end - tail.length), end: b.end });
      }
      break;
    }
    chosen.unshift(b);
    acc += t;
  }
  return chosen;
}

export function formatBreadcrumbHeader(sourceUrl, headingPath) {
  const lines = [`Source: ${sourceUrl}`];
  if (headingPath.length > 0) {
    lines.push(`Section: ${headingPath.join(" > ")}`);
  }
  return lines.join("\n");
}

export function chunkMarkdown(markdown, options = {}) {
  const sourceUrl = String(options.sourceUrl || "");
  const title = String(options.title || "");
  const maxTokens = Math.max(64, Math.min(8192, Number(options.maxTokens) || 512));
  const rawOverlap = options.overlapTokens !== undefined ? Number(options.overlapTokens) : 64;
  const overlapTokens = Math.max(0, Math.min(Math.floor(maxTokens / 2), Number.isFinite(rawOverlap) ? rawOverlap : 64));
  const preserveCodeBlocks = options.preserveCodeBlocks !== false;
  const includeBreadcrumbHeader = options.includeBreadcrumbHeader !== false;
  const overlapAcrossHeadings = Boolean(options.overlapAcrossHeadings);

  const blocks = parseMarkdownBlocks(markdown);
  if (blocks.length === 0) return [];

  const headingStack = []; // [{ level, text }]
  const currentHeadingPath = () => headingStack.map((h) => h.text);

  const chunks = [];
  let buffer = [];
  let bufferHeadingPath = [];
  let bufferTokens = 0;
  let lastNonOverlapBlocks = [];

  const finalizeChunk = (carryOverlap) => {
    const hasPrimaryContent = buffer.some((b) => b.type !== "overlap");
    if (!hasPrimaryContent) {
      buffer = [];
      bufferTokens = 0;
      return;
    }

    const body = buffer.map((b) => b.text).join("\n\n").trim();
    if (!body) {
      buffer = [];
      bufferTokens = 0;
      return;
    }

    const primaryBlocks = buffer.filter((b) => b.type !== "overlap");
    const start = Math.min(...buffer.map((b) => b.start));
    const end = Math.max(...buffer.map((b) => b.end));
    const codeBlocks = buffer.filter((b) => b.type === "code");
    const codeLanguages = [...new Set(codeBlocks.map((b) => b.language).filter(Boolean))];
    const contentHash = sha256Hex(body.replace(/\s+/g, " ").trim());
    const header = includeBreadcrumbHeader ? formatBreadcrumbHeader(sourceUrl, bufferHeadingPath) : "";
    const text = header ? `${header}\n\n${body}` : body;
    const estTokens = estimateTokens(text);
    const wordCount = (body.match(/\S+/g) || []).length;

    chunks.push({
      chunkIndex: chunks.length,
      sourceUrl,
      title,
      headingPath: [...bufferHeadingPath],
      headingBreadcrumb: bufferHeadingPath.join(" > "),
      charRange: { start, end },
      estimatedTokens: estTokens,
      wordCount,
      hasCode: codeBlocks.length > 0,
      codeLanguages,
      oversizedCodeBlock: codeBlocks.some((b) => estimateTokens(b.text) > maxTokens && !b.codeSplit),
      codeSplit: codeBlocks.some((b) => Boolean(b.codeSplit)),
      contentHash,
      content: body,
      text,
    });

    lastNonOverlapBlocks = primaryBlocks;
    buffer = [];
    bufferTokens = 0;

    if (carryOverlap && overlapTokens > 0) {
      const overlap = selectOverlapBlocks(lastNonOverlapBlocks, overlapTokens);
      if (overlap.length > 0) {
        buffer.push(...overlap);
        bufferTokens = estimateTokens(buffer.map((b) => b.text).join("\n\n"));
      }
    }
  };

  for (const rawBlock of blocks) {
    if (rawBlock.type === "heading") {
      // Flush previous section before updating heading stack.
      if (buffer.some((b) => b.type !== "overlap")) {
        finalizeChunk(overlapAcrossHeadings);
      } else {
        buffer = [];
        bufferTokens = 0;
      }

      while (headingStack.length > 0 && headingStack[headingStack.length - 1].level >= rawBlock.level) {
        headingStack.pop();
      }
      headingStack.push({ level: rawBlock.level, text: rawBlock.headingText });
      bufferHeadingPath = currentHeadingPath();

      // Include the heading line in the upcoming chunk so context stays anchored.
      buffer.push(rawBlock);
      bufferTokens = estimateTokens(rawBlock.text);
      continue;
    }

    let subBlocks;
    const rawTokens = estimateTokens(rawBlock.text);
    if (rawBlock.type === "code") {
      subBlocks = rawTokens > maxTokens && !preserveCodeBlocks
        ? splitCodeBlockRefenced(rawBlock, maxTokens)
        : [rawBlock];
    } else if (rawBlock.type === "table" && rawTokens > maxTokens) {
      subBlocks = splitTableBlock(rawBlock, maxTokens);
    } else if (rawTokens > maxTokens) {
      subBlocks = splitLongTextBySentences(rawBlock, maxTokens);
    } else {
      subBlocks = [rawBlock];
    }

    for (const unit of subBlocks) {
      if (buffer.length === 0) {
        bufferHeadingPath = currentHeadingPath();
      }
      const unitTokens = estimateTokens(unit.text);
      const projected = buffer.length > 0 ? bufferTokens + unitTokens + 1 : unitTokens;
      const onlyHeadingOrOverlap = buffer.every((b) => b.type === "heading" || b.type === "overlap");

      if (projected > maxTokens && !onlyHeadingOrOverlap) {
        finalizeChunk(true);
        bufferHeadingPath = currentHeadingPath();
      }

      // If a preserved oversized code block arrives right after a heading, emit them together intact.
      buffer.push(unit);
      bufferTokens = estimateTokens(buffer.map((b) => b.text).join("\n\n"));

      if (unit.type === "code" && unitTokens > maxTokens && preserveCodeBlocks) {
        finalizeChunk(false);
        bufferHeadingPath = currentHeadingPath();
      }
    }
  }

  finalizeChunk(false);

  const totalChunks = chunks.length;
  return chunks.map((c, idx) => ({
    chunkId: `${sha256Hex(`${sourceUrl}#${idx}:${c.contentHash}`).slice(0, 16)}`,
    ...c,
    chunkIndex: idx,
    totalChunks,
  }));
}
