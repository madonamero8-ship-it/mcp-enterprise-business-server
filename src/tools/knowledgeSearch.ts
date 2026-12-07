/**
 * Bilingual Arabic + English Normalized Keyword & TF-IDF/BM25 Local Markdown Knowledge Search
 *
 * Designed for enterprise SOPs, HR/warranty policies, product specs, and bilingual documentation.
 * Performs Arabic orthographic normalization (Harakat/Tashkeel removal, Alef/Teh Marbuta/Alef Maksura
 * unification, Arabic-Indic digit conversion, lightweight definite-article stripping) alongside
 * English normalization and BM25/TF-IDF section-level ranking.
 */

import fs from "node:fs/promises";
import path from "node:path";

export interface KnowledgeChunk {
  id: string;
  file: string;
  title: string;
  heading: string;
  lineStart: number;
  content: string;
  normalizedTokens: string[];
  headingTokens: string[];
}

export interface KnowledgeSearchResult {
  score: number;
  file: string;
  title: string;
  heading: string;
  lineStart: number;
  snippet: string;
  matchedTerms: string[];
  languageHint: "ar" | "en" | "bilingual";
}

export interface KnowledgeSearchOptions {
  topK?: number;
  minScore?: number;
  fileFilter?: string;
}

export interface KnowledgeSearchResponse {
  query: string;
  normalizedQueryTokens: string[];
  indexedDocuments: number;
  indexedChunks: number;
  results: KnowledgeSearchResult[];
}

const ARABIC_DIACRITICS_RE = /[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED]/g;
const ARABIC_TATWEEL_RE = /\u0640/g;
const ARABIC_CHAR_RE = /[\u0600-\u06FF]/;
const LATIN_CHAR_RE = /[A-Za-z]/;

const STOP_WORDS = new Set([
  // English stop words
  "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
  "have", "has", "had", "not", "but", "can", "will", "into", "about", "your",
  "our", "their", "they", "them", "when", "what", "how", "who", "where", "which",
  // Arabic normalized stop words
  "في", "من", "الي", "علي", "عن", "مع", "هذا", "هذه", "ذلك", "تلك",
  "التي", "الذي", "كان", "كانت", "يكون", "او", "ثم", "هل", "ما", "لم", "لن", "قد",
]);

/**
 * Normalizes Arabic and English text for high-recall lexical matching.
 */
export function normalizeText(text: string): string {
  return text
    .normalize("NFKC")
    .replace(ARABIC_DIACRITICS_RE, "")
    .replace(ARABIC_TATWEEL_RE, "")
    .replace(/[أإآٱ]/g, "ا")
    .replace(/ة/g, "ه")
    .replace(/ى/g, "ي")
    .replace(/ؤ/g, "و")
    .replace(/ئ/g, "ي")
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .toLowerCase();
}

/**
 * Lightweight bilingual stemmer:
 * - Strips common Arabic prefixes (وال / بال / كال / فال / لل / ال) when stem length >= 3
 * - Strips simple English plural/gerund suffixes when stem length >= 4
 */
function lightStemToken(token: string): string {
  if (ARABIC_CHAR_RE.test(token)) {
    const prefixes = ["وال", "بال", "كال", "فال", "لل", "ال"];
    for (const prefix of prefixes) {
      if (token.startsWith(prefix) && token.length - prefix.length >= 3) {
        return token.slice(prefix.length);
      }
    }
    if (token.startsWith("و") && token.length >= 5) {
      return token.slice(1);
    }
    return token;
  }

  if (token.length >= 5 && token.endsWith("ies")) {
    return `${token.slice(0, -3)}y`;
  }
  if (token.length >= 5 && token.endsWith("ing")) {
    return token.slice(0, -3);
  }
  if (token.length >= 4 && token.endsWith("s") && !token.endsWith("ss")) {
    return token.slice(0, -1);
  }
  return token;
}

/**
 * Tokenizes normalized text into searchable terms (retaining both exact normalized and stemmed forms).
 */
export function tokenizeBilingual(text: string): string[] {
  const normalized = normalizeText(text);
  const rawMatches = normalized.match(/[\u0621-\u064Aa-z0-9]+/g) ?? [];
  const tokens: string[] = [];

  for (const raw of rawMatches) {
    if (raw.length < 2) continue;
    if (STOP_WORDS.has(raw)) continue;
    const stemmed = lightStemToken(raw);
    if (STOP_WORDS.has(stemmed)) continue;
    tokens.push(stemmed);
  }

  return tokens;
}

function detectLanguageHint(text: string): "ar" | "en" | "bilingual" {
  const hasAr = ARABIC_CHAR_RE.test(text);
  const hasEn = LATIN_CHAR_RE.test(text);
  if (hasAr && hasEn) return "bilingual";
  return hasAr ? "ar" : "en";
}

/**
 * Splits a Markdown file into heading-scoped chunks while preserving titles and line numbers.
 */
export function chunkMarkdownDocument(relativeFile: string, markdown: string): KnowledgeChunk[] {
  const lines = markdown.split(/\r?\n/);
  let docTitle = path.basename(relativeFile, path.extname(relativeFile));
  let currentHeading = docTitle;
  let chunkStartLine = 1;
  let buffer: string[] = [];
  const chunks: KnowledgeChunk[] = [];

  const flush = () => {
    const content = buffer.join("\n").trim();
    if (content.length === 0) return;
    const headingText = `${docTitle} ${currentHeading}`;
    chunks.push({
      id: `${relativeFile}#L${chunkStartLine}`,
      file: relativeFile,
      title: docTitle,
      heading: currentHeading,
      lineStart: chunkStartLine,
      content,
      normalizedTokens: tokenizeBilingual(`${headingText}\n${content}`),
      headingTokens: tokenizeBilingual(headingText),
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const h1 = /^#\s+(.+)$/.exec(line);
    const hSub = /^#{2,4}\s+(.+)$/.exec(line);

    if (h1) {
      flush();
      docTitle = h1[1].trim();
      currentHeading = docTitle;
      chunkStartLine = i + 1;
      buffer = [line];
    } else if (hSub) {
      flush();
      currentHeading = hSub[1].trim();
      chunkStartLine = i + 1;
      buffer = [line];
    } else {
      buffer.push(line);
    }
  }
  flush();

  return chunks;
}

async function listMarkdownFiles(rootDir: string, baseDir = rootDir): Promise<string[]> {
  const entries = await fs.readdir(rootDir, { withFileTypes: true });
  const files: string[] = [];

  for (const entry of entries) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
    const fullPath = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      const nested = await listMarkdownFiles(fullPath, baseDir);
      files.push(...nested);
    } else if (/\.(md|mdx|txt)$/i.test(entry.name)) {
      files.push(path.relative(baseDir, fullPath).replace(/\\/g, "/"));
    }
  }

  return files.sort();
}

function extractSnippet(content: string, queryTokens: string[], maxChars = 280): string {
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  if (lines.length === 0) {
    return content.slice(0, maxChars).trim();
  }

  let bestLineIdx = 0;
  let bestHitCount = -1;
  for (let i = 0; i < lines.length; i += 1) {
    const lineTokens = new Set(tokenizeBilingual(lines[i]));
    let hits = 0;
    for (const qt of queryTokens) {
      if (lineTokens.has(qt)) hits += 1;
    }
    if (hits > bestHitCount) {
      bestHitCount = hits;
      bestLineIdx = i;
    }
  }

  const windowLines = lines.slice(Math.max(0, bestLineIdx - 1), bestLineIdx + 2).join(" ");
  if (windowLines.length <= maxChars) return windowLines;
  return `${windowLines.slice(0, maxChars - 1).trim()}…`;
}

/**
 * Searches a local directory of Markdown/text knowledge base files using bilingual
 * normalization and BM25-weighted TF-IDF scoring.
 */
export async function searchKnowledgeBase(
  knowledgeDir: string,
  query: string,
  options: KnowledgeSearchOptions = {}
): Promise<KnowledgeSearchResponse> {
  if (typeof query !== "string" || query.trim().length === 0) {
    throw new Error("Search query must be a non-empty string.");
  }

  const topK = Math.max(1, Math.min(options.topK ?? 5, 25));
  const minScore = options.minScore ?? 0.05;
  const resolvedDir = path.resolve(knowledgeDir);

  let files = await listMarkdownFiles(resolvedDir);
  if (options.fileFilter) {
    const filterLower = options.fileFilter.toLowerCase();
    files = files.filter((f) => f.toLowerCase().includes(filterLower));
  }

  const chunks: KnowledgeChunk[] = [];
  for (const relFile of files) {
    const raw = await fs.readFile(path.join(resolvedDir, relFile), "utf8");
    chunks.push(...chunkMarkdownDocument(relFile, raw));
  }

  const queryTokens = tokenizeBilingual(query);
  const uniqueQueryTokens = Array.from(new Set(queryTokens));
  const normalizedQuery = normalizeText(query).trim();

  if (chunks.length === 0 || uniqueQueryTokens.length === 0) {
    return {
      query,
      normalizedQueryTokens: uniqueQueryTokens,
      indexedDocuments: files.length,
      indexedChunks: chunks.length,
      results: [],
    };
  }

  // Document frequency across chunks
  const df = new Map<string, number>();
  let totalLen = 0;
  for (const chunk of chunks) {
    totalLen += chunk.normalizedTokens.length;
    const uniqueInChunk = new Set(chunk.normalizedTokens);
    for (const term of uniqueInChunk) {
      df.set(term, (df.get(term) ?? 0) + 1);
    }
  }

  const N = chunks.length;
  const avgDocLen = totalLen / Math.max(1, N);
  const k1 = 1.5;
  const b = 0.75;

  const scored: KnowledgeSearchResult[] = [];

  for (const chunk of chunks) {
    const tf = new Map<string, number>();
    for (const tok of chunk.normalizedTokens) {
      tf.set(tok, (tf.get(tok) ?? 0) + 1);
    }
    const headingSet = new Set(chunk.headingTokens);
    const docLen = Math.max(1, chunk.normalizedTokens.length);

    let score = 0;
    const matchedTerms: string[] = [];

    for (const qTerm of uniqueQueryTokens) {
      const freq = tf.get(qTerm) ?? 0;
      if (freq === 0) continue;

      matchedTerms.push(qTerm);
      const docFreq = df.get(qTerm) ?? 0;
      // BM25-style IDF with +1 smoothing so single-chunk corpuses still yield positive scores
      const idf = Math.log(1 + (N - docFreq + 0.5) / (docFreq + 0.5)) + 0.5;
      const tfNorm = (freq * (k1 + 1)) / (freq + k1 * (1 - b + b * (docLen / avgDocLen)));
      const headingBoost = headingSet.has(qTerm) ? 1.45 : 1.0;

      score += idf * tfNorm * headingBoost;
    }

    // Coverage bonus when multiple query terms appear in the same section
    if (matchedTerms.length > 1) {
      score *= 1 + 0.15 * (matchedTerms.length / uniqueQueryTokens.length);
    }

    // Phrase boost if normalized query appears verbatim
    const normalizedChunkText = normalizeText(`${chunk.heading} ${chunk.content}`);
    if (normalizedQuery.length >= 3 && normalizedChunkText.includes(normalizedQuery)) {
      score *= 1.35;
    }

    if (score >= minScore && matchedTerms.length > 0) {
      scored.push({
        score: Math.round(score * 1000) / 1000,
        file: chunk.file,
        title: chunk.title,
        heading: chunk.heading,
        lineStart: chunk.lineStart,
        snippet: extractSnippet(chunk.content, uniqueQueryTokens),
        matchedTerms,
        languageHint: detectLanguageHint(chunk.content),
      });
    }
  }

  scored.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));

  return {
    query,
    normalizedQueryTokens: uniqueQueryTokens,
    indexedDocuments: files.length,
    indexedChunks: chunks.length,
    results: scored.slice(0, topK),
  };
}
