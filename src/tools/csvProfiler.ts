/**
 * RFC 4180 CSV Parser & Business Dataset Statistical Profiler
 *
 * Parses UTF-8 CSV/TSV/semicolon business exports (including Arabic headers and values),
 * infers column types, calculates descriptive statistics, detects IQR outliers,
 * measures completeness & duplicates, and emits actionable data-quality warnings.
 */

import fs from "node:fs/promises";
import path from "node:path";

export type InferredColumnType =
  | "integer"
  | "number"
  | "boolean"
  | "date"
  | "string"
  | "empty"
  | "mixed";

export interface NumericStats {
  count: number;
  min: number;
  max: number;
  sum: number;
  mean: number;
  median: number;
  stdDev: number;
  p25: number;
  p75: number;
  p95: number;
  zeroCount: number;
  negativeCount: number;
  outlierCount: number;
}

export interface CategoricalStats {
  topValues: Array<{ value: string; count: number; sharePct: number }>;
  minLength: number;
  maxLength: number;
  avgLength: number;
}

export interface DateStats {
  earliest: string;
  latest: string;
  spanDays: number;
}

export interface ColumnProfile {
  name: string;
  inferredType: InferredColumnType;
  nonNullCount: number;
  missingCount: number;
  missingPct: number;
  uniqueCount: number;
  uniqueRatio: number;
  sampleValues: string[];
  numeric?: NumericStats;
  categorical?: CategoricalStats;
  date?: DateStats;
}

export interface CsvProfileReport {
  source: string;
  delimiter: string;
  rowCount: number;
  columnCount: number;
  duplicateRowCount: number;
  completenessPct: number;
  columns: ColumnProfile[];
  qualityWarnings: string[];
}

export interface ProfileCsvOptions {
  delimiter?: string;
  topK?: number;
  maxRows?: number;
  allowedBaseDir?: string;
}

const MISSING_MARKERS = new Set(["", "null", "n/a", "na", "none", "undefined", "-", "—"]);
const BOOLEAN_TRUE = new Set(["true", "yes", "y", "1", "نعم"]);
const BOOLEAN_FALSE = new Set(["false", "no", "n", "0", "لا"]);
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;
const SLASH_DATE_RE = /^\d{1,2}\/\d{1,2}\/\d{4}$/;

/**
 * Auto-detects the most consistent delimiter (`,`, `;`, `\t`, `|`) from the header line.
 */
export function detectDelimiter(content: string): string {
  const firstLine = content.replace(/^\uFEFF/, "").split(/\r?\n/, 1)[0] ?? "";
  const candidates = [",", ";", "\t", "|"];
  let best = ",";
  let bestCount = 0;
  for (const delim of candidates) {
    let inQuotes = false;
    let count = 0;
    for (let i = 0; i < firstLine.length; i += 1) {
      const ch = firstLine[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (!inQuotes && ch === delim) {
        count += 1;
      }
    }
    if (count > bestCount) {
      bestCount = count;
      best = delim;
    }
  }
  return best;
}

/**
 * RFC 4180 CSV parser supporting quoted fields, escaped quotes (""), embedded newlines,
 * UTF-8 BOM stripping, and Arabic/Unicode text.
 */
export function parseCsv(
  rawContent: string,
  delimiter?: string
): { headers: string[]; rows: string[][]; delimiter: string } {
  const content = rawContent.replace(/^\uFEFF/, "");
  const sep = delimiter ?? detectDelimiter(content);

  const records: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let i = 0;
  const len = content.length;

  while (i < len) {
    const ch = content[i];

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < len && content[i + 1] === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      field += ch;
      i += 1;
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
      i += 1;
      continue;
    }

    if (ch === sep) {
      row.push(field.trim());
      field = "";
      i += 1;
      continue;
    }

    if (ch === "\r" || ch === "\n") {
      row.push(field.trim());
      field = "";
      if (row.some((cell) => cell.length > 0)) {
        records.push(row);
      }
      row = [];
      if (ch === "\r" && i + 1 < len && content[i + 1] === "\n") {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }

    field += ch;
    i += 1;
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((cell) => cell.length > 0)) {
      records.push(row);
    }
  }

  if (records.length === 0) {
    return { headers: [], rows: [], delimiter: sep };
  }

  const rawHeaders = records[0];
  const headers = rawHeaders.map((h, idx) => (h.length > 0 ? h : `column_${idx + 1}`));
  const rows = records.slice(1).map((r) => {
    const normalized = new Array<string>(headers.length).fill("");
    for (let c = 0; c < headers.length; c += 1) {
      normalized[c] = r[c] ?? "";
    }
    return normalized;
  });

  return { headers, rows, delimiter: sep };
}

function isMissing(value: string): boolean {
  return MISSING_MARKERS.has(value.trim().toLowerCase());
}

function parseNumeric(value: string): number | null {
  // Normalize Arabic-Indic digits and strip thousands commas / currency codes
  const normalized = value
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/,/g, "")
    .replace(/^(?:EGP|SAR|AED|USD|\$|€)\s*/i, "")
    .replace(/\s*(?:EGP|SAR|AED|USD|%|ج\.م|ر\.س)$/i, "")
    .trim();

  if (normalized.length === 0) return null;
  if (!/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(normalized)) return null;
  const n = Number(normalized);
  return Number.isFinite(n) ? n : null;
}

function parseDateMs(value: string): number | null {
  const trimmed = value.trim();
  if (!ISO_DATE_RE.test(trimmed) && !SLASH_DATE_RE.test(trimmed)) {
    return null;
  }
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) ? ms : null;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = (sorted.length - 1) * p;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sorted[lo];
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
}

function round(n: number, decimals = 2): number {
  const factor = 10 ** decimals;
  return Math.round(n * factor) / factor;
}

/**
 * Profiles CSV text directly into a structured business statistical report.
 */
export function profileCsvContent(
  csvText: string,
  source = "inline_csv",
  options: ProfileCsvOptions = {}
): CsvProfileReport {
  const topK = Math.max(1, Math.min(options.topK ?? 5, 25));
  const { headers, rows: allRows, delimiter } = parseCsv(csvText, options.delimiter);
  const rows = options.maxRows ? allRows.slice(0, options.maxRows) : allRows;

  const rowCount = rows.length;
  const columnCount = headers.length;
  const qualityWarnings: string[] = [];

  if (columnCount === 0) {
    qualityWarnings.push("Dataset has no header columns.");
    return {
      source,
      delimiter,
      rowCount: 0,
      columnCount: 0,
      duplicateRowCount: 0,
      completenessPct: 0,
      columns: [],
      qualityWarnings,
    };
  }

  // Detect duplicate rows
  const seenRows = new Set<string>();
  let duplicateRowCount = 0;
  for (const r of rows) {
    const key = JSON.stringify(r);
    if (seenRows.has(key)) {
      duplicateRowCount += 1;
    } else {
      seenRows.add(key);
    }
  }
  if (duplicateRowCount > 0) {
    qualityWarnings.push(`Detected ${duplicateRowCount} exact duplicate row(s).`);
  }

  let totalCells = rowCount * columnCount;
  let totalNonNull = 0;

  const columns: ColumnProfile[] = headers.map((name, colIdx) => {
    const nonNullValues: string[] = [];
    let missingCount = 0;

    for (let r = 0; r < rowCount; r += 1) {
      const cell = rows[r][colIdx] ?? "";
      if (isMissing(cell)) {
        missingCount += 1;
      } else {
        nonNullValues.push(cell);
      }
    }

    const nonNullCount = nonNullValues.length;
    totalNonNull += nonNullCount;

    const missingPct = rowCount === 0 ? 0 : round((missingCount / rowCount) * 100, 2);
    const freqMap = new Map<string, number>();
    for (const v of nonNullValues) {
      freqMap.set(v, (freqMap.get(v) ?? 0) + 1);
    }
    const uniqueCount = freqMap.size;
    const uniqueRatio = nonNullCount === 0 ? 0 : round(uniqueCount / nonNullCount, 4);

    // Type inference
    let numericCount = 0;
    let integerCount = 0;
    let boolCount = 0;
    let dateCount = 0;
    const numericVals: number[] = [];
    const dateVals: number[] = [];

    for (const v of nonNullValues) {
      const lower = v.toLowerCase();
      if (BOOLEAN_TRUE.has(lower) || BOOLEAN_FALSE.has(lower)) {
        boolCount += 1;
      }
      const num = parseNumeric(v);
      if (num !== null) {
        numericCount += 1;
        numericVals.push(num);
        if (Number.isInteger(num)) integerCount += 1;
      }
      const dt = parseDateMs(v);
      if (dt !== null) {
        dateCount += 1;
        dateVals.push(dt);
      }
    }

    let inferredType: InferredColumnType = "string";
    if (nonNullCount === 0) {
      inferredType = "empty";
    } else if (dateCount === nonNullCount) {
      inferredType = "date";
    } else if (numericCount === nonNullCount && boolCount < nonNullCount) {
      inferredType = integerCount === nonNullCount ? "integer" : "number";
    } else if (boolCount === nonNullCount) {
      inferredType = "boolean";
    } else if (numericCount / nonNullCount >= 0.85) {
      inferredType = "mixed";
      qualityWarnings.push(
        `Column '${name}' is mostly numeric (${numericCount}/${nonNullCount}) but contains non-numeric values.`
      );
    }

    const profile: ColumnProfile = {
      name,
      inferredType,
      nonNullCount,
      missingCount,
      missingPct,
      uniqueCount,
      uniqueRatio,
      sampleValues: nonNullValues.slice(0, 5),
    };

    if (
      (inferredType === "integer" || inferredType === "number" || inferredType === "mixed") &&
      numericVals.length > 0
    ) {
      const sorted = numericVals.slice().sort((a, b) => a - b);
      const sum = sorted.reduce((acc, v) => acc + v, 0);
      const mean = sum / sorted.length;
      const variance =
        sorted.reduce((acc, v) => acc + (v - mean) ** 2, 0) / sorted.length;
      const stdDev = Math.sqrt(variance);
      const p25 = percentile(sorted, 0.25);
      const median = percentile(sorted, 0.5);
      const p75 = percentile(sorted, 0.75);
      const p95 = percentile(sorted, 0.95);
      const iqr = p75 - p25;
      const lowerFence = p25 - 1.5 * iqr;
      const upperFence = p75 + 1.5 * iqr;
      const outlierCount =
        iqr > 0
          ? sorted.filter((v) => v < lowerFence || v > upperFence).length
          : 0;

      profile.numeric = {
        count: sorted.length,
        min: round(sorted[0], 4),
        max: round(sorted[sorted.length - 1], 4),
        sum: round(sum, 4),
        mean: round(mean, 4),
        median: round(median, 4),
        stdDev: round(stdDev, 4),
        p25: round(p25, 4),
        p75: round(p75, 4),
        p95: round(p95, 4),
        zeroCount: sorted.filter((v) => v === 0).length,
        negativeCount: sorted.filter((v) => v < 0).length,
        outlierCount,
      };

      if (outlierCount > 0) {
        qualityWarnings.push(
          `Column '${name}' contains ${outlierCount} statistical outlier(s) by IQR rule.`
        );
      }
    }

    if (inferredType === "date" && dateVals.length > 0) {
      const minMs = Math.min(...dateVals);
      const maxMs = Math.max(...dateVals);
      profile.date = {
        earliest: new Date(minMs).toISOString().slice(0, 10),
        latest: new Date(maxMs).toISOString().slice(0, 10),
        spanDays: Math.round((maxMs - minMs) / 86_400_000),
      };
    }

    if (
      inferredType === "string" ||
      inferredType === "boolean" ||
      inferredType === "mixed"
    ) {
      const sortedFreq = Array.from(freqMap.entries())
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, topK)
        .map(([value, count]) => ({
          value,
          count,
          sharePct: nonNullCount === 0 ? 0 : round((count / nonNullCount) * 100, 2),
        }));

      const lengths = nonNullValues.map((v) => v.length);
      const minLength = lengths.length > 0 ? Math.min(...lengths) : 0;
      const maxLength = lengths.length > 0 ? Math.max(...lengths) : 0;
      const avgLength =
        lengths.length > 0
          ? round(lengths.reduce((a, b) => a + b, 0) / lengths.length, 2)
          : 0;

      profile.categorical = {
        topValues: sortedFreq,
        minLength,
        maxLength,
        avgLength,
      };
    }

    if (missingPct >= 20) {
      qualityWarnings.push(
        `Column '${name}' has high missingness (${missingPct}% missing).`
      );
    }
    if (rowCount >= 5 && uniqueCount === 1 && nonNullCount === rowCount) {
      qualityWarnings.push(`Column '${name}' has a single constant value across all rows.`);
    }

    return profile;
  });

  const completenessPct =
    totalCells === 0 ? 0 : round((totalNonNull / totalCells) * 100, 2);

  return {
    source,
    delimiter,
    rowCount,
    columnCount,
    duplicateRowCount,
    completenessPct,
    columns,
    qualityWarnings,
  };
}

/**
 * Safely reads a CSV file from disk (enforcing allowedBaseDir to prevent path traversal)
 * and returns its business statistical profile.
 */
export async function profileCsvFile(
  filePath: string,
  options: ProfileCsvOptions = {}
): Promise<CsvProfileReport> {
  const resolvedPath = path.resolve(filePath);
  if (options.allowedBaseDir) {
    const base = path.resolve(options.allowedBaseDir);
    const relative = path.relative(base, resolvedPath);
    if (relative.startsWith("..") || path.isAbsolute(relative)) {
      throw new Error(
        `Access denied: CSV path '${filePath}' escapes allowed directory '${base}'.`
      );
    }
  }

  const content = await fs.readFile(resolvedPath, "utf8");
  return profileCsvContent(content, path.basename(resolvedPath), options);
}
