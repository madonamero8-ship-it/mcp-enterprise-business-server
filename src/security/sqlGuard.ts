/**
 * Strict Read-Only SQL Lexical & Statement Guard
 *
 * Ensures LLM-generated SQL queries are strictly read-only (SELECT, WITH, EXPLAIN),
 * blocks DDL/DML/PRAGMA/ATTACH/multi-statement injection attempts, detects dangerous
 * system functions, and enforces a deterministic row limit cap.
 */

export type SqlGuardErrorCode =
  | "EMPTY_QUERY"
  | "NULL_BYTE"
  | "UNTERMINATED_LITERAL"
  | "UNTERMINATED_COMMENT"
  | "MULTI_STATEMENT"
  | "DISALLOWED_STATEMENT"
  | "FORBIDDEN_KEYWORD"
  | "FORBIDDEN_FUNCTION"
  | "INVALID_CTE"
  | "INVALID_LIMIT";

export class SqlGuardError extends Error {
  public readonly code: SqlGuardErrorCode;
  public readonly token?: string;

  constructor(code: SqlGuardErrorCode, message: string, token?: string) {
    super(message);
    this.name = "SqlGuardError";
    this.code = code;
    this.token = token;
  }
}

export interface SqlToken {
  type: "word" | "number" | "string" | "identifier" | "symbol" | "semicolon";
  value: string;
  upper: string;
  start: number;
  end: number;
}

export interface SqlGuardOptions {
  /** Maximum rows permitted for SELECT/WITH queries. Default: 100. */
  maxRows?: number;
  /** Hard ceiling for maxRows regardless of caller request. Default: 1000. */
  hardMaxRows?: number;
  /** Allow EXPLAIN / EXPLAIN QUERY PLAN statements. Default: true. */
  allowExplain?: boolean;
}

export interface SqlGuardResult {
  safe: true;
  originalSql: string;
  normalizedSql: string;
  statementType: "SELECT" | "WITH" | "EXPLAIN";
  limitEnforced: boolean;
  originalLimit: number | null;
  appliedLimit: number | null;
  warnings: string[];
}

const ALLOWED_LEADING_KEYWORDS = new Set(["SELECT", "WITH", "EXPLAIN"]);

const FORBIDDEN_KEYWORDS = new Set([
  "DROP",
  "DELETE",
  "UPDATE",
  "INSERT",
  "REPLACE",
  "ALTER",
  "CREATE",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "VACUUM",
  "REINDEX",
  "TRUNCATE",
  "GRANT",
  "REVOKE",
  "MERGE",
  "CALL",
  "EXEC",
  "EXECUTE",
  "COPY",
  "LOAD",
  "IMPORT",
  "INTO",
  "SAVEPOINT",
  "RELEASE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "TRIGGER",
  "PROCEDURE",
  "FUNCTION",
  "PREPARE",
  "DEALLOCATE",
  "SHUTDOWN",
  "RENAME",
  "ANALYZE",
  "EXPLAIN_ANALYZE",
  "OUTFILE",
  "DUMPFILE",
]);

const FORBIDDEN_FUNCTIONS = new Set([
  "LOAD_EXTENSION",
  "SQLITE_LOAD_EXTENSION",
  "PG_READ_FILE",
  "PG_READ_BINARY_FILE",
  "PG_LS_DIR",
  "PG_SLEEP",
  "PG_TERMINATE_BACKEND",
  "XP_CMDSHELL",
  "SLEEP",
  "BENCHMARK",
  "LOAD_FILE",
  "DBMS_PIPE",
]);

/**
 * Tokenizes SQL while stripping comments and preserving quoted strings and identifiers.
 * Throws SqlGuardError on null bytes or unterminated literals/comments.
 */
export function tokenizeSql(sql: string): { tokens: SqlToken[]; strippedSql: string } {
  if (sql.includes("\u0000")) {
    throw new SqlGuardError("NULL_BYTE", "SQL query contains illegal null byte.");
  }

  const tokens: SqlToken[] = [];
  const strippedParts: string[] = [];
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];
    const next = i + 1 < len ? sql[i + 1] : "";

    // Whitespace
    if (/\s/.test(ch)) {
      strippedParts.push(" ");
      i += 1;
      continue;
    }

    // Single-line comment: -- ...
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < len && sql[i] !== "\n") {
        i += 1;
      }
      strippedParts.push(" ");
      continue;
    }

    // Hash comment (MySQL style): # ...
    if (ch === "#") {
      i += 1;
      while (i < len && sql[i] !== "\n") {
        i += 1;
      }
      strippedParts.push(" ");
      continue;
    }

    // Multi-line block comment: /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      let closed = false;
      while (i < len - 1) {
        if (sql[i] === "*" && sql[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new SqlGuardError("UNTERMINATED_COMMENT", "Unterminated block comment in SQL query.");
      }
      strippedParts.push(" ");
      continue;
    }

    // Single-quoted string literal ('...')
    if (ch === "'") {
      const start = i;
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === "'") {
          if (i + 1 < len && sql[i + 1] === "'") {
            i += 2; // Escaped single quote ''
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new SqlGuardError("UNTERMINATED_LITERAL", "Unterminated single-quoted string literal.");
      }
      const value = sql.slice(start, i);
      tokens.push({ type: "string", value, upper: value, start, end: i });
      strippedParts.push(value);
      continue;
    }

    // Double-quoted or backtick-quoted identifier ("..." or `...`)
    if (ch === '"' || ch === "`") {
      const quote = ch;
      const start = i;
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === quote) {
          if (i + 1 < len && sql[i + 1] === quote) {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new SqlGuardError("UNTERMINATED_LITERAL", `Unterminated quoted identifier (${quote}).`);
      }
      const value = sql.slice(start, i);
      tokens.push({ type: "identifier", value, upper: value.toUpperCase(), start, end: i });
      strippedParts.push(value);
      continue;
    }

    // Bracket-quoted identifier ([...])
    if (ch === "[") {
      const start = i;
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === "]") {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        throw new SqlGuardError("UNTERMINATED_LITERAL", "Unterminated bracket identifier.");
      }
      const value = sql.slice(start, i);
      tokens.push({ type: "identifier", value, upper: value.toUpperCase(), start, end: i });
      strippedParts.push(value);
      continue;
    }

    // Semicolon
    if (ch === ";") {
      tokens.push({ type: "semicolon", value: ";", upper: ";", start: i, end: i + 1 });
      strippedParts.push(";");
      i += 1;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < len && /[0-9.]/.test(sql[i])) {
        i += 1;
      }
      const value = sql.slice(start, i);
      tokens.push({ type: "number", value, upper: value, start, end: i });
      strippedParts.push(value);
      continue;
    }

    // Words (keywords or unquoted identifiers)
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(sql[i])) {
        i += 1;
      }
      const value = sql.slice(start, i);
      tokens.push({ type: "word", value, upper: value.toUpperCase(), start, end: i });
      strippedParts.push(value);
      continue;
    }

    // Symbols and operators
    tokens.push({ type: "symbol", value: ch, upper: ch, start: i, end: i + 1 });
    strippedParts.push(ch);
    i += 1;
  }

  const strippedSql = strippedParts.join("").replace(/\s+/g, " ").trim();
  return { tokens, strippedSql };
}

/**
 * Finds the top-level (parenDepth === 0) LIMIT clause token index, if present.
 */
function findOuterLimitIndex(tokens: SqlToken[]): number {
  let depth = 0;
  let limitIdx = -1;
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type === "symbol" && t.value === "(") {
      depth += 1;
    } else if (t.type === "symbol" && t.value === ")") {
      depth = Math.max(0, depth - 1);
    } else if (depth === 0 && t.type === "word" && t.upper === "LIMIT") {
      limitIdx = i;
    }
  }
  return limitIdx;
}

/**
 * Validates and rewrites a SQL query to guarantee read-only execution and bounded result size.
 */
export function guardSql(rawSql: string, options: SqlGuardOptions = {}): SqlGuardResult {
  if (typeof rawSql !== "string" || rawSql.trim().length === 0) {
    throw new SqlGuardError("EMPTY_QUERY", "SQL query must be a non-empty string.");
  }

  const hardMaxRows = Math.max(1, Math.min(options.hardMaxRows ?? 1000, 10000));
  const requestedMax = options.maxRows ?? 100;
  if (!Number.isInteger(requestedMax) || requestedMax <= 0) {
    throw new SqlGuardError("INVALID_LIMIT", "maxRows must be a positive integer.");
  }
  const maxRows = Math.min(requestedMax, hardMaxRows);
  const allowExplain = options.allowExplain ?? true;

  const { tokens, strippedSql } = tokenizeSql(rawSql);

  if (tokens.length === 0) {
    throw new SqlGuardError("EMPTY_QUERY", "SQL query contains only comments or whitespace.");
  }

  // Multi-statement guard: allow at most one trailing semicolon
  const semicolonIndices: number[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    if (tokens[i].type === "semicolon") {
      semicolonIndices.push(i);
    }
  }
  if (semicolonIndices.length > 1) {
    throw new SqlGuardError(
      "MULTI_STATEMENT",
      "Multiple SQL statements are strictly forbidden.",
      ";"
    );
  }
  if (semicolonIndices.length === 1 && semicolonIndices[0] !== tokens.length - 1) {
    throw new SqlGuardError(
      "MULTI_STATEMENT",
      "Stacked SQL statements after a semicolon are strictly forbidden.",
      ";"
    );
  }

  // Strip trailing semicolon from token list and stripped string
  const activeTokens =
    semicolonIndices.length === 1 ? tokens.slice(0, tokens.length - 1) : tokens.slice();
  const baseSql = strippedSql.replace(/;\s*$/, "").trim();

  if (activeTokens.length === 0) {
    throw new SqlGuardError("EMPTY_QUERY", "SQL query contains no executable statement.");
  }

  // Leading statement check
  const first = activeTokens[0];
  if (first.type !== "word" || !ALLOWED_LEADING_KEYWORDS.has(first.upper)) {
    throw new SqlGuardError(
      "DISALLOWED_STATEMENT",
      `Only SELECT, WITH, and EXPLAIN queries are allowed. Received leading token: '${first.value}'.`,
      first.value
    );
  }

  if (first.upper === "EXPLAIN" && !allowExplain) {
    throw new SqlGuardError(
      "DISALLOWED_STATEMENT",
      "EXPLAIN statements are disabled by policy.",
      "EXPLAIN"
    );
  }

  // Scan all tokens for forbidden keywords and dangerous system functions
  let depth = 0;
  let hasTopLevelSelect = first.upper === "SELECT";

  for (let i = 0; i < activeTokens.length; i += 1) {
    const tok = activeTokens[i];

    if (tok.type === "symbol" && tok.value === "(") {
      depth += 1;
      continue;
    }
    if (tok.type === "symbol" && tok.value === ")") {
      depth = Math.max(0, depth - 1);
      continue;
    }

    if (tok.type === "word") {
      if (FORBIDDEN_KEYWORDS.has(tok.upper)) {
        throw new SqlGuardError(
          "FORBIDDEN_KEYWORD",
          `Blocked forbidden SQL keyword '${tok.upper}' in read-only mode.`,
          tok.upper
        );
      }

      const nextTok = activeTokens[i + 1];
      if (
        FORBIDDEN_FUNCTIONS.has(tok.upper) &&
        nextTok &&
        nextTok.type === "symbol" &&
        nextTok.value === "("
      ) {
        throw new SqlGuardError(
          "FORBIDDEN_FUNCTION",
          `Blocked dangerous database function '${tok.upper}()'.`,
          tok.upper
        );
      }

      if (depth === 0 && tok.upper === "SELECT") {
        hasTopLevelSelect = true;
      }
    }
  }

  // Validate WITH CTE terminates in a top-level SELECT
  if (first.upper === "WITH" && !hasTopLevelSelect) {
    throw new SqlGuardError(
      "INVALID_CTE",
      "WITH (CTE) queries must contain a top-level SELECT statement."
    );
  }

  // Validate EXPLAIN wraps a SELECT or WITH query
  if (first.upper === "EXPLAIN") {
    let idx = 1;
    if (
      activeTokens[idx]?.upper === "QUERY" &&
      activeTokens[idx + 1]?.upper === "PLAN"
    ) {
      idx += 2;
    }
    const target = activeTokens[idx];
    if (!target || (target.upper !== "SELECT" && target.upper !== "WITH")) {
      throw new SqlGuardError(
        "DISALLOWED_STATEMENT",
        "EXPLAIN may only inspect SELECT or WITH queries.",
        target?.value
      );
    }

    return {
      safe: true,
      originalSql: rawSql,
      normalizedSql: baseSql,
      statementType: "EXPLAIN",
      limitEnforced: false,
      originalLimit: null,
      appliedLimit: null,
      warnings: [],
    };
  }

  // Enforce outer row LIMIT cap for SELECT / WITH queries
  const warnings: string[] = [];
  const limitIdx = findOuterLimitIndex(activeTokens);

  if (limitIdx === -1) {
    warnings.push(`No outer LIMIT found; automatically appended LIMIT ${maxRows}.`);
    return {
      safe: true,
      originalSql: rawSql,
      normalizedSql: `${baseSql} LIMIT ${maxRows}`,
      statementType: first.upper as "SELECT" | "WITH",
      limitEnforced: true,
      originalLimit: null,
      appliedLimit: maxRows,
      warnings,
    };
  }

  // Inspect token immediately after LIMIT (supports `LIMIT N` and `LIMIT offset, count`)
  const firstLimitArg = activeTokens[limitIdx + 1];
  if (!firstLimitArg || firstLimitArg.type !== "number") {
    throw new SqlGuardError(
      "INVALID_LIMIT",
      "Outer LIMIT clause must specify a numeric literal value."
    );
  }

  const maybeComma = activeTokens[limitIdx + 2];
  const isOffsetCommaSyntax = maybeComma?.type === "symbol" && maybeComma.value === ",";
  const countTokenIndex = isOffsetCommaSyntax ? limitIdx + 3 : limitIdx + 1;
  const countToken = activeTokens[countTokenIndex];

  if (!countToken || countToken.type !== "number") {
    throw new SqlGuardError(
      "INVALID_LIMIT",
      "Outer LIMIT clause must specify a numeric row count."
    );
  }

  const originalLimit = Number.parseInt(countToken.value, 10);
  if (!Number.isFinite(originalLimit) || originalLimit < 0) {
    throw new SqlGuardError("INVALID_LIMIT", "LIMIT value must be a non-negative integer.");
  }

  if (originalLimit > maxRows) {
    // Reconstruct query with clamped row count using safe token reconstruction
    const rebuiltTokens = activeTokens.map((tok, idx) =>
      idx === countTokenIndex ? String(maxRows) : tok.value
    );
    const clampedSql = rebuildSqlFromTokens(rebuiltTokens);
    warnings.push(
      `Requested LIMIT ${originalLimit} exceeded maxRows (${maxRows}); clamped to LIMIT ${maxRows}.`
    );
    return {
      safe: true,
      originalSql: rawSql,
      normalizedSql: clampedSql,
      statementType: first.upper as "SELECT" | "WITH",
      limitEnforced: true,
      originalLimit,
      appliedLimit: maxRows,
      warnings,
    };
  }

  return {
    safe: true,
    originalSql: rawSql,
    normalizedSql: baseSql,
    statementType: first.upper as "SELECT" | "WITH",
    limitEnforced: false,
    originalLimit,
    appliedLimit: originalLimit,
    warnings,
  };
}

function rebuildSqlFromTokens(values: string[]): string {
  let out = "";
  for (let i = 0; i < values.length; i += 1) {
    const cur = values[i];
    const prev = i > 0 ? values[i - 1] : "";
    const noSpaceBefore = cur === "," || cur === ")" || cur === ".";
    const noSpaceAfterPrev = prev === "(" || prev === "." || prev === "";
    if (!noSpaceBefore && !noSpaceAfterPrev) {
      out += " ";
    }
    out += cur;
  }
  return out.trim();
}
