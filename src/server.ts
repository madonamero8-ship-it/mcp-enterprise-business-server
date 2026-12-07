#!/usr/bin/env node
/**
 * MCP Enterprise Business Server (JSON-RPC 2.0 over stdio)
 *
 * Author: Eng. Ibrahim Elghazaly (م. إبراهيم الغزالي)
 *         AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy
 * Website: https://tantajobs.com/services
 *
 * Implements the Model Context Protocol (MCP) with zero runtime dependencies:
 * - initialize / notifications/initialized / ping
 * - tools/list & tools/call:
 *     1. query_readonly_sql    — Strict read-only SQL guard + node:sqlite readOnly execution
 *     2. profile_csv_dataset   — RFC 4180 CSV parser + numeric/categorical statistical profiler
 *     3. search_knowledge_base — Arabic + English normalized TF-IDF/BM25 local Markdown search
 *     4. dispatch_webhook      — Allowlisted outbound webhook/n8n trigger with HMAC-SHA256 signing
 * - resources/list & resources/read
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

import { guardSql, SqlGuardError } from "./security/sqlGuard.js";
import { profileCsvContent, profileCsvFile } from "./tools/csvProfiler.js";
import { searchKnowledgeBase } from "./tools/knowledgeSearch.js";
import { dispatchWebhook, WebhookSecurityError } from "./tools/webhookDispatcher.js";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface ServerConfig {
  sqliteDbPath?: string;
  sqlMaxRows: number;
  knowledgeDir: string;
  dataDir: string;
  webhookAllowlist: string[];
  webhookSecret: string;
  allowLiveWebhooks: boolean;
  webhookTimeoutMs: number;
}

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = {
  name: "mcp-enterprise-business-server",
  version: "1.0.0",
};

const TOOL_DEFINITIONS = [
  {
    name: "query_readonly_sql",
    description:
      "Validate and execute a strictly read-only SQL query (SELECT, WITH, EXPLAIN) against the configured enterprise SQLite database with automatic row-limit enforcement and SQL injection protection.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "Read-only SQL query (SELECT, WITH ... SELECT, or EXPLAIN).",
        },
        maxRows: {
          type: "integer",
          description: "Maximum rows to return (default from config, capped at 1000).",
          minimum: 1,
          maximum: 1000,
        },
        validateOnly: {
          type: "boolean",
          description: "If true, validates and rewrites the SQL without executing it against SQLite.",
          default: false,
        },
      },
      required: ["sql"],
      additionalProperties: false,
    },
  },
  {
    name: "profile_csv_dataset",
    description:
      "Parse and statistically profile a CSV/TSV business dataset (numeric mean/median/stdDev/percentiles/IQR outliers, categorical top-K distribution, date spans, missingness & duplicate detection).",
    inputSchema: {
      type: "object",
      properties: {
        filePath: {
          type: "string",
          description: "Path to a CSV file inside the allowed MCP_DATA_DIR workspace.",
        },
        csvContent: {
          type: "string",
          description: "Inline CSV text to profile directly instead of reading from disk.",
        },
        delimiter: {
          type: "string",
          description: "Optional explicit delimiter (e.g. ',', ';', '\\t'). Auto-detected if omitted.",
        },
        topK: {
          type: "integer",
          description: "Number of top frequent categorical values to return per column (default 5).",
          minimum: 1,
          maximum: 25,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "search_knowledge_base",
    description:
      "Search local Arabic and English Markdown knowledge base documents (SOPs, warranty policies, handbooks) using Arabic orthographic normalization and BM25/TF-IDF section ranking.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Search query in Arabic, English, or mixed bilingual text.",
        },
        topK: {
          type: "integer",
          description: "Maximum matching sections to return (default 5).",
          minimum: 1,
          maximum: 25,
        },
        fileFilter: {
          type: "string",
          description: "Optional substring filter on document relative paths.",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "dispatch_webhook",
    description:
      "Trigger an allowlisted outbound webhook or n8n automation workflow with SSRF protection, HMAC-SHA256 request signing (X-MCP-Signature-256), and safe dry-run mode.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "HTTPS destination webhook URL matching MCP_WEBHOOK_ALLOWLIST.",
        },
        event: {
          type: "string",
          description: "Event identifier (e.g., 'crm.lead_qualified', 'alert.anomaly_detected').",
        },
        payload: {
          type: "object",
          description: "JSON payload object to send in the signed webhook envelope.",
        },
        dryRun: {
          type: "boolean",
          description: "If true, builds and signs the full request without sending network traffic.",
          default: true,
        },
      },
      required: ["url", "event", "payload"],
      additionalProperties: false,
    },
  },
] as const;

/**
 * Seeds a realistic sample enterprise SQLite database (Egypt/MENA branches, products, sales orders)
 * for quick local verification and interactive demos.
 */
export function seedDemoDatabase(dbPath: string): void {
  const dir = path.dirname(dbPath);
  fs.mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE IF NOT EXISTS branches (
        branch_id INTEGER PRIMARY KEY,
        branch_code TEXT NOT NULL UNIQUE,
        branch_name_ar TEXT NOT NULL,
        city TEXT NOT NULL,
        region TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS products (
        sku TEXT PRIMARY KEY,
        product_name TEXT NOT NULL,
        category TEXT NOT NULL,
        unit_price_egp REAL NOT NULL,
        warranty_months INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sales_orders (
        order_id INTEGER PRIMARY KEY,
        order_date TEXT NOT NULL,
        branch_id INTEGER NOT NULL REFERENCES branches(branch_id),
        sku TEXT NOT NULL REFERENCES products(sku),
        quantity INTEGER NOT NULL,
        total_egp REAL NOT NULL,
        channel TEXT NOT NULL
      );

      INSERT OR IGNORE INTO branches (branch_id, branch_code, branch_name_ar, city, region) VALUES
        (1, 'CAI-01', 'فرع القاهرة الرئيسي', 'Cairo', 'Greater Cairo'),
        (2, 'TAN-01', 'فرع طنطا الدلتا', 'Tanta', 'Delta'),
        (3, 'ALX-01', 'فرع الإسكندرية', 'Alexandria', 'Coastal'),
        (4, 'RUH-01', 'فرع الرياض الإقليمي', 'Riyadh', 'GCC');

      INSERT OR IGNORE INTO products (sku, product_name, category, unit_price_egp, warranty_months) VALUES
        ('AC-INV-15', 'Inverter Air Conditioner 1.5HP', 'Cooling', 24500, 60),
        ('TV-QLED-55', 'Smart 4K QLED TV 55 Inch', 'Home Entertainment', 21900, 36),
        ('REF-NF-450', 'No-Frost Digital Refrigerator 450L', 'Kitchen Appliances', 31200, 120),
        ('WSH-FL-8K', 'Front-Load Smart Washer 8KG', 'Laundry', 18750, 60);

      INSERT OR IGNORE INTO sales_orders (order_id, order_date, branch_id, sku, quantity, total_egp, channel) VALUES
        (1001, '2026-01-12', 1, 'AC-INV-15', 3, 73500, 'Showroom'),
        (1002, '2026-01-18', 2, 'TV-QLED-55', 2, 43800, 'Online'),
        (1003, '2026-02-04', 1, 'REF-NF-450', 1, 31200, 'WhatsApp'),
        (1004, '2026-02-15', 3, 'WSH-FL-8K', 4, 75000, 'B2B'),
        (1005, '2026-03-02', 4, 'AC-INV-15', 5, 122500, 'B2B'),
        (1006, '2026-03-19', 2, 'REF-NF-450', 2, 62400, 'Showroom');
    `);
  } finally {
    db.close();
  }
}

export function loadConfigFromEnv(cwd = process.cwd()): ServerConfig {
  const allowlistRaw =
    process.env.MCP_WEBHOOK_ALLOWLIST ?? "hooks.n8n.cloud,automation.tantajobs.com";
  return {
    sqliteDbPath: process.env.MCP_SQLITE_DB_PATH
      ? path.resolve(cwd, process.env.MCP_SQLITE_DB_PATH)
      : undefined,
    sqlMaxRows: Number.parseInt(process.env.MCP_SQL_MAX_ROWS ?? "100", 10) || 100,
    knowledgeDir: path.resolve(cwd, process.env.MCP_KNOWLEDGE_DIR ?? "./data/knowledge"),
    dataDir: path.resolve(cwd, process.env.MCP_DATA_DIR ?? "./data"),
    webhookAllowlist: allowlistRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    webhookSecret:
      process.env.MCP_WEBHOOK_SECRET ?? "learn-ai-academy-demo-signing-secret",
    allowLiveWebhooks: process.env.MCP_ALLOW_LIVE_WEBHOOKS === "true",
    webhookTimeoutMs: Number.parseInt(process.env.MCP_WEBHOOK_TIMEOUT_MS ?? "8000", 10) || 8000,
  };
}

export class EnterpriseMcpServer {
  private readonly config: ServerConfig;

  constructor(config: ServerConfig) {
    this.config = config;
  }

  /**
   * Handles a single parsed JSON-RPC 2.0 request or notification.
   * Returns `null` for notifications (requests without an `id`).
   */
  public async handleMessage(message: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: message?.id ?? null,
        error: {
          code: -32600,
          message: "Invalid Request: expected JSON-RPC 2.0 object with string 'method'.",
        },
      };
    }

    const isNotification = message.id === undefined;
    const id = message.id ?? null;

    if (message.method === "notifications/initialized" || message.method === "notifications/cancelled") {
      return null;
    }

    try {
      let result: unknown;
      switch (message.method) {
        case "initialize":
          result = {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: SERVER_INFO,
            instructions:
              "Enterprise Business MCP Server by Eng. Ibrahim Elghazaly (Learn AI Academy). " +
              "All SQL queries are enforced read-only, CSV reads are sandboxed to MCP_DATA_DIR, " +
              "and outbound webhooks require host allowlisting and HMAC-SHA256 signing.",
          };
          break;

        case "ping":
          result = {};
          break;

        case "tools/list":
          result = { tools: TOOL_DEFINITIONS };
          break;

        case "tools/call":
          result = await this.handleToolCall(message.params ?? {});
          break;

        case "resources/list":
          result = await this.handleResourcesList();
          break;

        case "resources/read":
          result = await this.handleResourceRead(message.params ?? {});
          break;

        default:
          if (isNotification) return null;
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32601,
              message: `Method not found: '${message.method}'.`,
            },
          };
      }

      if (isNotification) return null;
      return { jsonrpc: "2.0", id, result };
    } catch (err) {
      if (isNotification) return null;
      const msg = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32603,
          message: msg,
        },
      };
    }
  }

  private async handleToolCall(params: Record<string, unknown>): Promise<{
    content: Array<{ type: "text"; text: string }>;
    isError?: boolean;
  }> {
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};

    try {
      let payload: unknown;

      switch (toolName) {
        case "query_readonly_sql":
          payload = this.runReadOnlySqlTool(args);
          break;

        case "profile_csv_dataset":
          payload = await this.runCsvProfilerTool(args);
          break;

        case "search_knowledge_base":
          payload = await this.runKnowledgeSearchTool(args);
          break;

        case "dispatch_webhook":
          payload = await this.runWebhookTool(args);
          break;

        default:
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: `Unknown tool: '${toolName}'` }) }],
          };
      }

      return {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      };
    } catch (err) {
      const errorObj: Record<string, unknown> = {
        error: err instanceof Error ? err.message : String(err),
      };
      if (err instanceof SqlGuardError || err instanceof WebhookSecurityError) {
        errorObj.code = err.code;
      }
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(errorObj, null, 2) }],
      };
    }
  }

  private runReadOnlySqlTool(args: Record<string, unknown>): unknown {
    const sql = typeof args.sql === "string" ? args.sql : "";
    const maxRows =
      typeof args.maxRows === "number" ? args.maxRows : this.config.sqlMaxRows;
    const validateOnly = args.validateOnly === true;

    const guardResult = guardSql(sql, { maxRows, hardMaxRows: 1000 });

    if (validateOnly || !this.config.sqliteDbPath) {
      return {
        mode: validateOnly ? "validate_only" : "guard_only_no_db_configured",
        guard: guardResult,
        rows: [],
        rowCount: 0,
      };
    }

    if (!fs.existsSync(this.config.sqliteDbPath)) {
      throw new Error(
        `Configured SQLite database does not exist at '${this.config.sqliteDbPath}'.`
      );
    }

    const db = new DatabaseSync(this.config.sqliteDbPath, { readOnly: true });
    try {
      const stmt = db.prepare(guardResult.normalizedSql);
      const rows = stmt.all();
      return {
        mode: "sqlite_readonly",
        guard: guardResult,
        rowCount: rows.length,
        rows,
      };
    } finally {
      db.close();
    }
  }

  private async runCsvProfilerTool(args: Record<string, unknown>): Promise<unknown> {
    const delimiter = typeof args.delimiter === "string" ? args.delimiter : undefined;
    const topK = typeof args.topK === "number" ? args.topK : 5;

    if (typeof args.csvContent === "string" && args.csvContent.trim().length > 0) {
      return profileCsvContent(args.csvContent, "inline_csv", { delimiter, topK });
    }

    if (typeof args.filePath === "string" && args.filePath.trim().length > 0) {
      const targetPath = path.isAbsolute(args.filePath)
        ? args.filePath
        : path.resolve(this.config.dataDir, args.filePath);
      return profileCsvFile(targetPath, {
        delimiter,
        topK,
        allowedBaseDir: this.config.dataDir,
      });
    }

    throw new Error("Either 'filePath' or 'csvContent' must be provided.");
  }

  private async runKnowledgeSearchTool(args: Record<string, unknown>): Promise<unknown> {
    const query = typeof args.query === "string" ? args.query : "";
    const topK = typeof args.topK === "number" ? args.topK : 5;
    const fileFilter = typeof args.fileFilter === "string" ? args.fileFilter : undefined;

    return searchKnowledgeBase(this.config.knowledgeDir, query, { topK, fileFilter });
  }

  private async runWebhookTool(args: Record<string, unknown>): Promise<unknown> {
    const url = typeof args.url === "string" ? args.url : "";
    const event = typeof args.event === "string" ? args.event : "";
    const payload =
      args.payload && typeof args.payload === "object"
        ? (args.payload as Record<string, unknown>)
        : {};
    const dryRun = typeof args.dryRun === "boolean" ? args.dryRun : undefined;

    return dispatchWebhook(
      { url, event, payload, dryRun },
      {
        allowlist: this.config.webhookAllowlist,
        signingSecret: this.config.webhookSecret,
        allowLiveRequests: this.config.allowLiveWebhooks,
        timeoutMs: this.config.webhookTimeoutMs,
      }
    );
  }

  private async handleResourcesList(): Promise<{
    resources: Array<{ uri: string; name: string; mimeType: string; description: string }>;
  }> {
    const resources: Array<{
      uri: string;
      name: string;
      mimeType: string;
      description: string;
    }> = [];

    if (fs.existsSync(this.config.knowledgeDir)) {
      const kbEntries = await fsp.readdir(this.config.knowledgeDir, { withFileTypes: true });
      for (const entry of kbEntries) {
        if (entry.isFile() && /\.(md|mdx|txt)$/i.test(entry.name)) {
          resources.push({
            uri: `kb://${entry.name}`,
            name: entry.name,
            mimeType: "text/markdown",
            description: `Enterprise knowledge base document: ${entry.name}`,
          });
        }
      }
    }

    if (this.config.sqliteDbPath && fs.existsSync(this.config.sqliteDbPath)) {
      resources.push({
        uri: "schema://sqlite/tables",
        name: "SQLite Enterprise Schema",
        mimeType: "application/json",
        description: "Read-only list of SQLite tables and CREATE TABLE DDL definitions.",
      });
    }

    return { resources };
  }

  private async handleResourceRead(params: Record<string, unknown>): Promise<{
    contents: Array<{ uri: string; mimeType: string; text: string }>;
  }> {
    const uri = typeof params.uri === "string" ? params.uri : "";

    if (uri.startsWith("kb://")) {
      const fileName = uri.slice("kb://".length);
      const resolved = path.resolve(this.config.knowledgeDir, fileName);
      const rel = path.relative(path.resolve(this.config.knowledgeDir), resolved);
      if (rel.startsWith("..") || path.isAbsolute(rel)) {
        throw new Error(`Access denied for resource URI: ${uri}`);
      }
      const text = await fsp.readFile(resolved, "utf8");
      return {
        contents: [{ uri, mimeType: "text/markdown", text }],
      };
    }

    if (uri === "schema://sqlite/tables" && this.config.sqliteDbPath && fs.existsSync(this.config.sqliteDbPath)) {
      const db = new DatabaseSync(this.config.sqliteDbPath, { readOnly: true });
      try {
        const rows = db
          .prepare(
            "SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name"
          )
          .all();
        return {
          contents: [{ uri, mimeType: "application/json", text: JSON.stringify(rows, null, 2) }],
        };
      } finally {
        db.close();
      }
    }

    throw new Error(`Resource not found: '${uri}'`);
  }

  /**
   * Starts reading newline-delimited JSON-RPC 2.0 messages from stdin and writing responses to stdout.
   */
  public startStdio(): void {
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
    });

    rl.on("line", async (rawLine: string) => {
      const line = rawLine.trim();
      if (!line) return;

      let parsed: JsonRpcRequest;
      try {
        parsed = JSON.parse(line) as JsonRpcRequest;
      } catch {
        const errResponse: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON payload." },
        };
        process.stdout.write(`${JSON.stringify(errResponse)}\n`);
        return;
      }

      const response = await this.handleMessage(parsed);
      if (response !== null) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    });

    rl.on("close", () => {
      process.stderr.write("[mcp-enterprise-business-server] stdin closed; shutting down.\n");
    });
  }
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const config = loadConfigFromEnv();
  if (process.argv.includes("--seed-demo")) {
    const targetDb = config.sqliteDbPath ?? path.resolve(process.cwd(), "./data/enterprise_demo.sqlite");
    seedDemoDatabase(targetDb);
    process.stderr.write(`[mcp-enterprise-business-server] Demo SQLite DB seeded at ${targetDb}\n`);
    process.exit(0);
  }
  const server = new EnterpriseMcpServer(config);
  server.startStdio();
}
