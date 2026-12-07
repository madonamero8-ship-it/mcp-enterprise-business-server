import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { guardSql, SqlGuardError } from "../dist/security/sqlGuard.js";
import { profileCsvContent, profileCsvFile } from "../dist/tools/csvProfiler.js";
import { searchKnowledgeBase, normalizeText } from "../dist/tools/knowledgeSearch.js";
import {
  dispatchWebhook,
  verifyWebhookSignature,
  WebhookSecurityError,
} from "../dist/tools/webhookDispatcher.js";
import { EnterpriseMcpServer, seedDemoDatabase } from "../dist/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

// ============================================================================
// 1. SQL Guard Security & Query Normalization Tests
// ============================================================================

test("sqlGuard blocks DDL, DML, PRAGMA, ATTACH, stacked injection & CTE writes", () => {
  const maliciousQueries = [
    "DROP TABLE sales_orders",
    "DELETE FROM sales_orders WHERE order_id = 1",
    "UPDATE products SET unit_price_egp = 0",
    "INSERT INTO branches VALUES (99, 'X', 'X', 'X', 'X')",
    "ALTER TABLE products ADD COLUMN hacked TEXT",
    "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
    "PRAGMA table_info(sales_orders)",
    "SELECT * FROM sales_orders; DROP TABLE products;",
    "/* harmless */ DELETE FROM branches",
    "WITH x AS (DELETE FROM sales_orders RETURNING *) SELECT * FROM x",
    "SELECT load_extension('/tmp/evil.so')",
    "SELECT * INTO OUTFILE '/tmp/dump.csv' FROM sales_orders",
    "   -- only a comment",
  ];

  for (const sql of maliciousQueries) {
    assert.throws(
      () => guardSql(sql, { maxRows: 50 }),
      (err) => err instanceof SqlGuardError,
      `Expected malicious SQL to be blocked: ${sql}`
    );
  }
});

test("sqlGuard allows valid SELECT/WITH/EXPLAIN, preserves literals, and enforces row limits", () => {
  // Valid SELECT without LIMIT gets LIMIT automatically appended
  const res1 = guardSql("SELECT order_id, total_egp FROM sales_orders WHERE channel = 'DROP'", {
    maxRows: 50,
  });
  assert.equal(res1.safe, true);
  assert.equal(res1.statementType, "SELECT");
  assert.equal(res1.limitEnforced, true);
  assert.equal(res1.appliedLimit, 50);
  assert.match(res1.normalizedSql, /LIMIT 50$/);

  // Valid SELECT with excessive LIMIT gets clamped down to maxRows
  const res2 = guardSql("SELECT * FROM products ORDER BY unit_price_egp DESC LIMIT 99999;", {
    maxRows: 25,
  });
  assert.equal(res2.safe, true);
  assert.equal(res2.limitEnforced, true);
  assert.equal(res2.originalLimit, 99999);
  assert.equal(res2.appliedLimit, 25);
  assert.match(res2.normalizedSql, /LIMIT 25$/);

  // Valid WITH CTE
  const res3 = guardSql(
    "WITH totals AS (SELECT branch_id, SUM(total_egp) AS rev FROM sales_orders GROUP BY branch_id) SELECT * FROM totals LIMIT 10",
    { maxRows: 100 }
  );
  assert.equal(res3.safe, true);
  assert.equal(res3.statementType, "WITH");
  assert.equal(res3.limitEnforced, false);
  assert.equal(res3.appliedLimit, 10);

  // Valid EXPLAIN QUERY PLAN
  const res4 = guardSql("EXPLAIN QUERY PLAN SELECT * FROM branches WHERE region = 'Delta'");
  assert.equal(res4.safe, true);
  assert.equal(res4.statementType, "EXPLAIN");
});

// ============================================================================
// 2. CSV Statistical Profiler Tests
// ============================================================================

test("csvProfiler parses quoted fields, Arabic text, numeric stats, outliers & duplicates", async () => {
  const inlineCsv = [
    'الفرع,القيمة,تاريخ,ملاحظات',
    '"القاهرة, الرئيسي",100,2026-01-01,"طلب عادي"',
    '"القاهرة, الرئيسي",110,2026-01-05,"طلب عادي"',
    '"طنطا",105,2026-01-10,"طلب متكرر"',
    '"طنطا",105,2026-01-10,"طلب متكرر"',
    '"الإسكندرية",108,2026-01-15,N/A',
    '"الرياض",120,2026-01-20,"فرع الخليج"',
    '"القاهرة, الرئيسي",5000,2026-01-25,"شحنة فندقية ضخمة"',
  ].join("\n");

  const report = profileCsvContent(inlineCsv, "arabic_sales.csv");
  assert.equal(report.rowCount, 7);
  assert.equal(report.columnCount, 4);
  assert.equal(report.duplicateRowCount, 1);

  const valueCol = report.columns.find((c) => c.name === "القيمة");
  assert.ok(valueCol);
  assert.equal(valueCol.inferredType, "integer");
  assert.ok(valueCol.numeric);
  assert.equal(valueCol.numeric.min, 100);
  assert.equal(valueCol.numeric.max, 5000);
  assert.equal(valueCol.numeric.outlierCount, 1);

  const dateCol = report.columns.find((c) => c.name === "تاريخ");
  assert.ok(dateCol?.date);
  assert.equal(dateCol.date.earliest, "2026-01-01");
  assert.equal(dateCol.date.latest, "2026-01-25");
  assert.equal(dateCol.date.spanDays, 24);

  const notesCol = report.columns.find((c) => c.name === "ملاحظات");
  assert.equal(notesCol?.missingCount, 1);

  // Also test path traversal protection when profiling from disk
  await assert.rejects(
    () =>
      profileCsvFile(path.join(REPO_ROOT, "package.json"), {
        allowedBaseDir: path.join(REPO_ROOT, "data"),
      }),
    /Access denied/
  );
});

// ============================================================================
// 3. Arabic + English Knowledge Base Search Tests
// ============================================================================

test("knowledgeSearch normalizes Arabic orthography and ranks relevant sections accurately", async () => {
  assert.equal(normalizeText("إِسْتِبْدَال الأَجْهِزَة ١٤"), "استبدال الاجهزه 14");

  const kbDir = path.join(REPO_ROOT, "data", "knowledge");

  // Search Arabic with different Alef/Harakat/definite-prefix forms than stored text
  const arResult = await searchKnowledgeBase(kbDir, "شروط ضمان التكييفات واستبدال خلال 14 يوم");
  assert.ok(arResult.results.length >= 1);
  assert.equal(arResult.results[0].file, "warranty_policy_ar.md");
  assert.equal(arResult.results[0].languageHint, "ar");
  assert.ok(arResult.results[0].score > 0);

  // Search English SOP
  const enResult = await searchKnowledgeBase(kbDir, "HMAC-SHA256 webhook allowlist n8n");
  assert.ok(enResult.results.length >= 1);
  assert.equal(enResult.results[0].file, "ai_automation_sop_en.md");
  assert.ok(enResult.results[0].matchedTerms.includes("webhook"));
});

// ============================================================================
// 4. Outbound Webhook Allowlist, SSRF Guard & HMAC-SHA256 Signing Tests
// ============================================================================

test("webhookDispatcher enforces allowlist, blocks SSRF, signs with HMAC-SHA256 & verifies cleanly", async () => {
  const secret = "super-secure-enterprise-hmac-secret-2026";
  const config = {
    allowlist: ["*.n8n.cloud", "automation.tantajobs.com"],
    signingSecret: secret,
    allowLiveRequests: false,
  };

  // Non-allowlisted host blocked
  await assert.rejects(
    () =>
      dispatchWebhook(
        { url: "https://evil.example.com/hook", event: "lead.created", payload: { id: 1 } },
        config
      ),
    (err) => err instanceof WebhookSecurityError && err.code === "HOST_NOT_ALLOWLISTED"
  );

  // Cloud metadata SSRF IP blocked
  await assert.rejects(
    () =>
      dispatchWebhook(
        {
          url: "https://169.254.169.254/latest/meta-data/",
          event: "ssrf.probe",
          payload: {},
        },
        config
      ),
    (err) => err instanceof WebhookSecurityError && err.code === "SSRF_BLOCKED"
  );

  // Plain HTTP rejected
  await assert.rejects(
    () =>
      dispatchWebhook(
        { url: "http://hooks.n8n.cloud/webhook/abc", event: "lead.created", payload: {} },
        config
      ),
    (err) => err instanceof WebhookSecurityError && err.code === "DISALLOWED_PROTOCOL"
  );

  // Valid wildcard allowlisted URL in dry-run mode signs deterministically
  const fixedTs = 1765140000;
  const dry = await dispatchWebhook(
    {
      url: "https://tenant.n8n.cloud/webhook/crm-intake",
      event: "crm.lead_qualified",
      payload: { customer: "أحمد محمود", budgetEgp: 45000 },
      dryRun: true,
      timestampSec: fixedTs,
    },
    config
  );

  assert.equal(dry.dryRun, true);
  assert.equal(dry.dispatched, false);
  assert.match(dry.signatureHeader, /^sha256=[a-f0-9]{64}$/);
  assert.equal(
    verifyWebhookSignature(dry.body, secret, fixedTs, dry.signatureHeader, 300, fixedTs + 10),
    true
  );
  // Tampered body must fail constant-time signature verification
  assert.equal(
    verifyWebhookSignature(
      dry.body.replace("45000", "999999"),
      secret,
      fixedTs,
      dry.signatureHeader,
      300,
      fixedTs + 10
    ),
    false
  );
});

// ============================================================================
// 5. Full JSON-RPC 2.0 MCP Roundtrip Tests (In-Process + Live Stdio Child Process)
// ============================================================================

test("EnterpriseMcpServer handles full JSON-RPC 2.0 roundtrip over stdio with real SQLite execution", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-enterprise-test-"));
  const dbPath = path.join(tmpDir, "enterprise.sqlite");
  seedDemoDatabase(dbPath);

  try {
    // Part A: Direct in-process handleMessage check
    const server = new EnterpriseMcpServer({
      sqliteDbPath: dbPath,
      sqlMaxRows: 50,
      knowledgeDir: path.join(REPO_ROOT, "data", "knowledge"),
      dataDir: path.join(REPO_ROOT, "data"),
      webhookAllowlist: ["hooks.n8n.cloud"],
      webhookSecret: "test-hmac-secret-123456",
      allowLiveWebhooks: false,
      webhookTimeoutMs: 5000,
    });

    const initRes = await server.handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
    assert.equal(initRes?.result?.serverInfo?.name, "mcp-enterprise-business-server");

    const notifRes = await server.handleMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    assert.equal(notifRes, null);

    // Part B: Full live stdio child-process roundtrip against compiled dist/server.js
    const child = spawn(process.execPath, [path.join(REPO_ROOT, "dist", "server.js")], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        MCP_SQLITE_DB_PATH: dbPath,
        MCP_KNOWLEDGE_DIR: path.join(REPO_ROOT, "data", "knowledge"),
        MCP_DATA_DIR: path.join(REPO_ROOT, "data"),
        MCP_WEBHOOK_ALLOWLIST: "hooks.n8n.cloud",
        MCP_WEBHOOK_SECRET: "stdio-secret-2026-test",
        MCP_ALLOW_LIVE_WEBHOOKS: "false",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const requests = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "test-harness", version: "1.0" } } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "resources/list" },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "query_readonly_sql",
          arguments: {
            sql: "SELECT b.city, SUM(s.total_egp) AS revenue FROM sales_orders s JOIN branches b ON b.branch_id = s.branch_id GROUP BY b.city ORDER BY revenue DESC",
          },
        },
      },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "query_readonly_sql",
          arguments: { sql: "DROP TABLE sales_orders" },
        },
      },
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "profile_csv_dataset",
          arguments: { filePath: "samples/sales_q1.csv" },
        },
      },
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "search_knowledge_base",
          arguments: { query: "ضمان الثلاجات النوفروست" },
        },
      },
      {
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: {
          name: "dispatch_webhook",
          arguments: {
            url: "https://hooks.n8n.cloud/webhook/enterprise-alerts",
            event: "sales.daily_digest",
            payload: { topCity: "Riyadh" },
            dryRun: true,
          },
        },
      },
    ];

    const responsesPromise = new Promise((resolve, reject) => {
      let stdoutBuf = "";
      let stderrBuf = "";
      child.stdout.on("data", (chunk) => {
        stdoutBuf += chunk.toString("utf8");
      });
      child.stderr.on("data", (chunk) => {
        stderrBuf += chunk.toString("utf8");
      });
      child.on("error", reject);
      child.on("close", (code) => {
        if (code !== 0) {
          reject(new Error(`Server exited with code ${code}: ${stderrBuf}`));
          return;
        }
        const parsed = stdoutBuf
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => JSON.parse(line));
        resolve(parsed);
      });
    });

    for (const req of requests) {
      child.stdin.write(`${JSON.stringify(req)}\n`);
    }
    child.stdin.end();

    const responses = await responsesPromise;
    assert.equal(responses.length, 8); // 9 messages minus 1 notification = 8 JSON-RPC responses

    const byId = new Map(responses.map((r) => [r.id, r]));

    // initialize
    assert.equal(byId.get(1).result.protocolVersion, "2024-11-05");

    // tools/list
    const toolNames = byId.get(2).result.tools.map((t) => t.name);
    assert.deepEqual(toolNames, [
      "query_readonly_sql",
      "profile_csv_dataset",
      "search_knowledge_base",
      "dispatch_webhook",
    ]);

    // resources/list
    const resourceUris = byId.get(3).result.resources.map((r) => r.uri);
    assert.ok(resourceUris.includes("kb://warranty_policy_ar.md"));
    assert.ok(resourceUris.includes("schema://sqlite/tables"));

    // valid SQL execution over real SQLite
    const sqlCall = byId.get(4).result;
    assert.notEqual(sqlCall.isError, true);
    const sqlPayload = JSON.parse(sqlCall.content[0].text);
    assert.equal(sqlPayload.mode, "sqlite_readonly");
    assert.equal(sqlPayload.rowCount, 4);
    assert.equal(sqlPayload.rows[0].city, "Riyadh");
    assert.equal(sqlPayload.rows[0].revenue, 122500);

    // blocked SQL injection returns isError: true
    const blockedSql = byId.get(5).result;
    assert.equal(blockedSql.isError, true);
    assert.match(blockedSql.content[0].text, /DISALLOWED_STATEMENT|FORBIDDEN_KEYWORD/);

    // CSV profiler on workspace file
    const csvPayload = JSON.parse(byId.get(6).result.content[0].text);
    assert.equal(csvPayload.rowCount, 8);
    assert.equal(csvPayload.columnCount, 8);

    // Arabic knowledge search
    const kbPayload = JSON.parse(byId.get(7).result.content[0].text);
    assert.ok(kbPayload.results.length >= 1);
    assert.equal(kbPayload.results[0].file, "warranty_policy_ar.md");

    // Signed dry-run webhook
    const whPayload = JSON.parse(byId.get(8).result.content[0].text);
    assert.equal(whPayload.dryRun, true);
    assert.match(whPayload.signatureHeader, /^sha256=[a-f0-9]{64}$/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
