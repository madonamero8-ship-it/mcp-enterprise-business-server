---
name: mcp-enterprise-business-server
description: Connect AI agents (Claude Desktop, Cursor, Codex, Antigravity) to a zero-runtime-dependency Model Context Protocol (MCP) stdio server providing strictly read-only SQLite querying, sandboxed RFC 4180 CSV statistical profiling, Arabic/English BM25 Markdown knowledge base search, and SSRF-protected HMAC-SHA256 n8n/webhook dispatching. Use when an agent needs governed enterprise database queries, CSV outlier analysis, bilingual Arabic/English SOP retrieval, or signed webhook automation via MCP JSON-RPC 2.0.
license: MIT
metadata:
  author: Ibrahim Elghazaly (AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy)
  version: "1.0.0"
  repository: https://github.com/madonamero8-ship-it/mcp-enterprise-business-server
  homepage: https://tantajobs.com/projects
  youtube: https://www.youtube.com/@LearnAIAcademyAr
  tags:
    - mcp
    - model-context-protocol
    - enterprise-ai
    - sqlite-readonly
    - csv-profiler
    - arabic-search
    - n8n-webhooks
    - zero-dependencies
---

# MCP Enterprise Business Server

Zero-runtime-dependency TypeScript **Model Context Protocol (MCP)** server over **JSON-RPC 2.0 stdio** (protocol `2024-11-05`) engineered for safe enterprise tool execution across databases, spreadsheets, bilingual Arabic/English SOPs, and n8n webhooks.

## When to Use This Skill

Trigger this skill when the user wants to:
- Configure, run, or call an MCP server giving Claude Desktop, Cursor, Codex, or Antigravity safe enterprise tools.
- Execute **read-only SQL** queries (`SELECT`, `WITH ... SELECT`, `EXPLAIN`) against an enterprise SQLite database with automatic `LIMIT` clamping.
- Profile local or inline **CSV/TSV datasets** (mean, median, stdDev, p25/p75/p95 percentiles, IQR outliers, duplicate rows, Arabic UTF-8 headers/values).
- Search local **Arabic and English Markdown SOPs / policies** (`kb://<doc>.md`) with Arabic orthographic normalization and BM25/TF-IDF section ranking.
- Build, sign (`HMAC-SHA256`), dry-run, or dispatch allowlisted **n8n / enterprise webhooks**.

Do **not** use this skill to execute write SQL statements (`INSERT`, `UPDATE`, `DELETE`, `DROP`), read files outside `MCP_DATA_DIR`/`MCP_KNOWLEDGE_DIR`, or hit non-HTTPS / private-IP webhook endpoints.

## Prerequisites & Setup

- **Runtime:** Node.js `>= 22.5.0` (uses built-in `node:sqlite`, `node:crypto`, zero runtime npm dependencies).
- **Install, build, seed demo DB, and verify tests:**
  ```bash
  npm install
  npm run build
  node dist/server.js --seed-demo
  npm test
  ```

### Required / Optional Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_SQLITE_DB_PATH` | _(unset)_ | Path to SQLite DB opened in `{ readOnly: true }` mode |
| `MCP_SQL_MAX_ROWS` | `100` | Default row cap injected/clamped into SQL queries (hard ceiling `1000`) |
| `MCP_KNOWLEDGE_DIR` | `./data/knowledge` | Root directory for Arabic/English `.md`/`.mdx`/`.txt` SOP documents |
| `MCP_DATA_DIR` | `./data` | Canonical sandbox directory allowed for `profile_csv_dataset` file reads |
| `MCP_WEBHOOK_ALLOWLIST` | `hooks.n8n.cloud,automation.tantajobs.com` | Comma-separated allowed destination hosts (supports `*.domain.com`) |
| `MCP_WEBHOOK_SECRET` | demo secret | Shared secret used to generate `X-MCP-Signature-256` (`HMAC-SHA256`) |
| `MCP_ALLOW_LIVE_WEBHOOKS` | `false` | Must be `"true"` AND tool argument `dryRun: false` to send real HTTP traffic |
| `MCP_WEBHOOK_TIMEOUT_MS` | `8000` | Outbound fetch timeout in milliseconds |

## MCP Client Configuration & Tool Invocation

### MCP Client Registration (`claude_desktop_config.json` / `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "enterprise-business-suite": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/mcp-enterprise-business-server/dist/server.js"],
      "env": {
        "MCP_SQLITE_DB_PATH": "/ABSOLUTE/PATH/TO/mcp-enterprise-business-server/data/enterprise_demo.sqlite",
        "MCP_SQL_MAX_ROWS": "100",
        "MCP_KNOWLEDGE_DIR": "/ABSOLUTE/PATH/TO/mcp-enterprise-business-server/data/knowledge",
        "MCP_DATA_DIR": "/ABSOLUTE/PATH/TO/mcp-enterprise-business-server/data",
        "MCP_WEBHOOK_ALLOWLIST": "hooks.n8n.cloud,automation.tantajobs.com",
        "MCP_WEBHOOK_SECRET": "replace-with-strong-32-byte-random-secret",
        "MCP_ALLOW_LIVE_WEBHOOKS": "false"
      }
    }
  }
}
```

### Supported JSON-RPC 2.0 Methods

- `initialize`, `notifications/initialized`, `ping`
- `tools/list`, `tools/call`
- `resources/list`, `resources/read` (`kb://<filename>` and `schema://sqlite/tables`)

## Input & Output Schemas (MCP Tools)

### 1. `query_readonly_sql`
- **Input:**
  ```json
  {
    "sql": "SELECT b.city, SUM(o.total_egp) AS total_egp FROM sales_orders o JOIN branches b ON b.branch_id = o.branch_id GROUP BY b.city ORDER BY total_egp DESC",
    "maxRows": 50,
    "validateOnly": false
  }
  ```
- **Output (`content[0].text` JSON):** `{ "mode": "sqlite_readonly" | "validate_only" | "guard_only_no_db_configured", "guard": { "normalizedSql": "...", "appliedLimit": 50 }, "rowCount": 4, "rows": [...] }`

### 2. `profile_csv_dataset`
- **Input** (provide either `filePath` inside `MCP_DATA_DIR` OR inline `csvContent`):
  ```json
  {
    "filePath": "samples/sales_q1.csv",
    "delimiter": ",",
    "topK": 5
  }
  ```
- **Output:** Row/column counts, detected delimiter, duplicate row count, per-column inferred type, missingness %, numeric stats (`min`, `max`, `mean`, `median`, `stdDev`, `p25`, `p75`, `p95`, `iqrOutliers`), date ranges, and top-K categorical values.

### 3. `search_knowledge_base`
- **Input:**
  ```json
  {
    "query": "ما هي مدة الضمان وشروط الاستبدال؟",
    "topK": 5,
    "fileFilter": "warranty"
  }
  ```
- **Output:** Ranked list of matching Markdown sections with relative file path, heading, BM25/TF-IDF score, and grounded text excerpts.

### 4. `dispatch_webhook`
- **Input:**
  ```json
  {
    "url": "https://hooks.n8n.cloud/webhook/crm-lead",
    "event": "crm.lead_qualified",
    "payload": { "company": "Acme MENA", "seats": 25 },
    "dryRun": true
  }
  ```
- **Output:** Delivery ID, timestamp, signed headers (`X-MCP-Timestamp`, `X-MCP-Signature-256`, `X-MCP-Delivery-Id`, `X-MCP-Event`), dry-run vs live status, and HTTP response status when live.

## Security & Operational Guardrails

1. **Lexical SQL Guard + Read-Only SQLite (`src/security/sqlGuard.ts`):**
   - Permits only `SELECT`, `WITH ... SELECT`, and `EXPLAIN`.
   - Strips comments, rejects stacked semicolons, CTE write clauses, DDL/DML, `PRAGMA`, and `ATTACH`.
   - Clamps every query to `<= 1000` rows and opens SQLite with `{ readOnly: true }`.
2. **Workspace Path Sandboxing (`src/tools/csvProfiler.ts`, `src/server.ts`):**
   - Canonicalizes paths via `path.resolve` / `path.relative` to block `../` directory traversal on both `profile_csv_dataset` and `resources/read` (`kb://`).
3. **SSRF & Outbound Webhook Protection (`src/tools/webhookDispatcher.ts`):**
   - Enforces `https://`, requires destination host to match `MCP_WEBHOOK_ALLOWLIST`, blocks localhost/private/link-local/cloud metadata IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`), signs every body using `HMAC-SHA256("${timestamp}.${rawBody}")`, and defaults to `dryRun: true` unless `MCP_ALLOW_LIVE_WEBHOOKS=true` AND `dryRun: false`.
4. **Always inspect schema first:** Call `resources/read` with `uri: "schema://sqlite/tables"` before writing SQL against an unfamiliar SQLite database.

## Concrete Examples

```bash
# 1. Seed demo SQLite DB (Cairo, Tanta, Alexandria, Riyadh branches & orders)
node dist/server.js --seed-demo

# 2. Live stdio JSON-RPC smoke test (initialize -> tools/list -> query_readonly_sql)
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_knowledge_base","arguments":{"query":"سياسة الضمان","topK":3}}}' \
  | MCP_SQLITE_DB_PATH=./data/enterprise_demo.sqlite node dist/server.js
```

## Author & Resources

- **Author:** Ibrahim Elghazaly (AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy)
- **Website:** https://tantajobs.com
- **Projects Portfolio:** https://tantajobs.com/projects
- **YouTube (Learn AI Academy Arabic):** https://www.youtube.com/@LearnAIAcademyAr
- **Repository:** https://github.com/madonamero8-ship-it/mcp-enterprise-business-server
