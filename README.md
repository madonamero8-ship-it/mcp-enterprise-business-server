# 🔌 MCP Enterprise Business Server — USB-C for Enterprise AI

### خادم Model Context Protocol (MCP) مؤسسي جاهز للإنتاج — لربط Claude و ChatGPT و Cursor بقواعد البيانات وملفات الأعمال والأنظمة الداخلية بأمان كامل

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-22.5%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-Zero-brightgreen.svg)](#architecture)
[![Learn AI Academy](https://img.shields.io/badge/Learn%20AI%20Academy-tantajobs.com-FF6B00)](https://tantajobs.com/services)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-madonamero8-ship-it-mcp-enterprise-business-server-ac4cf603/badge.svg)](https://www.tensorblock.co/mcp/servers/github-madonamero8-ship-it-mcp-enterprise-business-server-ac4cf603)

> **Built & Maintained by Eng. Ibrahim Elghazaly (م. إبراهيم الغزالي)**  
> **AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy**  
> 🌐 [tantajobs.com](https://tantajobs.com) · 🏢 [Enterprise AI Services](https://tantajobs.com/services) · 🎓 [Live Workshops](https://tantajobs.com/workshops) · 💬 [WhatsApp: +20 109 803 0332](https://wa.me/201098030332)

---

## 🎯 Why "USB-C for Enterprise AI"? | لماذا نسميه "منفذ USB-C للذكاء الاصطناعي المؤسسي"؟

Connecting LLMs (**Claude Desktop**, **Cursor**, **ChatGPT**, **Antigravity**) directly to enterprise databases, spreadsheets, internal Arabic/English SOPs, and **n8n** workflows shouldn't require brittle glue scripts or dangerous raw database credentials.

**`mcp-enterprise-business-server`** is a **zero-runtime-dependency TypeScript MCP server** communicating over standard **JSON-RPC 2.0 stdio** with defense-in-depth enterprise guardrails:

1. **`query_readonly_sql`** — Strict lexical/token SQL guard (`src/security/sqlGuard.ts`) allowing **only** `SELECT`, `WITH ... SELECT`, and `EXPLAIN`, blocking DDL/DML/PRAGMA/ATTACH/stacked-statement injection, enforcing automatic row-limit caps, and executing via Node's built-in `node:sqlite` opened in **`readOnly: true`** mode.
2. **`profile_csv_dataset`** — Full RFC 4180 CSV parser & statistical profiler (`src/tools/csvProfiler.ts`) supporting UTF-8 Arabic headers/values, automatic delimiter detection, numeric percentiles & IQR outlier detection, date range analysis, duplicate row checks, and workspace sandboxing.
3. **`search_knowledge_base`** — Bilingual **Arabic + English** local Markdown knowledge base search engine (`src/tools/knowledgeSearch.ts`) featuring Arabic orthographic normalization (Tashkeel/Harakat stripping, Alef/Teh Marbuta/Alef Maksura unification, Arabic-Indic digit conversion, definite-article `ال` stemming) + BM25/TF-IDF section ranking.
4. **`dispatch_webhook`** — Allowlisted outbound webhook & **n8n** automation dispatcher (`src/tools/webhookDispatcher.ts`) with HTTPS enforcement, SSRF private/metadata IP blocking, **HMAC-SHA256** signing (`X-MCP-Signature-256`), constant-time verification helper, and safe **dry-run mode** by default.

<div dir="rtl">

### باختصار بالعربية
هذا المشروع يوفر **خادم MCP حقيقي وجاهز للعمل داخل الشركات** بدون أي مكتبات تشغيل خارجية (Zero Runtime Dependencies)، بحيث تقدر تربط **Claude Desktop** أو **Cursor** أو **Antigravity** ببيانات شركتك عبر 4 أدوات مؤمّنة بالكامل:
- **استعلامات SQL للقراءة فقط (`query_readonly_sql`)**: حارس برمجي يمنع أي أوامر حذف أو تعديل (`DROP / DELETE / UPDATE / INSERT / PRAGMA`) ويجبر سقف صفوف آمن.
- **محلل بيانات CSV/Excel إحصائي (`profile_csv_dataset`)**: يكتشف القيم الشاذة (Outliers)، الصفوف المكررة، القيم المفقودة، والتوزيعات الإحصائية مع دعم كامل للنصوص والأعمدة العربية.
- **محرك بحث معرفي عربي/إنجليزي (`search_knowledge_base`)**: يبحث داخل ملفات سياسات الشركة وملفات الـ SOPs بصيغة Markdown مع معالجة ذكية لتوحيد الألف والتاء المربوطة وإزالة التشكيل وترتيب النتائج بـ BM25/TF-IDF.
- **مُطلق Webhooks و n8n مؤمّن (`dispatch_webhook`)**: يدعم قائمة النطاقات المسموحة (Allowlist)، منع ثغرات SSRF، التوقيع الرقمي `HMAC-SHA256`، ووضع التجربة الآمن (`dryRun`).

</div>

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Client["Claude Desktop / Cursor / Antigravity"] <-->|"JSON-RPC 2.0 (stdio)"| Server["EnterpriseMcpServer (src/server.ts)"]
    Server --> SQL["query_readonly_sql\n(sqlGuard + node:sqlite readOnly)"]
    Server --> CSV["profile_csv_dataset\n(RFC 4180 + IQR Outliers)"]
    Server --> KB["search_knowledge_base\n(Arabic Norm + BM25/TF-IDF)"]
    Server --> WH["dispatch_webhook\n(Allowlist + SSRF Guard + HMAC-SHA256)"]
    SQL --> DB[("Enterprise SQLite DB\n(Read-Only)")]
    CSV --> Files[("Workspace CSVs\n(Sandboxed Dir)")]
    KB --> Docs[("Arabic/EN Markdown\nSOPs & Policies")]
    WH --> N8N["n8n / Enterprise Webhooks"]
```

---

## ⚡ Quick Start

### 1. Clone, Install, Build & Verify Tests

```bash
git clone https://github.com/madonamero8-ship-it/mcp-enterprise-business-server.git
cd mcp-enterprise-business-server
npm install
npm run build

# Seed the included demo enterprise SQLite database (Cairo, Tanta, Alexandria, Riyadh)
node dist/server.js --seed-demo

# Run the full automated test suite (SQL guard, CSV, Arabic search, HMAC webhooks, live stdio roundtrip)
npm test
```

### 2. Configure with Claude Desktop / Cursor / Antigravity

Copy [`claude_desktop_config.example.json`](claude_desktop_config.example.json) into your client's MCP configuration file:

- **Claude Desktop (macOS)**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Claude Desktop (Windows)**: `%APPDATA%\Claude\claude_desktop_config.json`
- **Cursor**: `.cursor/mcp.json`
- **Antigravity**: `~/.gemini/antigravity/mcp_config.json`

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
        "MCP_WEBHOOK_SECRET": "replace-with-your-32-byte-secret",
        "MCP_ALLOW_LIVE_WEBHOOKS": "false"
      }
    }
  }
}
```

### 3. Docker Deployment

```bash
docker build -t mcp-enterprise-business-server .
docker run -i --rm \
  -e MCP_ALLOW_LIVE_WEBHOOKS=false \
  -v "$(pwd)/data:/app/data:ro" \
  mcp-enterprise-business-server
```

---

## 🧰 MCP Tools & Resources Reference

| Tool / Resource | Purpose | Built-in Security Guardrails |
| :--- | :--- | :--- |
| `query_readonly_sql` | Execute read-only business analytics queries (`SELECT`, `WITH`, `EXPLAIN`) | Lexical/token guard blocks DDL/DML/PRAGMA/ATTACH/stacked `;`, strips obfuscated comments, clamps `LIMIT`, opens SQLite `readOnly: true` |
| `profile_csv_dataset` | Statistical profiling of CSV/TSV datasets (mean, median, p25/p75/p95, IQR outliers, duplicates) | Enforces `MCP_DATA_DIR` canonical path sandbox to prevent directory traversal (`../`) |
| `search_knowledge_base` | Arabic + English Markdown SOP & policy retrieval with BM25/TF-IDF ranking | Read-only scoped directory traversal, ignores dotfiles & `node_modules` |
| `dispatch_webhook` | Trigger n8n workflows & internal webhooks with signed JSON envelopes | Host allowlist (`*.domain` supported), HTTPS-only, blocks private/cloud-metadata SSRF IPs (`169.254.169.254`, `10/8`, `192.168/16`), `HMAC-SHA256`, safe `dryRun` default |
| `resources/list` & `resources/read` | Exposes `kb://<doc>.md` documents and `schema://sqlite/tables` schema DDL | Strict allowlisted URI routing and path boundary checks |

---

## 🔐 Verifying Webhook Signatures in n8n / Express

Every webhook delivered by `dispatch_webhook` includes:
- `X-MCP-Timestamp`: Unix epoch seconds
- `X-MCP-Signature-256`: `sha256=<HMAC_SHA256(secret, "${timestamp}.${rawBody}")>`
- `X-MCP-Delivery-Id`: Unique UUID for idempotency
- `X-MCP-Event`: Event identifier

You can import `verifyWebhookSignature` directly from `dist/tools/webhookDispatcher.js` to validate payloads with constant-time comparison (`crypto.timingSafeEqual`) and replay-window protection.

---

## 📂 Project Structure

```text
mcp-enterprise-business-server/
├── src/
│   ├── security/
│   │   └── sqlGuard.ts             # Lexical SQL tokenizer, DDL/DML/injection blocker & LIMIT enforcer
│   ├── tools/
│   │   ├── csvProfiler.ts          # RFC 4180 CSV parser & business statistical profiler
│   │   ├── knowledgeSearch.ts      # Arabic + English normalizer & BM25/TF-IDF Markdown search
│   │   └── webhookDispatcher.ts    # Allowlisted SSRF-safe HMAC-SHA256 webhook/n8n dispatcher
│   └── server.ts                   # Zero-dependency JSON-RPC 2.0 stdio MCP server
├── data/
│   ├── knowledge/                  # Sample Arabic warranty policy & English MCP SOP
│   └── samples/sales_q1.csv        # Sample bilingual MENA retail sales dataset
├── tests/
│   └── mcp.test.mjs                # Automated node:test suite (unit + live stdio roundtrip)
├── claude_desktop_config.example.json
├── SKILL.md                        # Standard AI Agent Skill spec (Claude Code / Cursor / Codex / Agensi.io)
├── Dockerfile
├── .env.example
└── tsconfig.json
```

---

## 🤖 Use as an AI Agent Skill (`SKILL.md`)

In addition to direct MCP client registration, this repository includes a standard [`SKILL.md`](SKILL.md) definition compatible with **Claude Code**, **Cursor**, **OpenAI Codex**, **Antigravity**, and **Agensi.io**.

```bash
# Install as a local AI Agent Skill
git clone https://github.com/madonamero8-ship-it/mcp-enterprise-business-server.git \
  ~/.claude/skills/mcp-enterprise-business-server
```

Agents reading [`SKILL.md`](SKILL.md) receive exact JSON-RPC 2.0 tool schemas (`query_readonly_sql`, `profile_csv_dataset`, `search_knowledge_base`, `dispatch_webhook`), environment variable mappings, and built-in read-only SQL / SSRF / HMAC security guardrails.

---

## 👨‍🏫 About the Author & Learn AI Academy

**Ibrahim Elghazaly (م. إبراهيم الغزالي)**  
**AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy**

Looking to deploy secure **MCP servers, private Arabic RAG systems, WhatsApp AI CRM agents, or n8n enterprise automation** for your organization — or upskill your team through live practical Arabic workshops?

- 🌐 **Official Website**: https://tantajobs.com
- 🧩 **Projects Portfolio**: https://tantajobs.com/projects
- 📺 **YouTube (Learn AI Academy Arabic)**: https://www.youtube.com/@LearnAIAcademyAr
- 🏢 **Done-For-You Enterprise AI Services**: https://tantajobs.com/services
- 🎓 **Live Online AI Workshops**: https://tantajobs.com/workshops
- 💬 **International WhatsApp**: [+20 109 803 0332](https://wa.me/201098030332)
- 💼 **LinkedIn (Personal)**: https://www.linkedin.com/in/ibrahim-elghazaly-ai/
- 🏛️ **LinkedIn (Learn AI Academy)**: https://www.linkedin.com/company/learn-ai-academy-online/
- 📘 **Facebook**: https://www.facebook.com/Learn.AI.Academy

## 📄 License

Released under the [MIT License](LICENSE).
