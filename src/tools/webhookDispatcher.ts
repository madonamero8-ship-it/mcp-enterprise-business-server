/**
 * Allowlisted Outbound Webhook & n8n Trigger Dispatcher with HMAC-SHA256 Signing
 *
 * Prevents SSRF and unauthorized data exfiltration by enforcing:
 * 1. Explicit host allowlist (exact domains or *.subdomain wildcards)
 * 2. HTTPS-only policy (localhost http permitted only when explicitly opted in)
 * 3. Private IP & cloud metadata blocking (169.254.169.254, 10/8, 172.16/12, 192.168/16, ::1)
 * 4. Deterministic HMAC-SHA256 request signing (X-MCP-Signature-256 + X-MCP-Timestamp)
 * 5. Safe dry-run mode by default for agent verification & testing
 */

import crypto from "node:crypto";
import net from "node:net";

export interface WebhookConfig {
  allowlist: string[];
  signingSecret: string;
  allowLiveRequests?: boolean;
  allowLocalhostHttp?: boolean;
  timeoutMs?: number;
}

export interface WebhookDispatchInput {
  url: string;
  event: string;
  payload: Record<string, unknown>;
  dryRun?: boolean;
  timestampSec?: number;
  deliveryId?: string;
}

export interface WebhookDispatchResult {
  dispatched: boolean;
  dryRun: boolean;
  url: string;
  event: string;
  deliveryId: string;
  timestamp: string;
  signatureHeader: string;
  headers: Record<string, string>;
  body: string;
  httpStatus?: number;
  latencyMs?: number;
  responsePreview?: string;
}

export type WebhookErrorCode =
  | "INVALID_URL"
  | "DISALLOWED_PROTOCOL"
  | "SSRF_BLOCKED"
  | "HOST_NOT_ALLOWLISTED"
  | "MISSING_SECRET"
  | "LIVE_DISABLED"
  | "INVALID_EVENT";

export class WebhookSecurityError extends Error {
  public readonly code: WebhookErrorCode;

  constructor(code: WebhookErrorCode, message: string) {
    super(message);
    this.name = "WebhookSecurityError";
    this.code = code;
  }
}

/**
 * Checks whether an IP address belongs to a private, loopback, link-local, or cloud metadata range.
 */
export function isPrivateOrMetadataIp(host: string): boolean {
  const cleaned = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (cleaned === "localhost" || cleaned.endsWith(".localhost") || cleaned.endsWith(".internal")) {
    return true;
  }

  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 4) {
    const parts = cleaned.split(".").map((n) => Number.parseInt(n, 10));
    const [a, b] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 cloud metadata / link-local
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    return false;
  }

  if (ipVersion === 6) {
    if (cleaned === "::1" || cleaned === "::") return true;
    if (cleaned.startsWith("fc") || cleaned.startsWith("fd")) return true; // Unique local fc00::/7
    if (cleaned.startsWith("fe80:")) return true; // Link-local
    if (cleaned.startsWith("::ffff:")) {
      return isPrivateOrMetadataIp(cleaned.slice(7));
    }
  }

  return false;
}

/**
 * Matches a hostname against an allowlist supporting exact entries and `*.domain.tld` wildcards.
 */
export function isHostAllowlisted(hostname: string, allowlist: string[]): boolean {
  const target = hostname.toLowerCase().trim();
  for (const rawRule of allowlist) {
    const rule = rawRule.toLowerCase().trim();
    if (!rule) continue;
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(1); // ".domain.tld"
      if (target.endsWith(suffix) && target.length > suffix.length) {
        return true;
      }
    } else if (target === rule) {
      return true;
    }
  }
  return false;
}

/**
 * Computes an HMAC-SHA256 signature over `${timestampSec}.${rawBody}`.
 */
export function signWebhookPayload(
  rawBody: string,
  secret: string,
  timestampSec: number
): string {
  if (!secret || secret.trim().length < 8) {
    throw new WebhookSecurityError(
      "MISSING_SECRET",
      "Webhook signing secret must be at least 8 characters long."
    );
  }
  const canonical = `${timestampSec}.${rawBody}`;
  const digest = crypto.createHmac("sha256", secret).update(canonical, "utf8").digest("hex");
  return `sha256=${digest}`;
}

/**
 * Constant-time verification helper for receiving n8n / Express / Fastify webhook consumers.
 */
export function verifyWebhookSignature(
  rawBody: string,
  secret: string,
  timestampSec: number,
  signatureHeader: string,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000)
): boolean {
  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return false;
  }
  const expected = signWebhookPayload(rawBody, secret, timestampSec);
  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(signatureHeader, "utf8");
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * Validates destination URL against SSRF & allowlist rules, signs the JSON payload,
 * and either returns a signed dry-run envelope or executes the outbound HTTP POST.
 */
export async function dispatchWebhook(
  input: WebhookDispatchInput,
  config: WebhookConfig
): Promise<WebhookDispatchResult> {
  if (!input.event || !/^[a-zA-Z0-9._-]{2,64}$/.test(input.event)) {
    throw new WebhookSecurityError(
      "INVALID_EVENT",
      "Webhook event name must be 2-64 alphanumeric/dot/underscore/hyphen characters."
    );
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.url);
  } catch {
    throw new WebhookSecurityError("INVALID_URL", `Invalid webhook URL: '${input.url}'.`);
  }

  const hostname = parsedUrl.hostname.toLowerCase();
  const isLocal = hostname === "localhost" || hostname === "127.0.0.1";

  if (parsedUrl.protocol !== "https:") {
    if (!(parsedUrl.protocol === "http:" && isLocal && config.allowLocalhostHttp)) {
      throw new WebhookSecurityError(
        "DISALLOWED_PROTOCOL",
        `Only HTTPS webhook URLs are permitted (received '${parsedUrl.protocol}').`
      );
    }
  }

  if (isPrivateOrMetadataIp(hostname) && !(isLocal && config.allowLocalhostHttp)) {
    throw new WebhookSecurityError(
      "SSRF_BLOCKED",
      `Blocked private, loopback, or cloud metadata address: '${hostname}'.`
    );
  }

  if (!isHostAllowlisted(hostname, config.allowlist)) {
    throw new WebhookSecurityError(
      "HOST_NOT_ALLOWLISTED",
      `Host '${hostname}' is not in the configured webhook allowlist.`
    );
  }

  const timestampSec = input.timestampSec ?? Math.floor(Date.now() / 1000);
  const deliveryId = input.deliveryId ?? crypto.randomUUID();
  const envelope = {
    event: input.event,
    delivery_id: deliveryId,
    timestamp: new Date(timestampSec * 1000).toISOString(),
    data: input.payload,
  };
  const rawBody = JSON.stringify(envelope);
  const signatureHeader = signWebhookPayload(rawBody, config.signingSecret, timestampSec);

  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": "mcp-enterprise-business-server/1.0.0",
    "X-MCP-Event": input.event,
    "X-MCP-Delivery-Id": deliveryId,
    "X-MCP-Timestamp": String(timestampSec),
    "X-MCP-Signature-256": signatureHeader,
  };

  const dryRun = input.dryRun ?? !config.allowLiveRequests;

  if (dryRun) {
    return {
      dispatched: false,
      dryRun: true,
      url: parsedUrl.toString(),
      event: input.event,
      deliveryId,
      timestamp: String(timestampSec),
      signatureHeader,
      headers,
      body: rawBody,
    };
  }

  if (!config.allowLiveRequests) {
    throw new WebhookSecurityError(
      "LIVE_DISABLED",
      "Live webhook execution is disabled (MCP_ALLOW_LIVE_WEBHOOKS=false). Re-run with dryRun=true or enable live webhooks."
    );
  }

  const startedAt = Date.now();
  const response = await fetch(parsedUrl.toString(), {
    method: "POST",
    headers,
    body: rawBody,
    signal: AbortSignal.timeout(config.timeoutMs ?? 8000),
  });
  const text = await response.text();
  const latencyMs = Date.now() - startedAt;

  return {
    dispatched: response.ok,
    dryRun: false,
    url: parsedUrl.toString(),
    event: input.event,
    deliveryId,
    timestamp: String(timestampSec),
    signatureHeader,
    headers,
    body: rawBody,
    httpStatus: response.status,
    latencyMs,
    responsePreview: text.slice(0, 500),
  };
}
