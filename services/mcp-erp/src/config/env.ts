import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const MCP_ERP_ROOT = path.resolve(__dirname, "..", "..");
export const REPO_ROOT = path.resolve(MCP_ERP_ROOT, "..", "..");
export const MCP_ERP_ENV_PATH = path.join(MCP_ERP_ROOT, ".env");
export const ROOT_ENV_PATH = path.join(REPO_ROOT, ".env");

export interface McpErpRuntimeConfig {
  readonly host: string;
  readonly port: number;
  readonly issuer: string;
  readonly audience: string;
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly publicKey: KeyObject;
  readonly databaseAppUrl: string;
}

export function computeEd25519Kid(publicKey: KeyObject | string): string {
  const keyObj = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `FAIL_CLOSED: expected ed25519 public key, got ${String(keyObj.asymmetricKeyType)}`,
    );
  }
  const spkiDer = keyObj.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spkiDer).digest("hex");
}

function readEnvFileStrict(filePath: string, label: string): Record<string, string | undefined> {
  if (!fs.existsSync(filePath)) {
    throw new Error(`FAIL_CLOSED: required env file missing (${label}: ${filePath})`);
  }
  return parseEnv(fs.readFileSync(filePath, "utf8"));
}

function readOptionalEnvFile(filePath: string): Record<string, string | undefined> {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  return parseEnv(fs.readFileSync(filePath, "utf8"));
}

export function assertValidDatabaseAppUrl(urlStr: string): string {
  const trimmed = urlStr.trim();
  if (trimmed.length === 0) {
    throw new Error("FAIL_CLOSED: DATABASE_APP_URL is not configured");
  }
  if (trimmed.includes("HOST:5432") || trimmed.includes(":PASSWORD@")) {
    throw new Error("FAIL_CLOSED: DATABASE_APP_URL contains template placeholders");
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "postgresql:" && parsed.protocol !== "postgres:") {
    throw new Error("FAIL_CLOSED: DATABASE_APP_URL must use postgresql:// or postgres://");
  }
  const role = decodeURIComponent(parsed.username);
  if (role !== "odin_app") {
    throw new Error(`SECURITY_VIOLATION: mcp-erp must connect as 'odin_app' (got '${role}')`);
  }
  if (decodeURIComponent(parsed.password).length === 0) {
    throw new Error("FAIL_CLOSED: DATABASE_APP_URL requires a password");
  }
  return trimmed;
}

function parsePort(raw: string | undefined): number {
  const value = raw?.trim() || "4002";
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`FAIL_CLOSED: invalid MCP_ERP_PORT '${value}'`);
  }
  return parsed;
}

function parseHostAndPortFromUrl(rawUrl: string | undefined): { host?: string; port?: number } {
  if (!rawUrl || rawUrl.trim().length === 0) {
    return {};
  }
  try {
    const u = new URL(rawUrl.trim());
    const result: { host?: string; port?: number } = {};
    if (u.hostname) {
      result.host = u.hostname;
    }
    if (u.port) {
      result.port = Number(u.port);
    }
    return result;
  } catch {
    return {};
  }
}

/**
 * Loads ONLY public key verification material (`ODIN_OBO_PUBLIC_KEY_PEM`, `ODIN_OBO_KEY_ID`)
 * from `services/mcp-erp/.env` and `DATABASE_APP_URL` (`odin_app`).
 * Fails closed if any private key is configured inside `services/mcp-erp/.env`.
 */
export function loadMcpErpConfig(options?: {
  mcpEnvPath?: string;
  rootEnvPath?: string;
  databaseAppUrlOverride?: string;
  hostOverride?: string;
  portOverride?: number;
}): McpErpRuntimeConfig {
  const mcpEnvPath = options?.mcpEnvPath ?? MCP_ERP_ENV_PATH;
  const rootEnvPath = options?.rootEnvPath ?? ROOT_ENV_PATH;

  const mcpEnv = readEnvFileStrict(mcpEnvPath, "services/mcp-erp/.env");
  const rootEnv = readOptionalEnvFile(rootEnvPath);

  if (
    mcpEnv.ODIN_OBO_PRIVATE_KEY_PEM !== undefined &&
    mcpEnv.ODIN_OBO_PRIVATE_KEY_PEM.trim().length > 0
  ) {
    throw new Error(
      "SECURITY_VIOLATION: services/mcp-erp/.env must never contain ODIN_OBO_PRIVATE_KEY_PEM",
    );
  }
  if (
    mcpEnv.DATABASE_ADMIN_URL !== undefined &&
    mcpEnv.DATABASE_ADMIN_URL.trim().length > 0
  ) {
    throw new Error(
      "SECURITY_VIOLATION: services/mcp-erp/.env must never contain DATABASE_ADMIN_URL",
    );
  }

  const publicKeyPemRaw = mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM?.trim() ?? "";
  const keyId = mcpEnv.ODIN_OBO_KEY_ID?.trim() ?? "";

  if (!publicKeyPemRaw.includes("BEGIN PUBLIC KEY")) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM missing or invalid in services/mcp-erp/.env");
  }
  if (!/^[0-9a-f]{64}$/.test(keyId)) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_KEY_ID missing or invalid SHA-256 hex in services/mcp-erp/.env");
  }

  const publicKey = createPublicKey(publicKeyPemRaw);
  if (publicKey.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM must be Ed25519 (got ${String(publicKey.asymmetricKeyType)})`,
    );
  }

  const computedKid = computeEd25519Kid(publicKey);
  if (computedKid !== keyId) {
    throw new Error(`FAIL_CLOSED: ODIN_OBO_KEY_ID mismatch (expected ${computedKid}, got ${keyId})`);
  }

  const normalizedPublicPem = `${publicKey
    .export({ type: "spki", format: "pem" })
    .toString()
    .replace(/\r\n/g, "\n")
    .trimEnd()}\n`;

  const issuer = mcpEnv.ODIN_OBO_ISSUER?.trim() || "odin-policy-engine";
  const audience = mcpEnv.ODIN_OBO_AUDIENCE?.trim() || "odin-mcp-erp";

  const databaseAppUrl = assertValidDatabaseAppUrl(
    options?.databaseAppUrlOverride ??
      process.env.DATABASE_APP_URL ??
      mcpEnv.DATABASE_APP_URL ??
      rootEnv.DATABASE_APP_URL ??
      "",
  );

  const urlDefaults = parseHostAndPortFromUrl(
    process.env.MCP_ERP_URL ?? mcpEnv.MCP_ERP_URL ?? rootEnv.MCP_ERP_URL,
  );
  const host =
    options?.hostOverride ??
    ((process.env.MCP_ERP_HOST ?? urlDefaults.host ?? "127.0.0.1").trim() || "127.0.0.1");
  const port =
    options?.portOverride ??
    parsePort(
      process.env.MCP_ERP_PORT ?? (urlDefaults.port !== undefined ? String(urlDefaults.port) : undefined),
    );

  return {
    host,
    port,
    issuer,
    audience,
    keyId,
    publicKeyPem: normalizedPublicPem,
    publicKey,
    databaseAppUrl,
  };
}
