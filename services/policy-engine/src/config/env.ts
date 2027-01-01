import { createHash, createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const POLICY_ENGINE_ROOT = path.resolve(__dirname, "..", "..");
export const REPO_ROOT = path.resolve(POLICY_ENGINE_ROOT, "..", "..");
export const POLICY_ENGINE_ENV_PATH = path.join(POLICY_ENGINE_ROOT, ".env");
export const ROOT_ENV_PATH = path.join(REPO_ROOT, ".env");

export interface PolicyEngineRuntimeConfig {
  readonly host: string;
  readonly port: number;
  readonly issuer: string;
  readonly audience: string;
  readonly ttlSeconds: number;
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly oidcIssuer: string;
  readonly oidcAudience: string;
  readonly oidcTtlSeconds: number;
  readonly oidcKeyId: string;
  readonly oidcPublicKeyPem: string;
  readonly oidcJwksUrl: string | null;
  readonly databaseAppUrl: string;
  readonly shadowModeDefault: boolean;
  readonly requireRegisteredPrincipal: boolean;
}

export interface PolicyEngineSigningBundle {
  readonly config: PolicyEngineRuntimeConfig;
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  readonly oidcPrivateKey: KeyObject;
  readonly oidcPublicKey: KeyObject;
}

export function computeEd25519Kid(publicKey: KeyObject | string): string {
  const keyObj = typeof publicKey === "string" ? createPublicKey(publicKey) : publicKey;
  if (keyObj.asymmetricKeyType !== "ed25519") {
    throw new Error(`FAIL_CLOSED: expected ed25519 public key, got ${String(keyObj.asymmetricKeyType)}`);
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

function assertValidDatabaseAppUrl(urlStr: string): string {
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
    throw new Error(`SECURITY_VIOLATION: policy-engine must connect as 'odin_app' (got '${role}')`);
  }
  if (decodeURIComponent(parsed.password).length === 0) {
    throw new Error("FAIL_CLOSED: DATABASE_APP_URL requires a password");
  }
  return trimmed;
}

function parseTtlSeconds(raw: string | undefined): number {
  const value = raw?.trim() || "120";
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 10 || parsed > 300) {
    throw new Error(`FAIL_CLOSED: ODIN_OBO_TTL_SECONDS must be an integer in [10, 300] (got '${value}')`);
  }
  return parsed;
}

function parsePort(raw: string | undefined): number {
  const value = raw?.trim() || "4001";
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`FAIL_CLOSED: invalid POLICY_ENGINE_PORT '${value}'`);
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
 * Loads Policy Engine signing keys strictly from `services/policy-engine/.env`
 * and runtime DB/Shadow settings from root `.env` / environment.
 * Never reads `ODIN_OBO_PRIVATE_KEY_PEM` from root `.env` or `process.env`.
 */
export function loadPolicyEngineBundle(options?: {
  policyEnvPath?: string;
  rootEnvPath?: string;
  databaseAppUrlOverride?: string;
}): PolicyEngineSigningBundle {
  const policyEnvPath = options?.policyEnvPath ?? POLICY_ENGINE_ENV_PATH;
  const rootEnvPath = options?.rootEnvPath ?? ROOT_ENV_PATH;

  // Strictly load private key, public key, and key ID from services/policy-engine/.env ONLY.
  const policyEnv = readEnvFileStrict(policyEnvPath, "services/policy-engine/.env");
  const rootEnv = readOptionalEnvFile(rootEnvPath);

  const privateKeyPem = policyEnv.ODIN_OBO_PRIVATE_KEY_PEM?.trim() ?? "";
  const publicKeyPemRaw = policyEnv.ODIN_OBO_PUBLIC_KEY_PEM?.trim() ?? "";
  const keyId = policyEnv.ODIN_OBO_KEY_ID?.trim() ?? "";

  if (!privateKeyPem.includes("BEGIN PRIVATE KEY")) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_PRIVATE_KEY_PEM missing or invalid in services/policy-engine/.env");
  }
  if (!publicKeyPemRaw.includes("BEGIN PUBLIC KEY")) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM missing or invalid in services/policy-engine/.env");
  }
  if (!/^[0-9a-f]{64}$/.test(keyId)) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_KEY_ID missing or invalid SHA-256 hex in services/policy-engine/.env");
  }

  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`FAIL_CLOSED: ODIN_OBO_PRIVATE_KEY_PEM must be Ed25519 (got ${String(privateKey.asymmetricKeyType)})`);
  }

  const publicKey = createPublicKey(publicKeyPemRaw);
  if (publicKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM must be Ed25519 (got ${String(publicKey.asymmetricKeyType)})`);
  }

  const derivedPublic = createPublicKey(privateKey);
  const derivedDer = derivedPublic.export({ type: "spki", format: "der" });
  const configuredDer = publicKey.export({ type: "spki", format: "der" });
  if (!derivedDer.equals(configuredDer)) {
    throw new Error("FAIL_CLOSED: ODIN_OBO_PRIVATE_KEY_PEM does not match ODIN_OBO_PUBLIC_KEY_PEM");
  }

  const computedKid = computeEd25519Kid(publicKey);
  if (computedKid !== keyId) {
    throw new Error(`FAIL_CLOSED: ODIN_OBO_KEY_ID mismatch (expected ${computedKid}, got ${keyId})`);
  }

  // Strictly load separate local OIDC IdP Ed25519 signing keys from services/policy-engine/.env ONLY.
  const oidcPrivatePem = policyEnv.ODIN_OIDC_PRIVATE_KEY_PEM?.trim() ?? "";
  const oidcPublicPemRaw = policyEnv.ODIN_OIDC_PUBLIC_KEY_PEM?.trim() ?? "";
  const oidcKeyId = policyEnv.ODIN_OIDC_KEY_ID?.trim() ?? "";

  if (!oidcPrivatePem.includes("BEGIN PRIVATE KEY")) {
    throw new Error("FAIL_CLOSED: ODIN_OIDC_PRIVATE_KEY_PEM missing or invalid in services/policy-engine/.env");
  }
  if (!oidcPublicPemRaw.includes("BEGIN PUBLIC KEY")) {
    throw new Error("FAIL_CLOSED: ODIN_OIDC_PUBLIC_KEY_PEM missing or invalid in services/policy-engine/.env");
  }
  if (!/^[0-9a-f]{64}$/.test(oidcKeyId)) {
    throw new Error("FAIL_CLOSED: ODIN_OIDC_KEY_ID missing or invalid SHA-256 hex in services/policy-engine/.env");
  }

  const oidcPrivateKey = createPrivateKey(oidcPrivatePem);
  if (oidcPrivateKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`FAIL_CLOSED: ODIN_OIDC_PRIVATE_KEY_PEM must be Ed25519 (got ${String(oidcPrivateKey.asymmetricKeyType)})`);
  }
  const oidcPublicKey = createPublicKey(oidcPublicPemRaw);
  if (oidcPublicKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`FAIL_CLOSED: ODIN_OIDC_PUBLIC_KEY_PEM must be Ed25519 (got ${String(oidcPublicKey.asymmetricKeyType)})`);
  }
  const derivedOidcDer = createPublicKey(oidcPrivateKey).export({ type: "spki", format: "der" });
  const configuredOidcDer = oidcPublicKey.export({ type: "spki", format: "der" });
  if (!derivedOidcDer.equals(configuredOidcDer)) {
    throw new Error("FAIL_CLOSED: ODIN_OIDC_PRIVATE_KEY_PEM does not match ODIN_OIDC_PUBLIC_KEY_PEM");
  }
  const computedOidcKid = computeEd25519Kid(oidcPublicKey);
  if (computedOidcKid !== oidcKeyId) {
    throw new Error(`FAIL_CLOSED: ODIN_OIDC_KEY_ID mismatch (expected ${computedOidcKid}, got ${oidcKeyId})`);
  }
  if (oidcKeyId === keyId) {
    throw new Error("SECURITY_VIOLATION: ODIN_OIDC_KEY_ID must not reuse ODIN_OBO_KEY_ID");
  }

  const normalizedOidcPublicPem = `${oidcPublicKey
    .export({ type: "spki", format: "pem" })
    .toString()
    .replace(/\r\n/g, "\n")
    .trimEnd()}\n`;
  const oidcIssuer =
    process.env.ODIN_OIDC_ISSUER?.trim() ||
    policyEnv.ODIN_OIDC_ISSUER?.trim() ||
    rootEnv.ODIN_OIDC_ISSUER?.trim() ||
    "http://127.0.0.1:4001/v1/auth";
  const oidcAudience =
    process.env.ODIN_OIDC_AUDIENCE?.trim() ||
    policyEnv.ODIN_OIDC_AUDIENCE?.trim() ||
    rootEnv.ODIN_OIDC_AUDIENCE?.trim() ||
    "odin-sidecar-ui";
  const rawOidcTtl = Number(
    process.env.ODIN_OIDC_TTL_SECONDS?.trim() || policyEnv.ODIN_OIDC_TTL_SECONDS?.trim() || "3600",
  );
  const oidcTtlSeconds = Number.isInteger(rawOidcTtl) && rawOidcTtl >= 60 && rawOidcTtl <= 86400 ? rawOidcTtl : 3600;
  const oidcJwksUrlRaw =
    process.env.ODIN_OIDC_JWKS_URL?.trim() ||
    policyEnv.ODIN_OIDC_JWKS_URL?.trim() ||
    rootEnv.ODIN_OIDC_JWKS_URL?.trim() ||
    "";
  const oidcJwksUrl = oidcJwksUrlRaw.length > 0 ? oidcJwksUrlRaw : null;

  const normalizedPublicPem = `${publicKey
    .export({ type: "spki", format: "pem" })
    .toString()
    .replace(/\r\n/g, "\n")
    .trimEnd()}\n`;

  const issuer = policyEnv.ODIN_OBO_ISSUER?.trim() || "odin-policy-engine";
  const audience = policyEnv.ODIN_OBO_AUDIENCE?.trim() || "odin-mcp-erp";
  const ttlSeconds = parseTtlSeconds(policyEnv.ODIN_OBO_TTL_SECONDS);

  const databaseAppUrl = assertValidDatabaseAppUrl(
    options?.databaseAppUrlOverride ??
      process.env.DATABASE_APP_URL ??
      rootEnv.DATABASE_APP_URL ??
      "",
  );

  // Fail-closed Shadow Mode boot: anything other than explicit "false" defaults strictly to true.
  const rawShadowDefault = process.env.ODIN_SHADOW_MODE_DEFAULT ?? rootEnv.ODIN_SHADOW_MODE_DEFAULT;
  const shadowModeDefault = rawShadowDefault === "false" ? false : true;
  const requireRegisteredPrincipal =
    (process.env.ODIN_REQUIRE_REGISTERED_PRINCIPAL ?? rootEnv.ODIN_REQUIRE_REGISTERED_PRINCIPAL) === "true";

  const urlDefaults = parseHostAndPortFromUrl(process.env.POLICY_ENGINE_URL ?? rootEnv.POLICY_ENGINE_URL);
  const host = (process.env.POLICY_ENGINE_HOST ?? urlDefaults.host ?? "127.0.0.1").trim() || "127.0.0.1";
  const port = parsePort(
    process.env.POLICY_ENGINE_PORT ?? (urlDefaults.port !== undefined ? String(urlDefaults.port) : undefined),
  );

  return {
    config: {
      host,
      port,
      issuer,
      audience,
      ttlSeconds,
      keyId,
      publicKeyPem: normalizedPublicPem,
      oidcIssuer,
      oidcAudience,
      oidcTtlSeconds,
      oidcKeyId,
      oidcPublicKeyPem: normalizedOidcPublicPem,
      oidcJwksUrl,
      databaseAppUrl,
      shadowModeDefault,
      requireRegisteredPrincipal,
    },
    privateKey,
    publicKey,
    oidcPrivateKey,
    oidcPublicKey,
  };
}
