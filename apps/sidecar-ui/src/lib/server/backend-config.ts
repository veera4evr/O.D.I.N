import "server-only";

export interface BackendServiceUrls {
  readonly policyEngineUrl: string;
  readonly mcpErpUrl: string;
  readonly agentCoreUrl: string;
}

function validateHttpServiceUrl(raw: string | undefined, fallback: string, label: string): string {
  const candidate = (raw && raw.trim().length > 0 ? raw.trim() : fallback).replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`FAIL_CLOSED: invalid ${label} URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`FAIL_CLOSED: ${label} must use http or https`);
  }
  if (!parsed.host) {
    throw new Error(`FAIL_CLOSED: ${label} requires a valid host`);
  }
  return candidate;
}

export function getBackendServiceUrls(): BackendServiceUrls {
  return {
    policyEngineUrl: validateHttpServiceUrl(
      process.env.POLICY_ENGINE_URL,
      "http://127.0.0.1:4001",
      "POLICY_ENGINE_URL",
    ),
    mcpErpUrl: validateHttpServiceUrl(
      process.env.MCP_ERP_URL,
      "http://127.0.0.1:4002",
      "MCP_ERP_URL",
    ),
    agentCoreUrl: validateHttpServiceUrl(
      process.env.AGENT_CORE_URL,
      "http://127.0.0.1:4003",
      "AGENT_CORE_URL",
    ),
  };
}

export function isDevHarnessEnabled(): boolean {
  return process.env.ODIN_ALLOW_DEV_HARNESS?.trim().toLowerCase() === "true";
}

export interface OidcServerConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly keyId: string | null;
  readonly publicKeyPem: string | null;
  readonly jwksUrl: string;
  readonly ttlSeconds: number;
}

export function getOidcServerConfig(): OidcServerConfig {
  const urls = getBackendServiceUrls();
  const issuer =
    process.env.ODIN_OIDC_ISSUER?.trim() || `${urls.policyEngineUrl}/v1/auth`;
  const audience = process.env.ODIN_OIDC_AUDIENCE?.trim() || "odin-sidecar-ui";
  const keyId = process.env.ODIN_OIDC_KEY_ID?.trim() || null;
  const rawPem = process.env.ODIN_OIDC_PUBLIC_KEY_PEM?.trim() || null;
  const publicKeyPem = rawPem ? rawPem.replace(/\\n/g, "\n") : null;
  const jwksUrl =
    process.env.ODIN_OIDC_JWKS_URL?.trim() || `${urls.policyEngineUrl}/v1/auth/jwks`;
  const parsedTtl = Number(process.env.ODIN_OIDC_TTL_SECONDS?.trim() || "3600");
  const ttlSeconds = Number.isInteger(parsedTtl) && parsedTtl >= 60 && parsedTtl <= 86_400 ? parsedTtl : 3600;

  return {
    issuer,
    audience,
    keyId,
    publicKeyPem,
    jwksUrl,
    ttlSeconds,
  };
}

export function getSessionCookieSecret(): string {
  const secret = process.env.ODIN_SESSION_COOKIE_SECRET?.trim() ?? "";
  if (secret.length < 32) {
    throw new Error(
      "FAIL_CLOSED: ODIN_SESSION_COOKIE_SECRET must be at least 32 characters in apps/sidecar-ui environment.",
    );
  }
  return secret;
}
