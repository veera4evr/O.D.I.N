import "server-only";
import {
  createHmac,
  createPublicKey,
  timingSafeEqual,
  verify as cryptoVerify,
  type JsonWebKeyInput,
  type KeyObject,
} from "node:crypto";
import type { AuthSessionUser, PolicyPrincipal, Sector, Tier } from "@/lib/types";
import { getBackendServiceUrls, getOidcServerConfig, getSessionCookieSecret } from "./backend-config";

export const ODIN_SESSION_COOKIE_NAME = "odin_session";

type OidcJwkRecord = JsonWebKeyInput["key"] & {
  kty?: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  kid?: string;
  alg?: string;
  use?: string;
};

interface CachedJwks {
  readonly url: string;
  readonly fetchedAt: number;
  readonly keysByKid: Map<string, KeyObject>;
}

let cachedJwks: CachedJwks | null = null;
const JWKS_CACHE_TTL_MS = 30_000;

export class OidcAuthError extends Error {
  readonly statusCode: 401 | 503;
  readonly errorCode: string;

  constructor(statusCode: 401 | 503, errorCode: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

function b64urlEncode(buf: Buffer | string): string {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function b64urlDecode(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new OidcAuthError(401, "AUTH_INVALID_TOKEN", "Invalid base64url segment in JWT.");
  }
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

async function fetchJwksKeys(jwksUrl: string, forceRefresh = false): Promise<Map<string, KeyObject>> {
  const now = Date.now();
  if (
    !forceRefresh &&
    cachedJwks &&
    cachedJwks.url === jwksUrl &&
    now - cachedJwks.fetchedAt < JWKS_CACHE_TTL_MS
  ) {
    return cachedJwks.keysByKid;
  }

  let response: Response;
  try {
    response = await fetch(jwksUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });
  } catch (err) {
    throw new OidcAuthError(
      503,
      "OIDC_JWKS_UNREACHABLE",
      err instanceof Error ? err.message : "Failed to fetch OIDC JWKS endpoint.",
    );
  }

  if (!response.ok) {
    throw new OidcAuthError(503, "OIDC_JWKS_ERROR", `JWKS endpoint returned HTTP ${response.status}.`);
  }

  const body = (await response.json().catch(() => null)) as { keys?: unknown } | null;
  if (!body || !Array.isArray(body.keys)) {
    throw new OidcAuthError(503, "OIDC_JWKS_INVALID", "JWKS endpoint returned malformed payload.");
  }

  const keysByKid = new Map<string, KeyObject>();
  for (const item of body.keys) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const jwk = item as OidcJwkRecord;
    if (typeof jwk.kid !== "string" || !jwk.kid.trim()) continue;
    if (jwk.use && jwk.use !== "sig") continue;
    try {
      const keyObj = createPublicKey({ key: jwk, format: "jwk" });
      keysByKid.set(jwk.kid, keyObj);
    } catch {
      // Skip malformed JWK entry
    }
  }

  cachedJwks = { url: jwksUrl, fetchedAt: now, keysByKid };
  return keysByKid;
}

async function resolvePublicKeyForKid(kid: string | undefined): Promise<KeyObject> {
  const cfg = getOidcServerConfig();
  if (
    cfg.publicKeyPem &&
    cfg.publicKeyPem.includes("BEGIN PUBLIC KEY") &&
    (!cfg.keyId || !kid || kid === cfg.keyId)
  ) {
    try {
      return createPublicKey(cfg.publicKeyPem);
    } catch {
      throw new OidcAuthError(503, "OIDC_CONFIG_INVALID", "Configured ODIN_OIDC_PUBLIC_KEY_PEM is invalid.");
    }
  }

  const { policyEngineUrl } = getBackendServiceUrls();
  const candidates = Array.from(new Set([cfg.jwksUrl, `${policyEngineUrl}/v1/auth/jwks`]));

  for (const jwksUrl of candidates) {
    try {
      let keys = await fetchJwksKeys(jwksUrl, false);
      if (kid && !keys.has(kid)) {
        keys = await fetchJwksKeys(jwksUrl, true);
      }
      if (kid && keys.has(kid)) {
        return keys.get(kid)!;
      }
      if (!kid && keys.size === 1) {
        const onlyKey = keys.values().next().value;
        if (onlyKey) return onlyKey;
      }
    } catch (err) {
      if (jwksUrl === candidates[candidates.length - 1] && !cfg.publicKeyPem) {
        throw err;
      }
    }
  }

  throw new OidcAuthError(401, "AUTH_UNKNOWN_KID", "No matching public verification key for OIDC token kid.");
}

function parseSector(value: unknown): Sector | null {
  return value === "retail" || value === "healthcare" ? value : null;
}

function parseTier(value: unknown): Tier | null {
  return value === 1 || value === 2 || value === 3 ? value : null;
}

function parseValidatedSessionUser(claims: Record<string, unknown>, nowSeconds: number): AuthSessionUser {
  const sub = typeof claims.sub === "string" ? claims.sub.trim() : "";
  const email = typeof claims.email === "string" ? claims.email.trim() : `${sub}@odin.local`;
  const displayName =
    typeof claims.display_name === "string"
      ? claims.display_name.trim()
      : typeof claims.name === "string"
        ? claims.name.trim()
        : sub;
  const roleTitle = typeof claims.role_title === "string" ? claims.role_title.trim() : "O.D.I.N. Principal";
  const tenantId = typeof claims.tenant_id === "string" ? claims.tenant_id.trim() : "";
  const sector = parseSector(claims.sector);
  const tier = parseTier(claims.tier);
  const branchId = typeof claims.branch_id === "string" ? claims.branch_id.trim() : "";
  const rawUnits = Array.isArray(claims.authorized_branches)
    ? claims.authorized_branches.filter((u): u is string => typeof u === "string" && u.trim().length > 0)
    : [];
  const authorizedBranches = rawUnits.length > 0 ? rawUnits : branchId ? [branchId] : [];
  const exp = typeof claims.exp === "number" ? claims.exp : 0;

  if (!sub || !tenantId || !sector || tier === null || !branchId) {
    throw new OidcAuthError(401, "AUTH_INVALID_CLAIMS", "OIDC token lacks required org-chart principal claims.");
  }
  if (!Number.isFinite(exp) || exp <= nowSeconds) {
    throw new OidcAuthError(401, "AUTH_TOKEN_EXPIRED", "Session or OIDC token has expired.");
  }

  return {
    sub,
    email,
    display_name: displayName,
    role_title: roleTitle,
    tenant_id: tenantId,
    sector,
    tier,
    branch_id: branchId,
    authorized_branches: authorizedBranches,
    exp,
  };
}

/**
 * Cryptographically verifies an OIDC ID/Access JWT (EdDSA, RS256, ES256 only).
 * Rejects symmetric HS256 / alg:none, issuer/audience mismatches, and expired tokens.
 */
export async function verifyOidcIdToken(token: string, nowSeconds?: number): Promise<AuthSessionUser> {
  if (!token || typeof token !== "string") {
    throw new OidcAuthError(401, "AUTH_INVALID_TOKEN", "Missing OIDC token.");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new OidcAuthError(401, "AUTH_INVALID_TOKEN", "Malformed OIDC JWT structure.");
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts as [string, string, string];

  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecode(encodedHeader).toString("utf8")) as Record<string, unknown>;
    claims = JSON.parse(b64urlDecode(encodedPayload).toString("utf8")) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof OidcAuthError) throw err;
    throw new OidcAuthError(401, "AUTH_INVALID_TOKEN", "Malformed JSON inside OIDC JWT.");
  }

  const alg = header.alg;
  if (alg !== "EdDSA" && alg !== "RS256" && alg !== "ES256") {
    throw new OidcAuthError(
      401,
      "AUTH_DISALLOWED_ALG",
      `Disallowed OIDC JWT algorithm '${String(alg)}'.`,
    );
  }

  const kid = typeof header.kid === "string" && header.kid.trim() ? header.kid.trim() : undefined;
  const publicKey = await resolvePublicKeyForKid(kid);
  const digestAlg = alg === "EdDSA" ? null : "sha256";
  const sigOk = cryptoVerify(
    digestAlg,
    Buffer.from(`${encodedHeader}.${encodedPayload}`, "utf8"),
    publicKey,
    b64urlDecode(encodedSig),
  );
  if (!sigOk) {
    throw new OidcAuthError(401, "AUTH_INVALID_SIGNATURE", "OIDC JWT signature verification failed.");
  }

  const cfg = getOidcServerConfig();
  if (claims.iss !== cfg.issuer || claims.aud !== cfg.audience) {
    throw new OidcAuthError(401, "AUTH_INVALID_ISS_AUD", "OIDC token issuer or audience mismatch.");
  }

  const now = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof claims.iat !== "number" || claims.iat > now + 5) {
    throw new OidcAuthError(401, "AUTH_INVALID_CLAIMS", "OIDC token iat is invalid or in the future.");
  }

  return parseValidatedSessionUser(claims, now);
}

interface SignedSessionEnvelope {
  readonly v: 1;
  readonly user: AuthSessionUser;
}

export function createSignedSessionCookieValue(user: AuthSessionUser): string {
  const secret = getSessionCookieSecret();
  const envelope: SignedSessionEnvelope = { v: 1, user };
  const payloadB64 = b64urlEncode(JSON.stringify(envelope));
  const macB64 = b64urlEncode(
    createHmac("sha256", secret).update(payloadB64, "utf8").digest(),
  );
  return `${payloadB64}.${macB64}`;
}

export function verifySignedSessionCookieValue(
  rawCookie: string | null | undefined,
  nowSeconds?: number,
): AuthSessionUser | null {
  if (!rawCookie || typeof rawCookie !== "string") return null;
  const dotIdx = rawCookie.indexOf(".");
  if (dotIdx <= 0 || dotIdx === rawCookie.length - 1) return null;
  const payloadB64 = rawCookie.slice(0, dotIdx);
  const sigB64 = rawCookie.slice(dotIdx + 1);
  if (!/^[A-Za-z0-9_-]+$/.test(payloadB64) || !/^[A-Za-z0-9_-]+$/.test(sigB64)) {
    return null;
  }

  let secret: string;
  try {
    secret = getSessionCookieSecret();
  } catch {
    return null;
  }

  const expectedMac = createHmac("sha256", secret).update(payloadB64, "utf8").digest();
  let providedMac: Buffer;
  try {
    providedMac = b64urlDecode(sigB64);
  } catch {
    return null;
  }
  if (providedMac.length !== expectedMac.length || !timingSafeEqual(providedMac, expectedMac)) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(b64urlDecode(payloadB64).toString("utf8"));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const rec = parsed as { v?: unknown; user?: unknown };
  if (rec.v !== 1 || !rec.user || typeof rec.user !== "object" || Array.isArray(rec.user)) {
    return null;
  }

  try {
    const now = nowSeconds ?? Math.floor(Date.now() / 1000);
    return parseValidatedSessionUser(rec.user as Record<string, unknown>, now);
  } catch {
    return null;
  }
}

export function extractSessionCookie(request: Request): string | null {
  const rawHeader = request.headers.get("cookie");
  if (!rawHeader) return null;
  for (const part of rawHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) continue;
    const name = part.slice(0, eqIdx).trim();
    if (name === ODIN_SESSION_COOKIE_NAME) {
      const value = part.slice(eqIdx + 1).trim();
      return value ? decodeURIComponent(value) : null;
    }
  }
  return null;
}

export function isHttpsRequest(request: Request): boolean {
  const proto = request.headers.get("x-forwarded-proto")?.toLowerCase();
  if (proto === "https") return true;
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return false;
  }
}

export function buildSessionSetCookieHeader(
  cookieValue: string,
  maxAgeSeconds: number,
  isHttps: boolean,
): string {
  const parts = [
    `${ODIN_SESSION_COOKIE_NAME}=${encodeURIComponent(cookieValue)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (isHttps) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function buildClearSessionCookieHeader(isHttps: boolean): string {
  return buildSessionSetCookieHeader("", 0, isHttps);
}

export function toPolicyPrincipal(user: AuthSessionUser): PolicyPrincipal {
  return {
    sub: user.sub,
    tenant_id: user.tenant_id,
    tier: user.tier,
    branch_id: user.branch_id,
    authorized_branches: [...user.authorized_branches],
  };
}
