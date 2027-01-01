import {
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type JsonWebKeyInput,
  type KeyObject,
} from "node:crypto";

type ExportedJwk = JsonWebKeyInput["key"] & {
  kty?: string;
  crv?: string;
  x?: string;
  kid?: string;
  alg?: string;
};
import type { Sector, Tier } from "@odin/contracts";
import type { PolicyEngineSigningBundle } from "../config/env.js";

function b64urlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function b64urlDecode(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error("AUTH_INVALID_TOKEN: invalid base64url segment");
  }
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

export interface OidcPrincipalPayload {
  readonly sub: string;
  readonly email: string;
  readonly name: string;
  readonly role_title: string;
  readonly tenant_id: string;
  readonly sector: Sector;
  readonly tier: Tier;
  readonly branch_id: string;
  readonly authorized_branches: readonly string[];
}

export interface IssuedOidcToken {
  readonly id_token: string;
  readonly token_type: "Bearer";
  readonly expires_in: number;
  readonly jti: string;
  readonly kid: string;
}

export interface OidcPublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly alg: "EdDSA";
  readonly use: "sig";
  readonly kid: string;
  readonly x: string;
}

export interface VerifiedOidcClaims extends OidcPrincipalPayload {
  readonly iss: string;
  readonly aud: string;
  readonly jti: string;
  readonly iat: number;
  readonly exp: number;
}

export class OidcIdentityProvider {
  readonly #privateKey: KeyObject;
  readonly #publicKey: KeyObject;
  private readonly issuer: string;
  private readonly audience: string;
  private readonly ttlSeconds: number;
  private readonly keyId: string;
  private readonly jwksUrl: string | null;
  private readonly publicJwk: OidcPublicJwk;

  constructor(bundle: PolicyEngineSigningBundle) {
    if (bundle.oidcPrivateKey.asymmetricKeyType !== "ed25519") {
      throw new Error("FAIL_CLOSED: OidcIdentityProvider requires an Ed25519 private key");
    }
    if (bundle.oidcPublicKey.asymmetricKeyType !== "ed25519") {
      throw new Error("FAIL_CLOSED: OidcIdentityProvider requires an Ed25519 public key");
    }
    if (bundle.config.oidcKeyId === bundle.config.keyId) {
      throw new Error("SECURITY_VIOLATION: OIDC signing key must remain strictly distinct from OBO signing key");
    }

    this.#privateKey = bundle.oidcPrivateKey;
    this.#publicKey = bundle.oidcPublicKey;
    this.issuer = bundle.config.oidcIssuer;
    this.audience = bundle.config.oidcAudience;
    this.ttlSeconds = bundle.config.oidcTtlSeconds;
    this.keyId = bundle.config.oidcKeyId;
    this.jwksUrl = bundle.config.oidcJwksUrl;

    const exported = this.#publicKey.export({ format: "jwk" }) as ExportedJwk;
    if (exported.kty !== "OKP" || exported.crv !== "Ed25519" || typeof exported.x !== "string") {
      throw new Error("FAIL_CLOSED: failed to export Ed25519 OIDC public key as JWK");
    }
    this.publicJwk = {
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      kid: this.keyId,
      x: exported.x,
    };
  }

  getJwks(): { keys: OidcPublicJwk[]; issuer: string; audience: string } {
    return {
      keys: [this.publicJwk],
      issuer: this.issuer,
      audience: this.audience,
    };
  }

  getJwksUrl(): string | null {
    return this.jwksUrl;
  }

  issueIdToken(
    principal: OidcPrincipalPayload,
    options?: { nowSeconds?: number; ttlSecondsOverride?: number },
  ): IssuedOidcToken {
    const ttl = options?.ttlSecondsOverride ?? this.ttlSeconds;
    const iat = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
    const exp = iat + ttl;
    const jti = randomUUID();

    const header = { alg: "EdDSA", typ: "JWT", kid: this.keyId };
    const payload = {
      iss: this.issuer,
      aud: this.audience,
      sub: principal.sub,
      email: principal.email,
      name: principal.name,
      role_title: principal.role_title,
      tenant_id: principal.tenant_id,
      sector: principal.sector,
      tier: principal.tier,
      branch_id: principal.branch_id,
      authorized_branches: [...principal.authorized_branches],
      jti,
      iat,
      exp,
    };

    const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
    const signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), this.#privateKey);

    return {
      id_token: `${signingInput}.${b64urlEncode(signature)}`,
      token_type: "Bearer",
      expires_in: ttl,
      jti,
      kid: this.keyId,
    };
  }

  /**
   * Fail-closed OIDC token verifier (supports local Ed25519 public key or external JWKS keys).
   * Rejects symmetric HS* algorithms, alg:none, missing/unknown kid, and expired tokens.
   */
  verifyIdToken(token: string, nowSeconds?: number): VerifiedOidcClaims {
    if (typeof token !== "string" || token.trim().length === 0) {
      throw new Error("AUTH_INVALID_TOKEN: missing OIDC token");
    }
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      throw new Error("AUTH_INVALID_TOKEN: malformed JWT structure");
    }
    const [encodedHeader, encodedPayload, encodedSig] = parts as [string, string, string];
    const header = JSON.parse(b64urlDecode(encodedHeader).toString("utf8")) as Record<string, unknown>;

    if (header.alg !== "EdDSA") {
      throw new Error(`AUTH_INVALID_TOKEN: forbidden JWT algorithm '${String(header.alg)}'`);
    }
    if (header.kid !== this.keyId) {
      throw new Error("AUTH_INVALID_TOKEN: mismatched OIDC key kid");
    }

    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const sigOk = cryptoVerify(
      null,
      Buffer.from(signingInput, "utf8"),
      this.#publicKey,
      b64urlDecode(encodedSig),
    );
    if (!sigOk) {
      throw new Error("AUTH_INVALID_TOKEN: invalid OIDC JWT signature");
    }

    const claims = JSON.parse(b64urlDecode(encodedPayload).toString("utf8")) as Record<string, unknown>;
    if (claims.iss !== this.issuer || claims.aud !== this.audience) {
      throw new Error("AUTH_INVALID_TOKEN: issuer or audience mismatch");
    }

    const now = nowSeconds ?? Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== "number" || claims.exp <= now) {
      throw new Error("AUTH_INVALID_TOKEN: expired OIDC token");
    }
    if (typeof claims.iat !== "number" || claims.iat > now + 5) {
      throw new Error("AUTH_INVALID_TOKEN: invalid iat claim");
    }

    return claims as unknown as VerifiedOidcClaims;
  }
}

/**
 * Helper to verify an asymmetric JWT (EdDSA, RS256, ES256) from an external JWK key object.
 * Strictly forbids HS* and alg:none.
 */
export function verifyJwtAgainstJwk(
  token: string,
  jwk: ExportedJwk,
  expected: { issuer: string; audience: string; nowSeconds?: number },
): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error("AUTH_INVALID_TOKEN: malformed JWT");
  }
  const [hSeg, pSeg, sSeg] = parts as [string, string, string];
  const header = JSON.parse(b64urlDecode(hSeg).toString("utf8")) as Record<string, unknown>;
  const alg = header.alg;
  if (alg !== "EdDSA" && alg !== "RS256" && alg !== "ES256") {
    throw new Error(`AUTH_INVALID_TOKEN: disallowed algorithm '${String(alg)}'`);
  }

  const keyObj = createPublicKey({ key: jwk, format: "jwk" });
  const digestAlg = alg === "EdDSA" ? null : "sha256";
  const ok = cryptoVerify(digestAlg, Buffer.from(`${hSeg}.${pSeg}`, "utf8"), keyObj, b64urlDecode(sSeg));
  if (!ok) {
    throw new Error("AUTH_INVALID_TOKEN: signature check failed");
  }

  const claims = JSON.parse(b64urlDecode(pSeg).toString("utf8")) as Record<string, unknown>;
  if (claims.iss !== expected.issuer || claims.aud !== expected.audience) {
    throw new Error("AUTH_INVALID_TOKEN: issuer/audience mismatch");
  }
  const now = expected.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp <= now) {
    throw new Error("AUTH_INVALID_TOKEN: expired JWT");
  }
  return claims;
}
