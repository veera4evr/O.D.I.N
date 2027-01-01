import {
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import {
  validateOboToken,
  type OboTokenClaims,
  type PolicyDecision,
  type RiskClass,
} from "@odin/contracts";
import { computeEd25519Kid, type PolicyEngineSigningBundle } from "../config/env.js";
import type { PublicKeyJwkMetadata } from "../evaluator/types.js";

function b64urlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function b64urlDecode(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error("DENY_INVALID_TOKEN: invalid base64url characters");
  }
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

export interface MintFromDecisionInput {
  readonly decision: PolicyDecision;
  readonly allowedTools: readonly string[];
  readonly maxRiskClass: RiskClass;
  readonly nowSeconds?: number;
  readonly ttlSecondsOverride?: number;
}

export interface MintedOboToken {
  readonly token: string;
  readonly claims: OboTokenClaims;
}

export interface VerifyOboTokenExpected {
  readonly iss: string;
  readonly aud: string;
  readonly kid: string;
  readonly nowSeconds?: number;
  readonly maxClockSkewSeconds?: number;
}

export interface VerifiedOboToken {
  readonly header: { alg: "EdDSA"; typ: string; kid: string };
  readonly claims: OboTokenClaims;
}

export class OboTokenIssuer {
  readonly #privateKey: KeyObject;
  readonly #publicKey: KeyObject;
  private readonly issuer: string;
  private readonly audience: string;
  private readonly ttlSeconds: number;
  private readonly keyId: string;
  private readonly publicKeyPem: string;

  constructor(bundle: PolicyEngineSigningBundle) {
    if (bundle.privateKey.asymmetricKeyType !== "ed25519") {
      throw new Error("FAIL_CLOSED: OboTokenIssuer requires an Ed25519 private key");
    }
    if (bundle.publicKey.asymmetricKeyType !== "ed25519") {
      throw new Error("FAIL_CLOSED: OboTokenIssuer requires an Ed25519 public key");
    }
    this.#privateKey = bundle.privateKey;
    this.#publicKey = bundle.publicKey;
    this.issuer = bundle.config.issuer;
    this.audience = bundle.config.audience;
    this.ttlSeconds = bundle.config.ttlSeconds;
    this.keyId = bundle.config.keyId;
    this.publicKeyPem = bundle.config.publicKeyPem;
  }

  getPublicKeyMetadata(): PublicKeyJwkMetadata {
    return {
      kid: this.keyId,
      alg: "EdDSA",
      kty: "OKP",
      crv: "Ed25519",
      use: "sig",
      issuer: this.issuer,
      audience: this.audience,
      public_key_pem: this.publicKeyPem,
    };
  }

  getPublicKeyObject(): KeyObject {
    return this.#publicKey;
  }

  mintFromDecision(input: MintFromDecisionInput): MintedOboToken {
    const { decision, allowedTools, maxRiskClass } = input;
    if (decision.verdict !== "ALLOW") {
      throw new Error("SECURITY_VIOLATION: OBO capability token cannot be minted on DENY verdict");
    }
    if (!decision.effective_scope || !decision.obo_token_jti) {
      throw new Error("FAIL_CLOSED: ALLOW decision missing effective_scope or obo_token_jti");
    }
    if (!decision.principal.branch_id) {
      throw new Error("FAIL_CLOSED: ALLOW decision missing principal.branch_id");
    }
    if (allowedTools.length === 0) {
      throw new Error("FAIL_CLOSED: allowed_tools cannot be empty");
    }
    if (decision.effective_scope.max_tier === 1 && maxRiskClass !== 0) {
      throw new Error("SECURITY_VIOLATION: Tier 1 OBO token max_risk_class must be 0");
    }

    const ttl = input.ttlSecondsOverride ?? this.ttlSeconds;
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 300) {
      throw new Error(`FAIL_CLOSED: OBO token TTL must be an integer in [1, 300] (got ${ttl})`);
    }

    const iat = input.nowSeconds ?? Math.floor(Date.now() / 1000);
    const exp = iat + ttl;

    const claimsCandidate: OboTokenClaims = {
      iss: this.issuer,
      aud: this.audience,
      sub: decision.principal.sub,
      tenant_id: decision.effective_scope.tenant_id,
      ...(decision.tenant_sector ? { sector: decision.tenant_sector } : {}),
      tier: decision.effective_scope.max_tier,
      branch_id: decision.principal.branch_id,
      authorized_branches: [...decision.effective_scope.branch_ids],
      allowed_tools: [...new Set(allowedTools)],
      max_risk_class: maxRiskClass,
      shadow_mode: decision.effective_scope.shadow_mode,
      jti: decision.obo_token_jti || randomUUID(),
      iat,
      exp,
    };

    const validated = validateOboToken(claimsCandidate);
    if (!validated.ok) {
      throw new Error(`FAIL_CLOSED: generated OBO claims failed contract validation: ${validated.errors.join("; ")}`);
    }

    const header = { alg: "EdDSA", typ: "JWT", kid: this.keyId };
    const encodedHeader = b64urlEncode(JSON.stringify(header));
    const encodedPayload = b64urlEncode(JSON.stringify(validated.value));
    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), this.#privateKey);

    return {
      token: `${signingInput}.${b64urlEncode(signature)}`,
      claims: validated.value,
    };
  }
}

/**
 * Fail-closed Ed25519 OBO token verifier using ONLY public key material.
 * Rejects HS256, alg:none, missing/mismatched kid, expired tokens, and invalid claims.
 */
export function verifyOboToken(
  token: string,
  publicKeyPem: string,
  expected: VerifyOboTokenExpected,
): VerifiedOboToken {
  if (!token || typeof token !== "string") {
    throw new Error("DENY_INVALID_TOKEN: missing token");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("DENY_INVALID_TOKEN: malformed JWT structure");
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];
  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    throw new Error("DENY_INVALID_TOKEN: empty JWT segment");
  }

  let parsedHeader: unknown;
  try {
    parsedHeader = JSON.parse(b64urlDecode(encodedHeader).toString("utf8"));
  } catch {
    throw new Error("DENY_INVALID_TOKEN: malformed JWT header");
  }

  if (parsedHeader === null || typeof parsedHeader !== "object" || Array.isArray(parsedHeader)) {
    throw new Error("DENY_INVALID_TOKEN: JWT header must be an object");
  }
  const headerRec = parsedHeader as Record<string, unknown>;
  if (headerRec.alg !== "EdDSA") {
    throw new Error(`DENY_INVALID_TOKEN: forbidden JWT algorithm '${String(headerRec.alg)}'`);
  }
  if (headerRec.typ !== undefined && headerRec.typ !== "JWT") {
    throw new Error(`DENY_INVALID_TOKEN: unexpected JWT typ '${String(headerRec.typ)}'`);
  }
  if (typeof headerRec.kid !== "string" || headerRec.kid !== expected.kid) {
    throw new Error("DENY_INVALID_TOKEN: missing or mismatched kid");
  }

  const publicKey = createPublicKey(publicKeyPem);
  if (publicKey.asymmetricKeyType !== "ed25519") {
    throw new Error("DENY_INVALID_TOKEN: verifier public key must be Ed25519");
  }
  if (computeEd25519Kid(publicKey) !== expected.kid) {
    throw new Error("DENY_INVALID_TOKEN: public key does not match expected kid");
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = b64urlDecode(encodedSignature);
  const sigValid = cryptoVerify(null, Buffer.from(signingInput, "utf8"), publicKey, signature);
  if (!sigValid) {
    throw new Error("DENY_INVALID_TOKEN: invalid Ed25519 signature");
  }

  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(b64urlDecode(encodedPayload).toString("utf8"));
  } catch {
    throw new Error("DENY_INVALID_TOKEN: malformed JWT payload");
  }

  const validated = validateOboToken(parsedPayload);
  if (!validated.ok) {
    throw new Error(`DENY_INVALID_TOKEN: claims failed schema validation: ${validated.errors.join("; ")}`);
  }

  const claims = validated.value;
  if (claims.iss !== expected.iss) {
    throw new Error("DENY_INVALID_TOKEN: issuer mismatch");
  }
  if (claims.aud !== expected.aud) {
    throw new Error("DENY_INVALID_TOKEN: audience mismatch");
  }

  const now = expected.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = expected.maxClockSkewSeconds ?? 5;
  if (claims.exp <= now) {
    throw new Error("DENY_INVALID_TOKEN: token expired");
  }
  if (claims.iat > now + skew) {
    throw new Error("DENY_INVALID_TOKEN: token issued in the future");
  }

  return {
    header: {
      alg: "EdDSA",
      typ: typeof headerRec.typ === "string" ? headerRec.typ : "JWT",
      kid: headerRec.kid,
    },
    claims,
  };
}
