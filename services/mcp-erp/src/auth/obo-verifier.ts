import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import {
  getToolManifest,
  validateOboToken,
  type OboTokenClaims,
  type PolicyReasonCode,
  type Tier,
  type ToolManifest,
} from "@odin/contracts";
import { computeEd25519Kid } from "../config/env.js";

function b64urlDecode(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Invalid base64url characters in JWT.");
  }
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

export class OboAuthError extends Error {
  readonly statusCode: 401 | 403;
  readonly reasonCode: PolicyReasonCode;

  constructor(statusCode: 401 | 403, reasonCode: PolicyReasonCode, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.reasonCode = reasonCode;
  }
}

export interface VerifyOboExpected {
  readonly iss: string;
  readonly aud: string;
  readonly kid: string;
  readonly publicKeyPem: string;
  readonly publicKey?: KeyObject;
  readonly nowSeconds?: number;
  readonly maxClockSkewSeconds?: number;
}

export interface VerifiedOboToken {
  readonly header: { alg: "EdDSA"; typ: string; kid: string };
  readonly claims: OboTokenClaims;
}

export interface ScopeAuthorizationRequest {
  readonly toolName: string;
  readonly tenantId: string;
  readonly branchId: string;
  readonly targetBranchId?: string | null;
  readonly actorSub?: string;
  readonly actorTier?: Tier;
  readonly oboTokenJti?: string;
  readonly riskClass?: number;
}

export interface AuthorizedInvocationScope {
  readonly manifest: ToolManifest;
  readonly claims: OboTokenClaims;
  readonly effectiveBranches: readonly string[];
}

export function extractBearerToken(authorizationHeader: string | string[] | undefined): string {
  if (authorizationHeader === undefined) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Missing Authorization Bearer token.");
  }
  if (Array.isArray(authorizationHeader)) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Multiple Authorization headers are forbidden.");
  }
  const trimmed = authorizationHeader.trim();
  const match = /^Bearer\s+([^\s]+)$/i.exec(trimmed);
  if (!match || !match[1]) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Authorization header must use Bearer scheme.");
  }
  return match[1];
}

/**
 * Fail-closed Ed25519 OBO capability verifier using public key material only.
 * Rejects HS256, alg:none, missing/mismatched kid, tampered payloads, expired tokens,
 * and schema-invalid claims.
 */
export function verifyOboToken(token: string, expected: VerifyOboExpected): VerifiedOboToken {
  if (!token || typeof token !== "string") {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Missing OBO token.");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Malformed JWT structure.");
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];
  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Empty JWT segment.");
  }

  let parsedHeader: unknown;
  try {
    parsedHeader = JSON.parse(b64urlDecode(encodedHeader).toString("utf8"));
  } catch (err) {
    if (err instanceof OboAuthError) {
      throw err;
    }
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Malformed JWT header.");
  }

  if (parsedHeader === null || typeof parsedHeader !== "object" || Array.isArray(parsedHeader)) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "JWT header must be a JSON object.");
  }

  const headerRec = parsedHeader as Record<string, unknown>;
  if (headerRec.alg !== "EdDSA") {
    throw new OboAuthError(
      401,
      "DENY_INVALID_TOKEN",
      `Forbidden JWT algorithm '${String(headerRec.alg)}'; only EdDSA is permitted.`,
    );
  }
  if (headerRec.typ !== undefined && headerRec.typ !== "JWT") {
    throw new OboAuthError(
      401,
      "DENY_INVALID_TOKEN",
      `Unexpected JWT typ '${String(headerRec.typ)}'.`,
    );
  }
  if (typeof headerRec.kid !== "string" || headerRec.kid !== expected.kid) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Missing or mismatched OBO key kid.");
  }

  const publicKey = expected.publicKey ?? createPublicKey(expected.publicKeyPem);
  if (publicKey.asymmetricKeyType !== "ed25519") {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Verifier public key must be Ed25519.");
  }
  if (computeEd25519Kid(publicKey) !== expected.kid) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Public key does not match expected kid.");
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = b64urlDecode(encodedSignature);
  const sigValid = cryptoVerify(null, Buffer.from(signingInput, "utf8"), publicKey, signature);
  if (!sigValid) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Invalid Ed25519 signature.");
  }

  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(b64urlDecode(encodedPayload).toString("utf8"));
  } catch (err) {
    if (err instanceof OboAuthError) {
      throw err;
    }
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "Malformed JWT payload.");
  }

  const validated = validateOboToken(parsedPayload);
  if (!validated.ok) {
    throw new OboAuthError(
      401,
      "DENY_INVALID_TOKEN",
      `OBO claims failed contract validation: ${validated.errors.join("; ")}`,
    );
  }

  const claims = validated.value;
  if (claims.iss !== expected.iss) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "OBO token issuer mismatch.");
  }
  if (claims.aud !== expected.aud) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "OBO token audience mismatch.");
  }

  const now = expected.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skew = expected.maxClockSkewSeconds ?? 5;
  if (claims.exp <= now) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "OBO capability token has expired.");
  }
  if (claims.iat > now + skew) {
    throw new OboAuthError(401, "DENY_INVALID_TOKEN", "OBO capability token iat is in the future.");
  }

  if (claims.tier !== 3 && claims.authorized_branches !== undefined) {
    if (
      claims.authorized_branches.length !== 1 ||
      claims.authorized_branches[0] !== claims.branch_id
    ) {
      throw new OboAuthError(
        403,
        "DENY_CROSS_BRANCH",
        `Tier ${claims.tier} token cannot hold multi-branch authorized_branches.`,
      );
    }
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

export function resolveEffectiveBranches(claims: OboTokenClaims): string[] {
  if (claims.tier === 3) {
    if (claims.authorized_branches && claims.authorized_branches.length > 0) {
      return [...claims.authorized_branches];
    }
    // Fail closed if authorized_branches omitted on Tier 3 token: narrow strictly to primary branch_id.
    return [claims.branch_id];
  }
  return [claims.branch_id];
}

export function resolveSafeAuditBranch(claims: OboTokenClaims): string {
  const effective = resolveEffectiveBranches(claims);
  if (effective.includes(claims.branch_id)) {
    return claims.branch_id;
  }
  return effective[0] ?? claims.branch_id;
}

/**
 * Deterministic authorization checks binding verified OBO claims to the tool invocation envelope.
 */
export function authorizeOboScope(
  claims: OboTokenClaims,
  req: ScopeAuthorizationRequest,
): AuthorizedInvocationScope {
  const manifest = getToolManifest(req.toolName);
  if (!manifest) {
    throw new OboAuthError(
      403,
      "DENY_UNKNOWN_TOOL",
      `Tool '${req.toolName}' is not registered in @odin/contracts TOOL_MANIFESTS.`,
    );
  }

  if (req.riskClass !== undefined && req.riskClass !== manifest.risk_class) {
    throw new OboAuthError(
      403,
      "DENY_RISK_CLASS_EXCEEDED",
      `Invocation risk_class ${req.riskClass} mismatches manifest Class ${manifest.risk_class} for '${manifest.tool_name}'.`,
    );
  }

  if (claims.tenant_id !== req.tenantId) {
    throw new OboAuthError(
      403,
      "DENY_CROSS_TENANT",
      `Cross-tenant invocation denied: token tenant '${claims.tenant_id}' !== request tenant '${req.tenantId}'.`,
    );
  }

  if (req.actorSub !== undefined && claims.sub !== req.actorSub) {
    throw new OboAuthError(
      403,
      "DENY_INVALID_TOKEN",
      `Invocation actor_sub '${req.actorSub}' mismatches OBO token sub '${claims.sub}'.`,
    );
  }

  if (req.actorTier !== undefined && claims.tier !== req.actorTier) {
    throw new OboAuthError(
      403,
      "DENY_TIER_INSUFFICIENT",
      `Invocation actor_tier ${req.actorTier} mismatches OBO token tier ${claims.tier}.`,
    );
  }

  if (req.oboTokenJti !== undefined && claims.jti !== req.oboTokenJti) {
    throw new OboAuthError(
      403,
      "DENY_INVALID_TOKEN",
      "Invocation obo_token_jti mismatches verified OBO token jti.",
    );
  }

  if (!claims.allowed_tools.includes(manifest.tool_name)) {
    throw new OboAuthError(
      403,
      "DENY_TOOL_NOT_ALLOWED",
      `OBO token allowed_tools excludes '${manifest.tool_name}'.`,
    );
  }

  if (claims.sector && manifest.sector !== "shared" && manifest.sector !== claims.sector) {
    throw new OboAuthError(
      403,
      "DENY_SECTOR_MISMATCH",
      `Cross-sector execution denied: token sector '${claims.sector}' cannot invoke ${manifest.sector} tool '${manifest.tool_name}'.`,
    );
  }

  if (manifest.tool_name === "erp.docs.ingest" && claims.tier < manifest.min_tier) {
    throw new OboAuthError(
      403,
      "DENY_TIER_INSUFFICIENT",
      `Token tier ${claims.tier} is below minimum Tier ${manifest.min_tier} required for '${manifest.tool_name}'.`,
    );
  }

  if (claims.tier === 1 && manifest.risk_class > 0) {
    throw new OboAuthError(
      403,
      "DENY_RISK_CLASS_EXCEEDED",
      `Tier 1 principal cannot invoke Class ${manifest.risk_class} tool '${manifest.tool_name}'.`,
    );
  }

  if (claims.tier < manifest.min_tier) {
    throw new OboAuthError(
      403,
      "DENY_TIER_INSUFFICIENT",
      `Token tier ${claims.tier} is below minimum Tier ${manifest.min_tier} required for '${manifest.tool_name}'.`,
    );
  }

  if (manifest.risk_class === 1 && claims.max_risk_class < 1) {
    throw new OboAuthError(
      403,
      "DENY_RISK_CLASS_EXCEEDED",
      `Token max_risk_class ${claims.max_risk_class} is insufficient for Class 1 tool '${manifest.tool_name}'.`,
    );
  }

  if (manifest.risk_class === 2 && claims.max_risk_class < 1) {
    throw new OboAuthError(
      403,
      "DENY_RISK_CLASS_EXCEEDED",
      `Token max_risk_class ${claims.max_risk_class} cannot stage or execute Class 2 tool '${manifest.tool_name}'.`,
    );
  }

  const effectiveBranches = resolveEffectiveBranches(claims);
  if (!effectiveBranches.includes(req.branchId)) {
    throw new OboAuthError(
      403,
      "DENY_CROSS_BRANCH",
      `Token authorized_branches [${effectiveBranches.join(", ")}] excludes branch '${req.branchId}'.`,
    );
  }

  if (manifest.branch_scope === "single_branch" && claims.tier !== 3 && req.branchId !== claims.branch_id) {
    throw new OboAuthError(
      403,
      "DENY_CROSS_BRANCH",
      `Tier ${claims.tier} token bound to '${claims.branch_id}' cannot access '${req.branchId}'.`,
    );
  }

  if (manifest.branch_scope === "cross_branch") {
    if (!req.targetBranchId) {
      throw new OboAuthError(
        403,
        "DENY_MISSING_CONTEXT",
        `Cross-branch tool '${manifest.tool_name}' requires a target branch.`,
      );
    }
    if (req.targetBranchId === req.branchId) {
      throw new OboAuthError(
        403,
        "DENY_INVALID_CONTEXT",
        `Cross-branch tool '${manifest.tool_name}' requires distinct source and target branches.`,
      );
    }
    // Live Class 2 execution (max_risk_class=2) or Tier 3 access requires authorized_branches to cover both branches.
    if ((claims.max_risk_class >= 2 || claims.tier === 3) && !effectiveBranches.includes(req.targetBranchId)) {
      throw new OboAuthError(
        403,
        "DENY_CROSS_BRANCH",
        `Token authorized_branches [${effectiveBranches.join(", ")}] excludes target branch '${req.targetBranchId}'.`,
      );
    }
  }

  return {
    manifest,
    claims,
    effectiveBranches,
  };
}
