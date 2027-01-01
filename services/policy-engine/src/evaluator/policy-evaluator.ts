import { randomUUID } from "node:crypto";
import {
  getToolManifest,
  validatePolicyDecision,
  type PolicyDecision,
  type PolicyEffectiveScope,
  type PolicyPrincipal,
  type PolicyReasonCode,
  type PolicyRequestedAction,
  type RiskClass,
  type Sector,
  type Tier,
} from "@odin/contracts";
import {
  isValidIsoDateTimeFormat,
  isValidNonEmptyIdFormat,
  isValidTenantOrBranchFormat,
  isValidUuidFormat,
  validateEvaluateInput,
  validateHitlVerifyApproverInput,
  validateShadowModeToggleInput,
} from "./request-validators.js";
import {
  SYSTEM_AUDIT_BRANCH,
  SYSTEM_AUDIT_TENANT,
  type TenantPolicyStore,
} from "./tenant-policy.js";
import type {
  EvaluationOutcome,
  HitlVerifyOutcome,
  ShadowModeToggleOutcome,
} from "./types.js";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function sanitizeSub(raw: unknown): string {
  if (isValidNonEmptyIdFormat(raw)) {
    return raw;
  }
  return "anonymous_invalid";
}

function sanitizeTier(raw: unknown): Tier | null {
  return raw === 1 || raw === 2 || raw === 3 ? raw : null;
}

function sanitizeNullableString(raw: unknown): string | null {
  return typeof raw === "string" ? raw : null;
}

function sanitizeRiskClass(raw: unknown): RiskClass | null {
  return raw === 0 || raw === 1 || raw === 2 ? raw : null;
}

function sanitizeToolName(raw: unknown): string {
  if (typeof raw === "string" && raw.length >= 1 && raw.length <= 128) {
    return raw;
  }
  return "invalid_tool";
}

function sanitizePrincipalForDecision(rawPrincipal: unknown): PolicyPrincipal {
  const rec = asRecord(rawPrincipal);
  const sub = sanitizeSub(rec?.sub);
  const tenant_id = sanitizeNullableString(rec?.tenant_id);
  const tier = sanitizeTier(rec?.tier);
  const branch_id = sanitizeNullableString(rec?.branch_id);

  const result: PolicyPrincipal = {
    sub,
    tenant_id,
    tier,
    branch_id,
  };

  if (Array.isArray(rec?.authorized_branches)) {
    const validBranches = rec.authorized_branches.filter((b): b is string =>
      isValidTenantOrBranchFormat(b),
    );
    const deduped = [...new Set(validBranches)];
    if (deduped.length > 0 && deduped.length === rec.authorized_branches.length) {
      result.authorized_branches = deduped;
    }
  }

  return result;
}

function sanitizeRequestedActionForDecision(rawAction: unknown): PolicyRequestedAction {
  const rec = asRecord(rawAction);
  return {
    tool_name: sanitizeToolName(rec?.tool_name),
    risk_class: sanitizeRiskClass(rec?.risk_class),
    target_tenant_id: sanitizeNullableString(rec?.target_tenant_id),
    target_branch_id: sanitizeNullableString(rec?.target_branch_id),
    shadow_mode: typeof rec?.shadow_mode === "boolean" ? rec.shadow_mode : true,
  };
}

function resolveAuditScope(
  principal: PolicyPrincipal,
  tenantStore: TenantPolicyStore,
): { auditTenantId: string; auditBranchId: string; auditActorTier: 0 | Tier; auditActorSub: string } {
  const auditTenantId =
    principal.tenant_id && tenantStore.hasTenant(principal.tenant_id)
      ? principal.tenant_id
      : SYSTEM_AUDIT_TENANT;
  const auditBranchId =
    auditTenantId !== SYSTEM_AUDIT_TENANT &&
    principal.branch_id &&
    tenantStore.isBranchInTenant(auditTenantId, principal.branch_id)
      ? principal.branch_id
      : SYSTEM_AUDIT_BRANCH;
  const auditActorTier: 0 | Tier = principal.tier ?? 0;
  const auditActorSub = principal.sub;

  return {
    auditTenantId,
    auditBranchId,
    auditActorTier,
    auditActorSub,
  };
}

function assertValidDecision(decision: PolicyDecision): PolicyDecision {
  const validated = validatePolicyDecision(decision);
  if (!validated.ok) {
    throw new Error(`FAIL_CLOSED: internal PolicyDecision validation error: ${validated.errors.join("; ")}`);
  }
  return validated.value;
}

function buildDenyDecision(params: {
  reasonCode: PolicyReasonCode;
  reason: string;
  principal: PolicyPrincipal;
  requestedAction: PolicyRequestedAction;
  tenantSector?: Sector | null;
  nowIso: string;
}): PolicyDecision {
  return assertValidDecision({
    decision_id: randomUUID(),
    timestamp: params.nowIso,
    verdict: "DENY",
    reason_code: params.reasonCode,
    reason: params.reason.slice(0, 512),
    principal: params.principal,
    requested_action: params.requestedAction,
    effective_scope: null,
    tenant_sector: params.tenantSector ?? null,
    obo_token_jti: null,
    hitl_required: false,
  });
}

function buildAllowDecision(params: {
  reasonCode: "ALLOWED" | "ALLOWED_PENDING_HITL";
  reason: string;
  principal: PolicyPrincipal;
  requestedAction: PolicyRequestedAction;
  effectiveScope: PolicyEffectiveScope;
  tenantSector: Sector;
  hitlRequired: boolean;
  nowIso: string;
}): PolicyDecision {
  return assertValidDecision({
    decision_id: randomUUID(),
    timestamp: params.nowIso,
    verdict: "ALLOW",
    reason_code: params.reasonCode,
    reason: params.reason.slice(0, 512),
    principal: params.principal,
    requested_action: params.requestedAction,
    effective_scope: params.effectiveScope,
    tenant_sector: params.tenantSector,
    obo_token_jti: randomUUID(),
    hitl_required: params.hitlRequired,
  });
}

function validatePrincipalContext(
  principal: PolicyPrincipal,
  tenantStore: TenantPolicyStore,
): { ok: true; tenantBranches: readonly string[]; effectiveBranches: string[] } | { ok: false; reasonCode: PolicyReasonCode; reason: string } {
  if (
    !principal.sub ||
    !principal.tenant_id ||
    principal.tier === null ||
    !principal.branch_id
  ) {
    return {
      ok: false,
      reasonCode: "DENY_MISSING_CONTEXT",
      reason: "Principal must include non-null sub, tenant_id, tier, and branch_id.",
    };
  }

  if (
    !isValidNonEmptyIdFormat(principal.sub) ||
    !isValidTenantOrBranchFormat(principal.tenant_id) ||
    !isValidTenantOrBranchFormat(principal.branch_id)
  ) {
    return {
      ok: false,
      reasonCode: "DENY_INVALID_CONTEXT",
      reason: "Principal contains invalid identifier format.",
    };
  }

  const tenant = tenantStore.getTenant(principal.tenant_id);
  if (!tenant) {
    return {
      ok: false,
      reasonCode: "DENY_INVALID_CONTEXT",
      reason: `Unknown tenant '${principal.tenant_id}'.`,
    };
  }
  if (tenant.is_active === false) {
    return {
      ok: false,
      reasonCode: "DENY_INACTIVE_ENTITY",
      reason: `Tenant '${principal.tenant_id}' is inactive.`,
    };
  }

  if (!tenantStore.isBranchInTenant(principal.tenant_id, principal.branch_id)) {
    const owner = tenantStore.findBranchOwner(principal.branch_id);
    if (owner && owner !== principal.tenant_id) {
      return {
        ok: false,
        reasonCode: "DENY_CROSS_TENANT",
        reason: `Branch '${principal.branch_id}' does not belong to tenant '${principal.tenant_id}'.`,
      };
    }
    return {
      ok: false,
      reasonCode: "DENY_INVALID_CONTEXT",
      reason: `Unknown branch '${principal.branch_id}' for tenant '${principal.tenant_id}'.`,
    };
  }

  if (principal.authorized_branches !== undefined) {
    if (principal.authorized_branches.length === 0) {
      return {
        ok: false,
        reasonCode: "DENY_INVALID_CONTEXT",
        reason: "authorized_branches cannot be empty when provided.",
      };
    }
    const deduped = new Set(principal.authorized_branches);
    if (deduped.size !== principal.authorized_branches.length) {
      return {
        ok: false,
        reasonCode: "DENY_INVALID_CONTEXT",
        reason: "authorized_branches must contain unique branch identifiers.",
      };
    }
    for (const branch of principal.authorized_branches) {
      if (!isValidTenantOrBranchFormat(branch)) {
        return {
          ok: false,
          reasonCode: "DENY_INVALID_CONTEXT",
          reason: `Invalid authorized_branches entry '${branch}'.`,
        };
      }
      if (!tenantStore.isBranchInTenant(principal.tenant_id, branch)) {
        const owner = tenantStore.findBranchOwner(branch);
        if (owner && owner !== principal.tenant_id) {
          return {
            ok: false,
            reasonCode: "DENY_CROSS_TENANT",
            reason: `authorized_branches includes foreign tenant branch '${branch}'.`,
          };
        }
        return {
          ok: false,
          reasonCode: "DENY_INVALID_CONTEXT",
          reason: `authorized_branches includes unknown branch '${branch}'.`,
        };
      }
      if (principal.tier !== 3 && branch !== principal.branch_id) {
        return {
          ok: false,
          reasonCode: "DENY_CROSS_BRANCH",
          reason: `Tier ${principal.tier} principal cannot expand authorized_branches to '${branch}'.`,
        };
      }
    }
  }

  const effectiveBranches =
    principal.tier === 3
      ? principal.authorized_branches && principal.authorized_branches.length > 0
        ? [...principal.authorized_branches]
        : [...tenant.branches]
      : [principal.branch_id];

  return {
    ok: true,
    tenantBranches: tenant.branches,
    effectiveBranches,
  };
}

/**
 * Zero-LLM deterministic policy evaluator for `POST /v1/evaluate`.
 * Class 2 tools always require HITL and cap minted OBO tokens to `max_risk_class: 1`
 * (staging-only); `max_risk_class: 2` is reserved strictly for `verifyHitlApprover`.
 */
export function evaluatePolicyRequest(
  rawInput: unknown,
  tenantStore: TenantPolicyStore,
  now = new Date(),
): EvaluationOutcome {
  const nowIso = now.toISOString();
  const rootRec = asRecord(rawInput);
  const sanitizedPrincipal = sanitizePrincipalForDecision(rootRec?.principal);
  const sanitizedAction = sanitizeRequestedActionForDecision(rootRec?.requested_action);
  const auditScope = resolveAuditScope(sanitizedPrincipal, tenantStore);

  const failDeny = (reasonCode: PolicyReasonCode, reason: string): EvaluationOutcome => ({
    decision: buildDenyDecision({
      reasonCode,
      reason,
      principal: sanitizedPrincipal,
      requestedAction: sanitizedAction,
      tenantSector: sanitizedPrincipal.tenant_id ? tenantStore.getSector(sanitizedPrincipal.tenant_id) : null,
      nowIso,
    }),
    approvedTool: null,
    tokenMaxRiskClass: null,
    ...auditScope,
  });

  const schemaCheck = validateEvaluateInput(rawInput);
  if (!schemaCheck.ok) {
    const missingRequired = schemaCheck.errors.some((e) => e.includes("must have required property"));
    return failDeny(
      missingRequired ? "DENY_MISSING_CONTEXT" : "DENY_INVALID_CONTEXT",
      `Request schema validation failed: ${schemaCheck.errors.join("; ")}`,
    );
  }

  const { principal, requested_action } = schemaCheck.value;
  const principalCheck = validatePrincipalContext(principal, tenantStore);
  if (!principalCheck.ok) {
    return failDeny(principalCheck.reasonCode, principalCheck.reason);
  }

  const dbPrincipal = tenantStore.getPrincipalRecord(principal.tenant_id as string, principal.sub);
  if (dbPrincipal) {
    if (!dbPrincipal.is_active) {
      return failDeny("DENY_INACTIVE_ENTITY", `Principal '${principal.sub}' is inactive.`);
    }
    if (dbPrincipal.tier !== principal.tier) {
      return failDeny(
        "DENY_PRINCIPAL_MISMATCH",
        `Principal '${principal.sub}' claimed tier ${String(principal.tier)} != DB tier ${String(dbPrincipal.tier)}.`,
      );
    }
    const unitAllowed =
      dbPrincipal.primary_unit_id === principal.branch_id ||
      dbPrincipal.authorized_units.includes(principal.branch_id as string);
    if (!unitAllowed) {
      return failDeny(
        "DENY_PRINCIPAL_MISMATCH",
        `Principal '${principal.sub}' is not assigned to org unit '${String(principal.branch_id)}'.`,
      );
    }
    if (principal.authorized_branches) {
      const dbSet = new Set(dbPrincipal.authorized_units);
      for (const b of principal.authorized_branches) {
        if (!dbSet.has(b)) {
          return failDeny(
            "DENY_CROSS_BRANCH",
            `Principal '${principal.sub}' authorized_branches excludes '${b}'.`,
          );
        }
      }
    }
  } else if (tenantStore.isRegisteredPrincipalRequired()) {
    return failDeny(
      "DENY_PRINCIPAL_MISMATCH",
      `Principal '${principal.sub}' is not registered in tenant '${String(principal.tenant_id)}'.`,
    );
  }

  if (!requested_action.target_tenant_id || !requested_action.target_branch_id) {
    return failDeny(
      "DENY_MISSING_CONTEXT",
      "requested_action must specify non-null target_tenant_id and target_branch_id.",
    );
  }

  if (
    !isValidTenantOrBranchFormat(requested_action.target_tenant_id) ||
    !isValidTenantOrBranchFormat(requested_action.target_branch_id)
  ) {
    return failDeny(
      "DENY_INVALID_CONTEXT",
      "requested_action target_tenant_id or target_branch_id has invalid format.",
    );
  }

  const tenantId = principal.tenant_id as string;
  const principalBranchId = principal.branch_id as string;
  const principalTier = principal.tier as Tier;

  if (requested_action.target_tenant_id !== tenantId) {
    return failDeny(
      "DENY_CROSS_TENANT",
      `Cross-tenant access denied: principal tenant '${tenantId}' cannot target '${requested_action.target_tenant_id}'.`,
    );
  }

  if (!tenantStore.isBranchInTenant(tenantId, requested_action.target_branch_id)) {
    const owner = tenantStore.findBranchOwner(requested_action.target_branch_id);
    if (owner && owner !== tenantId) {
      return failDeny(
        "DENY_CROSS_TENANT",
        `Cross-tenant branch target '${requested_action.target_branch_id}' denied for tenant '${tenantId}'.`,
      );
    }
    return failDeny(
      "DENY_INVALID_CONTEXT",
      `Unknown target_branch_id '${requested_action.target_branch_id}' in tenant '${tenantId}'.`,
    );
  }

  const manifest = getToolManifest(requested_action.tool_name);
  if (!manifest) {
    return failDeny(
      "DENY_UNKNOWN_TOOL",
      `Tool '${requested_action.tool_name}' is not registered in @odin/contracts manifests.`,
    );
  }

  const tenantSector = tenantStore.getSector(tenantId) ?? "retail";
  if (manifest.sector !== "shared" && manifest.sector !== tenantSector) {
    return failDeny(
      "DENY_SECTOR_MISMATCH",
      `Cross-sector access denied: tenant '${tenantId}' (${tenantSector}) cannot invoke ${manifest.sector} tool '${manifest.tool_name}'.`,
    );
  }

  if (requested_action.risk_class !== null) {
    if (requested_action.risk_class < manifest.risk_class) {
      return failDeny(
        "DENY_RISK_CLASS_EXCEEDED",
        `Requested risk_class ${requested_action.risk_class} attempts to downgrade '${manifest.tool_name}' Class ${manifest.risk_class}.`,
      );
    }
    if (requested_action.risk_class > manifest.risk_class) {
      return failDeny(
        "DENY_INVALID_CONTEXT",
        `Requested risk_class ${requested_action.risk_class} does not match manifest Class ${manifest.risk_class}.`,
      );
    }
  }

  if (manifest.tool_name === "erp.docs.ingest" && principalTier < manifest.min_tier) {
    return failDeny(
      "DENY_TIER_INSUFFICIENT",
      `Tier ${principalTier} principal '${principal.sub}' lacks minimum Tier ${manifest.min_tier} required for '${manifest.tool_name}'.`,
    );
  }

  if (principalTier === 1 && manifest.risk_class > 0) {
    return failDeny(
      "DENY_RISK_CLASS_EXCEEDED",
      `Tier 1 principal '${principal.sub}' is capped at Class 0 read-only tools (cannot invoke Class ${manifest.risk_class} '${manifest.tool_name}').`,
    );
  }

  if (principalTier < manifest.min_tier) {
    return failDeny(
      "DENY_TIER_INSUFFICIENT",
      `Tier ${principalTier} principal '${principal.sub}' lacks minimum Tier ${manifest.min_tier} required for '${manifest.tool_name}'.`,
    );
  }

  if (principalTier === 1 || principalTier === 2) {
    if (manifest.branch_scope === "single_branch") {
      if (requested_action.target_branch_id !== principalBranchId) {
        return failDeny(
          "DENY_CROSS_BRANCH",
          `Tier ${principalTier} principal assigned to '${principalBranchId}' cannot access '${requested_action.target_branch_id}'.`,
        );
      }
    } else if (requested_action.target_branch_id === principalBranchId) {
      return failDeny(
        "DENY_INVALID_CONTEXT",
        `Cross-branch tool '${manifest.tool_name}' requires a distinct target_branch_id from '${principalBranchId}'.`,
      );
    }
  } else {
    if (!principalCheck.effectiveBranches.includes(requested_action.target_branch_id)) {
      return failDeny(
        "DENY_CROSS_BRANCH",
        `Tier 3 principal authorized_branches excludes target branch '${requested_action.target_branch_id}'.`,
      );
    }
  }

  const tenantShadowMode = tenantStore.getShadowMode(tenantId);
  const effectiveShadowMode = tenantShadowMode ? true : requested_action.shadow_mode;
  const hitlRequired = manifest.requires_hitl;

  // Security Refinement #1:
  // On /v1/evaluate, Class 2 tools always cap minted OBO tokens at max_risk_class = 1
  // (staging PENDING_HITL + Shadow diff only); max_risk_class = 2 requires Tier 3 HITL verification.
  const tokenMaxRiskClass: RiskClass = hitlRequired ? 1 : manifest.risk_class;
  const reasonCode = hitlRequired ? "ALLOWED_PENDING_HITL" : "ALLOWED";
  const reason = hitlRequired
    ? `Tier ${principalTier} permitted to stage Class 2 '${manifest.tool_name}' in PENDING_HITL (OBO token capped at Class 1; Shadow Mode=${String(effectiveShadowMode)}).`
    : `Tier ${principalTier} authorized for Class ${manifest.risk_class} '${manifest.tool_name}' (Shadow Mode=${String(effectiveShadowMode)}).`;

  const decision = buildAllowDecision({
    reasonCode,
    reason,
    principal,
    requestedAction: requested_action,
    effectiveScope: {
      tenant_id: tenantId,
      max_tier: principalTier,
      branch_ids: principalCheck.effectiveBranches,
      max_risk_class: tokenMaxRiskClass,
      shadow_mode: effectiveShadowMode,
    },
    tenantSector,
    hitlRequired,
    nowIso,
  });

  return {
    decision,
    approvedTool: manifest.tool_name,
    tokenMaxRiskClass,
    ...auditScope,
  };
}

/**
 * Deterministic Class 2 HITL approver verifier for `POST /v1/hitl/verify-approver`.
 * Enforces `approver_tier === 3`, same `tenant_id`, Separation of Duties (`approver.sub !== requested_by_sub`),
 * required `status === "PENDING_HITL"`, non-expired `expires_at`, and branch authority.
 */
export function evaluateHitlApprover(
  rawInput: unknown,
  tenantStore: TenantPolicyStore,
  now = new Date(),
): HitlVerifyOutcome {
  const nowIso = now.toISOString();
  const rootRec = asRecord(rawInput);
  const approverRec = asRecord(rootRec?.approver);
  const hitlRec = asRecord(rootRec?.hitl_request);

  const sanitizedApprover = sanitizePrincipalForDecision(approverRec);
  const sanitizedAction = sanitizeRequestedActionForDecision({
    tool_name: hitlRec?.tool_name,
    risk_class: hitlRec?.risk_class,
    target_tenant_id: hitlRec?.tenant_id,
    target_branch_id: hitlRec?.target_branch_id ?? hitlRec?.branch_id,
    shadow_mode:
      typeof hitlRec?.tenant_id === "string"
        ? tenantStore.getShadowMode(hitlRec.tenant_id)
        : true,
  });
  const auditScope = resolveAuditScope(sanitizedApprover, tenantStore);

  const failHitlDeny = (reasonCode: PolicyReasonCode, reason: string): HitlVerifyOutcome => ({
    approverVerified: false,
    decision: buildDenyDecision({
      reasonCode,
      reason,
      principal: sanitizedApprover,
      requestedAction: sanitizedAction,
      nowIso,
    }),
    approvalId: isValidUuidFormat(hitlRec?.approval_id) ? (hitlRec.approval_id as string) : null,
    approvedTool: null,
    tokenMaxRiskClass: null,
    ...auditScope,
  });

  const schemaCheck = validateHitlVerifyApproverInput(rawInput);
  if (!schemaCheck.ok) {
    const missingRequired = schemaCheck.errors.some((e) => e.includes("must have required property"));
    return failHitlDeny(
      missingRequired ? "DENY_MISSING_CONTEXT" : "DENY_INVALID_CONTEXT",
      `HITL verification schema failed: ${schemaCheck.errors.join("; ")}`,
    );
  }

  const { approver, hitl_request } = schemaCheck.value;
  if (
    !hitl_request.approval_id ||
    !hitl_request.tenant_id ||
    !hitl_request.branch_id ||
    !hitl_request.requested_by_sub ||
    hitl_request.requested_by_tier === null ||
    hitl_request.risk_class === null ||
    !hitl_request.status ||
    !hitl_request.expires_at
  ) {
    return failHitlDeny(
      "DENY_MISSING_CONTEXT",
      "hitl_request must provide approval_id, tenant_id, branch_id, requested_by_sub, requested_by_tier, risk_class, status, and expires_at.",
    );
  }

  if (
    !isValidUuidFormat(hitl_request.approval_id) ||
    !isValidTenantOrBranchFormat(hitl_request.tenant_id) ||
    !isValidTenantOrBranchFormat(hitl_request.branch_id) ||
    !isValidNonEmptyIdFormat(hitl_request.requested_by_sub) ||
    (hitl_request.requested_by_tier !== 2 && hitl_request.requested_by_tier !== 3) ||
    hitl_request.risk_class !== 2
  ) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      "hitl_request contains invalid approval identifiers, requester tier, or risk_class.",
    );
  }

  if (
    hitl_request.target_branch_id !== null &&
    !isValidTenantOrBranchFormat(hitl_request.target_branch_id)
  ) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      "hitl_request target_branch_id has invalid format.",
    );
  }

  // Security Refinement #2: Strictly require status === "PENDING_HITL" and valid non-expired expires_at.
  if (hitl_request.status !== "PENDING_HITL") {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      `HITL request status must be 'PENDING_HITL' (got '${String(hitl_request.status)}').`,
    );
  }

  if (!isValidIsoDateTimeFormat(hitl_request.expires_at)) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      "HITL request expires_at must be a valid ISO-8601 date-time string.",
    );
  }
  const expiresAtMs = Date.parse(hitl_request.expires_at);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now.getTime()) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      "HITL request has expired and cannot be approved.",
    );
  }

  const approverCheck = validatePrincipalContext(approver, tenantStore);
  if (!approverCheck.ok) {
    return failHitlDeny(approverCheck.reasonCode, approverCheck.reason);
  }

  const approverTenantId = approver.tenant_id as string;
  if (!tenantStore.hasTenant(hitl_request.tenant_id)) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      `Unknown hitl_request tenant '${hitl_request.tenant_id}'.`,
    );
  }

  if (approverTenantId !== hitl_request.tenant_id) {
    return failHitlDeny(
      "DENY_CROSS_TENANT",
      `Cross-tenant HITL approval denied: approver tenant '${approverTenantId}' !== request tenant '${hitl_request.tenant_id}'.`,
    );
  }

  if (!tenantStore.isBranchInTenant(hitl_request.tenant_id, hitl_request.branch_id)) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      `Unknown hitl_request branch '${hitl_request.branch_id}' for tenant '${hitl_request.tenant_id}'.`,
    );
  }

  if (
    hitl_request.target_branch_id !== null &&
    !tenantStore.isBranchInTenant(hitl_request.tenant_id, hitl_request.target_branch_id)
  ) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      `Unknown hitl_request target_branch_id '${hitl_request.target_branch_id}' for tenant '${hitl_request.tenant_id}'.`,
    );
  }

  if (approver.tier !== 3) {
    return failHitlDeny(
      "DENY_TIER_INSUFFICIENT",
      `HITL approval requires Tier 3 HQ Admin authority (got Tier ${String(approver.tier)}).`,
    );
  }

  if (approver.sub === hitl_request.requested_by_sub) {
    return failHitlDeny(
      "DENY_TOOL_NOT_ALLOWED",
      `Separation of duties violation: requester '${hitl_request.requested_by_sub}' cannot self-approve HITL request '${hitl_request.approval_id}'.`,
    );
  }

  const dbApprover = tenantStore.getPrincipalRecord(approverTenantId, approver.sub);
  if (dbApprover) {
    if (!dbApprover.is_active) {
      return failHitlDeny("DENY_INACTIVE_ENTITY", `Approver '${approver.sub}' is inactive.`);
    }
    if (dbApprover.tier !== 3) {
      return failHitlDeny(
        "DENY_PRINCIPAL_MISMATCH",
        `Principal '${approver.sub}' DB tier ${String(dbApprover.tier)} cannot claim Tier 3 approver authority.`,
      );
    }
  }

  if (!approverCheck.effectiveBranches.includes(hitl_request.branch_id)) {
    return failHitlDeny(
      "DENY_CROSS_BRANCH",
      `Approver authorized_branches excludes source branch '${hitl_request.branch_id}'.`,
    );
  }

  if (
    hitl_request.target_branch_id !== null &&
    !approverCheck.effectiveBranches.includes(hitl_request.target_branch_id)
  ) {
    return failHitlDeny(
      "DENY_CROSS_BRANCH",
      `Approver authorized_branches excludes target branch '${hitl_request.target_branch_id}'.`,
    );
  }

  const manifest = getToolManifest(hitl_request.tool_name);
  if (!manifest) {
    return failHitlDeny(
      "DENY_UNKNOWN_TOOL",
      `Tool '${hitl_request.tool_name}' is not registered in @odin/contracts manifests.`,
    );
  }

  const hitlTenantSector = tenantStore.getSector(approverTenantId) ?? "retail";
  if (manifest.sector !== "shared" && manifest.sector !== hitlTenantSector) {
    return failHitlDeny(
      "DENY_SECTOR_MISMATCH",
      `Cross-sector HITL approval denied: tenant '${approverTenantId}' (${hitlTenantSector}) cannot approve ${manifest.sector} tool '${manifest.tool_name}'.`,
    );
  }

  if (manifest.risk_class !== 2 || !manifest.requires_hitl || manifest.hitl_approver_min_tier !== 3) {
    return failHitlDeny(
      "DENY_INVALID_CONTEXT",
      `Tool '${manifest.tool_name}' is not a Tier-3-gated Class 2 HITL tool.`,
    );
  }

  const effectiveShadowMode = tenantStore.getShadowMode(approverTenantId);
  const decision = buildAllowDecision({
    reasonCode: "ALLOWED",
    reason: `Tier 3 approver '${approver.sub}' verified for Class 2 HITL '${hitl_request.approval_id}' (${manifest.tool_name}; requester '${hitl_request.requested_by_sub}').`,
    principal: approver,
    requestedAction: {
      tool_name: manifest.tool_name,
      risk_class: 2,
      target_tenant_id: hitl_request.tenant_id,
      target_branch_id: hitl_request.target_branch_id ?? hitl_request.branch_id,
      shadow_mode: effectiveShadowMode,
    },
    effectiveScope: {
      tenant_id: approverTenantId,
      max_tier: 3,
      branch_ids: approverCheck.effectiveBranches,
      max_risk_class: 2,
      shadow_mode: effectiveShadowMode,
    },
    tenantSector: hitlTenantSector,
    hitlRequired: false,
    nowIso,
  });

  return {
    approverVerified: true,
    decision,
    approvalId: hitl_request.approval_id,
    approvedTool: manifest.tool_name,
    tokenMaxRiskClass: 2,
    ...auditScope,
  };
}

/**
 * Deterministic Shadow-to-Live gate for `POST /v1/shadow-mode`.
 * Does NOT mutate `tenantStore` directly — caller commits state ONLY after WORM audit succeeds.
 */
export function evaluateShadowModeToggle(
  rawInput: unknown,
  tenantStore: TenantPolicyStore,
  now = new Date(),
): ShadowModeToggleOutcome {
  const nowIso = now.toISOString();
  const rootRec = asRecord(rawInput);
  const sanitizedPrincipal = sanitizePrincipalForDecision(rootRec?.principal);
  const requestedTenant = sanitizeNullableString(rootRec?.tenant_id);
  const requestedShadow = typeof rootRec?.shadow_mode === "boolean" ? rootRec.shadow_mode : true;
  const sanitizedAction = sanitizeRequestedActionForDecision({
    tool_name: "erp.shadow_mode.toggle",
    risk_class: 2,
    target_tenant_id: requestedTenant,
    target_branch_id: sanitizedPrincipal.branch_id,
    shadow_mode: requestedShadow,
  });
  const auditScope = resolveAuditScope(sanitizedPrincipal, tenantStore);

  const failToggleDeny = (reasonCode: PolicyReasonCode, reason: string): ShadowModeToggleOutcome => ({
    decision: buildDenyDecision({
      reasonCode,
      reason,
      principal: sanitizedPrincipal,
      requestedAction: sanitizedAction,
      nowIso,
    }),
    targetTenantId: requestedTenant,
    previousShadowMode: null,
    nextShadowMode: null,
    ...auditScope,
  });

  const schemaCheck = validateShadowModeToggleInput(rawInput);
  if (!schemaCheck.ok) {
    const missingRequired = schemaCheck.errors.some((e) => e.includes("must have required property"));
    return failToggleDeny(
      missingRequired ? "DENY_MISSING_CONTEXT" : "DENY_INVALID_CONTEXT",
      `Shadow mode toggle schema failed: ${schemaCheck.errors.join("; ")}`,
    );
  }

  const { principal, tenant_id, shadow_mode } = schemaCheck.value;
  if (!tenant_id) {
    return failToggleDeny("DENY_MISSING_CONTEXT", "tenant_id is required.");
  }

  const principalCheck = validatePrincipalContext(principal, tenantStore);
  if (!principalCheck.ok) {
    return failToggleDeny(principalCheck.reasonCode, principalCheck.reason);
  }

  const principalTenantId = principal.tenant_id as string;
  if (!tenantStore.hasTenant(tenant_id)) {
    return failToggleDeny("DENY_INVALID_CONTEXT", `Unknown target tenant '${tenant_id}'.`);
  }

  if (principalTenantId !== tenant_id) {
    return failToggleDeny(
      "DENY_CROSS_TENANT",
      `Cross-tenant Shadow Mode toggle denied: '${principalTenantId}' cannot modify '${tenant_id}'.`,
    );
  }

  if (principal.tier !== 3) {
    return failToggleDeny(
      "DENY_SHADOW_OVERRIDE_FORBIDDEN",
      `Only Tier 3 HQ Admin may toggle tenant Shadow Mode (got Tier ${String(principal.tier)}).`,
    );
  }

  const dbTogglePrincipal = tenantStore.getPrincipalRecord(tenant_id, principal.sub);
  if (dbTogglePrincipal && (!dbTogglePrincipal.is_active || dbTogglePrincipal.tier !== 3)) {
    return failToggleDeny(
      "DENY_PRINCIPAL_MISMATCH",
      `Principal '${principal.sub}' is inactive or does not hold DB Tier 3 authority.`,
    );
  }

  const toggleTenantSector = tenantStore.getSector(tenant_id) ?? "retail";
  const previousShadowMode = tenantStore.getShadowMode(tenant_id);
  const decision = buildAllowDecision({
    reasonCode: "ALLOWED",
    reason: `Tier 3 principal '${principal.sub}' authorized to set tenant '${tenant_id}' shadow_mode=${String(shadow_mode)}.`,
    principal,
    requestedAction: {
      tool_name: "erp.shadow_mode.toggle",
      risk_class: 2,
      target_tenant_id: tenant_id,
      target_branch_id: principal.branch_id as string,
      shadow_mode,
    },
    effectiveScope: {
      tenant_id,
      max_tier: 3,
      branch_ids: principalCheck.effectiveBranches,
      max_risk_class: 2,
      shadow_mode,
    },
    tenantSector: toggleTenantSector,
    hitlRequired: false,
    nowIso,
  });

  return {
    decision,
    targetTenantId: tenant_id,
    previousShadowMode,
    nextShadowMode: shadow_mode,
    ...auditScope,
  };
}
