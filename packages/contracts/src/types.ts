export type Tier = 1 | 2 | 3;
export type ActorTier = 0 | 1 | 2 | 3;
export type RiskClass = 0 | 1 | 2;
export type DataClassification = "operational" | "branch_confidential" | "hq_restricted";
export type BranchScope = "single_branch" | "cross_branch";
export type Sector = "retail" | "healthcare";
export type ToolSector = "retail" | "healthcare" | "shared";

export type KnownToolName =
  | "erp.inventory.lookup"
  | "erp.sales.summary"
  | "erp.docs.search"
  | "erp.docs.ingest"
  | "erp.inventory.adjust_stock"
  | "erp.inventory.rollback_adjustment"
  | "erp.pricing.override"
  | "erp.inventory.transfer_interbranch"
  | "health.supplies.lookup"
  | "health.metrics.summary"
  | "health.supplies.adjust_stock"
  | "health.formulary.transfer";

export interface OboTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  tenant_id: string;
  sector?: Sector;
  tier: Tier;
  branch_id: string;
  authorized_branches?: string[];
  allowed_tools: string[];
  max_risk_class: RiskClass;
  shadow_mode: boolean;
  jti: string;
  iat: number;
  exp: number;
}

export type PolicyVerdict = "ALLOW" | "DENY";

export type PolicyReasonCode =
  | "ALLOWED"
  | "ALLOWED_PENDING_HITL"
  | "DENY_MISSING_CONTEXT"
  | "DENY_INVALID_CONTEXT"
  | "DENY_CROSS_TENANT"
  | "DENY_CROSS_BRANCH"
  | "DENY_TIER_INSUFFICIENT"
  | "DENY_TOOL_NOT_ALLOWED"
  | "DENY_UNKNOWN_TOOL"
  | "DENY_SECTOR_MISMATCH"
  | "DENY_PRINCIPAL_MISMATCH"
  | "DENY_INACTIVE_ENTITY"
  | "DENY_RISK_CLASS_EXCEEDED"
  | "DENY_SHADOW_OVERRIDE_FORBIDDEN"
  | "DENY_INVALID_TOKEN"
  | "DENY_INTERNAL_ERROR";

export interface PolicyPrincipal {
  sub: string;
  tenant_id: string | null;
  tier: Tier | null;
  branch_id: string | null;
  authorized_branches?: string[];
}

export interface PolicyRequestedAction {
  tool_name: string;
  risk_class: RiskClass | null;
  target_tenant_id: string | null;
  target_branch_id: string | null;
  shadow_mode: boolean;
}

export interface PolicyEffectiveScope {
  tenant_id: string;
  max_tier: Tier;
  branch_ids: string[];
  max_risk_class: RiskClass;
  shadow_mode: boolean;
}

export interface PolicyDecision {
  decision_id: string;
  timestamp: string;
  verdict: PolicyVerdict;
  reason_code: PolicyReasonCode;
  reason: string;
  principal: PolicyPrincipal;
  requested_action: PolicyRequestedAction;
  effective_scope: PolicyEffectiveScope | null;
  tenant_sector?: Sector | null;
  obo_token_jti: string | null;
  hitl_required: boolean;
}

export interface ToolManifest {
  tool_name: string;
  version: string;
  sector: ToolSector;
  risk_class: RiskClass;
  min_tier: Tier;
  classification: DataClassification;
  branch_scope: BranchScope;
  requires_idempotency_key: boolean;
  supports_rollback: boolean;
  supports_shadow_mode: boolean;
  requires_hitl: boolean;
  hitl_approver_min_tier: 3 | null;
  description: string;
}

export interface ToolInvocation {
  invocation_id: string;
  tool_name: string;
  risk_class: RiskClass;
  tenant_id: string;
  branch_id: string;
  actor_sub: string;
  actor_tier: Tier;
  obo_token_jti: string;
  shadow_mode: boolean;
  idempotency_key: string | null;
  arguments: Record<string, unknown>;
  hitl_approval_id: string | null;
  requested_at: string;
}

export type HitlStatus = "PENDING_HITL" | "APPROVED" | "REJECTED" | "EXECUTED" | "EXPIRED";

export interface HitlRequest {
  approval_id: string;
  tenant_id: string;
  branch_id: string;
  target_branch_id: string | null;
  tool_name: string;
  risk_class: 2;
  status: HitlStatus;
  requested_by_sub: string;
  requested_by_tier: 2 | 3;
  required_approver_tier: 3;
  idempotency_key: string;
  request_payload_hash: string;
  request_payload: Record<string, unknown>;
  shadow_diff: Record<string, unknown> | null;
  decided_by_sub: string | null;
  decided_by_tier: 3 | null;
  decision_reason: string | null;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
}

export type AuditEventType =
  | "POLICY_VERDICT"
  | "RETRIEVAL_QUERY"
  | "TOOL_EXECUTION"
  | "SHADOW_PREVIEW"
  | "CLASS1_ROLLBACK"
  | "HITL_SUBMITTED"
  | "HITL_DECISION"
  | "SECURITY_VIOLATION"
  | "AUTH_EVENT";

export type AuditVerdict = "ALLOW" | "DENY" | "PENDING_HITL" | "SHADOW" | "ROLLED_BACK" | "ERROR";

export interface AuditEvent {
  event_id: string;
  seq_no: number;
  tenant_id: string;
  branch_id: string;
  actor_sub: string;
  actor_tier: ActorTier;
  event_type: AuditEventType;
  verdict: AuditVerdict;
  tool_name: string | null;
  risk_class: RiskClass | null;
  policy_decision_id: string | null;
  obo_token_jti: string | null;
  hitl_approval_id: string | null;
  payload: Record<string, unknown>;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export type ContractName =
  | "obo_token"
  | "policy_decision"
  | "tool_manifest"
  | "tool_invocation"
  | "hitl_request"
  | "audit_event";

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };
