import type {
  HitlStatus,
  OboTokenClaims,
  PolicyDecision,
  PolicyPrincipal,
  PolicyRequestedAction,
  RiskClass,
  Tier,
} from "@odin/contracts";

export interface EvaluateRequest {
  principal: PolicyPrincipal;
  requested_action: PolicyRequestedAction;
}

export interface HitlVerifyCandidate {
  approval_id: string;
  tenant_id: string | null;
  branch_id: string | null;
  target_branch_id: string | null;
  tool_name: string;
  risk_class: number | null;
  status?: HitlStatus | string | null;
  requested_by_sub: string | null;
  requested_by_tier: number | null;
  expires_at?: string | null;
}

export interface HitlVerifyApproverRequest {
  approver: PolicyPrincipal;
  hitl_request: HitlVerifyCandidate;
}

export interface ShadowModeToggleRequest {
  principal: PolicyPrincipal;
  tenant_id: string | null;
  shadow_mode: boolean;
}

export interface TenantPolicyState {
  readonly tenant_id: string;
  readonly branches: readonly string[];
  shadow_mode: boolean;
}

export interface PublicKeyJwkMetadata {
  readonly kid: string;
  readonly alg: "EdDSA";
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly use: "sig";
  readonly issuer: string;
  readonly audience: string;
  readonly public_key_pem: string;
}

export interface EvaluateHttpResponse {
  readonly decision: PolicyDecision;
  readonly obo_token: string | null;
  readonly token_claims: OboTokenClaims | null;
  readonly audit_event_id: string | null;
  readonly error?: string;
}

export interface HitlVerifyHttpResponse {
  readonly approver_verified: boolean;
  readonly decision: PolicyDecision;
  readonly obo_token: string | null;
  readonly token_claims: OboTokenClaims | null;
  readonly audit_event_id: string | null;
  readonly error?: string;
}

export interface ShadowModeToggleHttpResponse {
  readonly tenant_id: string;
  readonly previous_shadow_mode: boolean | null;
  readonly shadow_mode: boolean | null;
  readonly decision: PolicyDecision;
  readonly audit_event_id: string | null;
  readonly error?: string;
}

export interface EvaluationOutcome {
  readonly decision: PolicyDecision;
  readonly approvedTool: string | null;
  readonly tokenMaxRiskClass: RiskClass | null;
  readonly auditBranchId: string;
  readonly auditTenantId: string;
  readonly auditActorTier: 0 | Tier;
  readonly auditActorSub: string;
}

export interface HitlVerifyOutcome {
  readonly approverVerified: boolean;
  readonly decision: PolicyDecision;
  readonly approvalId: string | null;
  readonly approvedTool: string | null;
  readonly tokenMaxRiskClass: 2 | null;
  readonly auditBranchId: string;
  readonly auditTenantId: string;
  readonly auditActorTier: 0 | Tier;
  readonly auditActorSub: string;
}

export interface ShadowModeToggleOutcome {
  readonly decision: PolicyDecision;
  readonly targetTenantId: string | null;
  readonly previousShadowMode: boolean | null;
  readonly nextShadowMode: boolean | null;
  readonly auditBranchId: string;
  readonly auditTenantId: string;
  readonly auditActorTier: 0 | Tier;
  readonly auditActorSub: string;
}
