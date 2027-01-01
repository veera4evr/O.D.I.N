import type {
  HitlStatus,
  OboTokenClaims,
  PolicyDecision,
  PolicyPrincipal,
  PolicyRequestedAction,
  RiskClass,
  Sector,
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

export interface OrgUnitRecord {
  readonly tenant_id: string;
  readonly unit_id: string;
  readonly display_name: string;
  readonly parent_unit_id: string | null;
  readonly is_active: boolean;
}

export interface OrgPrincipalRecord {
  readonly principal_sub: string;
  readonly tenant_id: string;
  readonly email: string;
  readonly display_name: string;
  readonly role_title: string;
  readonly tier: Tier;
  readonly primary_unit_id: string;
  readonly authorized_units: readonly string[];
  readonly is_active: boolean;
}

export interface IdpPrincipalAuthRecord extends OrgPrincipalRecord {
  readonly password_hash: string;
  readonly sector: Sector;
  readonly tenant_display_name: string;
  readonly shadow_mode_default: boolean;
  readonly shadow_mode_active: boolean;
}

export interface TenantPolicyState {
  readonly tenant_id: string;
  readonly display_name?: string;
  readonly sector: Sector;
  readonly branches: readonly string[];
  readonly units?: readonly OrgUnitRecord[];
  readonly principals?: ReadonlyMap<string, OrgPrincipalRecord>;
  readonly foreign_branches?: ReadonlySet<string>;
  readonly shadow_mode_default?: boolean;
  shadow_mode: boolean;
  readonly is_active?: boolean;
}

export interface AuthLoginRequest {
  readonly identifier: string;
  readonly password: string;
}

export interface OrgChartResolveRequest {
  readonly principal: PolicyPrincipal;
}

export interface OrgChartResolution {
  readonly tenant: {
    readonly tenant_id: string;
    readonly display_name: string;
    readonly sector: Sector;
    readonly shadow_mode_default: boolean;
    readonly shadow_mode_active: boolean;
  };
  readonly units: readonly OrgUnitRecord[];
  readonly principal: PolicyPrincipal & {
    readonly sector: Sector;
    readonly display_name?: string;
    readonly role_title?: string;
  };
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
