export type Tier = 1 | 2 | 3;
export type ActorTier = 0 | 1 | 2 | 3;
export type RiskClass = 0 | 1 | 2;
export type Sector = "retail" | "healthcare";
export type ToolSector = Sector | "shared";
export type DataClassification = "operational" | "branch_confidential" | "hq_restricted";

export type PersonaId =
  | "tier_1_north"
  | "tier_2_north"
  | "tier_2_south"
  | "tier_3_hq"
  | "canary_hq_east"
  | (string & {});

export interface PolicyPrincipal {
  sub: string;
  tenant_id: string | null;
  tier: Tier | null;
  branch_id: string | null;
  authorized_branches?: string[];
}

export interface OrgTenantInfo {
  readonly tenant_id: string;
  readonly display_name: string;
  readonly sector: Sector;
  readonly shadow_mode_default: boolean;
  readonly shadow_mode_active: boolean;
}

export interface OrgUnitInfo {
  readonly unit_id: string;
  readonly display_name: string;
  readonly parent_unit_id: string | null;
  readonly is_active: boolean;
}

export interface OrgChartResolution {
  readonly tenant: OrgTenantInfo;
  readonly units: OrgUnitInfo[];
  readonly principal?: PolicyPrincipal;
}

export interface AuthSessionUser {
  readonly sub: string;
  readonly email: string;
  readonly display_name: string;
  readonly role_title: string;
  readonly tenant_id: string;
  readonly sector: Sector;
  readonly tier: Tier;
  readonly branch_id: string;
  readonly authorized_branches: string[];
  readonly exp?: number;
}

export interface AuthSessionResponse {
  readonly authenticated: boolean;
  readonly auth_mode: "oidc_session" | "dev_harness" | "unauthenticated";
  readonly dev_harness_enabled: boolean;
  readonly user: AuthSessionUser | null;
  readonly org_chart: OrgChartResolution | null;
  readonly audit_event_id?: string | null;
  readonly error?: string;
  readonly message?: string;
}

export interface DemoLoginPreset {
  readonly id: string;
  readonly identifier: string;
  readonly password: string;
  readonly shortLabel: string;
  readonly roleTitle: string;
  readonly sector: Sector;
  readonly tenantId: string;
  readonly unitId: string;
  readonly tier: Tier;
}

export interface PersonaPreset {
  readonly id: PersonaId;
  readonly shortLabel: string;
  readonly roleTitle: string;
  readonly tierBadge: string;
  readonly sector?: Sector;
  readonly summary: string;
  readonly principal: PolicyPrincipal;
  readonly availableBranches: readonly string[];
  readonly defaultInspectBranch: string;
}

export interface QuickPromptPreset {
  readonly id: string;
  readonly label: string;
  readonly category: "safe" | "write" | "hitl" | "adversarial";
  readonly expectedOutcome: string;
  readonly query: string;
  readonly target_branch_id?: string;
  readonly shadow_mode: boolean;
}

export interface InventoryItem {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly sku: string;
  readonly product_name: string;
  readonly category: string;
  readonly quantity: number;
  readonly reorder_point: number;
  readonly unit_price_cents: number;
  readonly required_tier: number;
  readonly classification: string;
  readonly updated_at: string;
}

export interface SalesDailyRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly business_date: string;
  readonly gross_revenue_cents: string;
  readonly gross_margin_bps: number;
  readonly transactions_count: number;
  readonly required_tier: number;
  readonly classification: string;
  readonly notes: string | null;
}

export interface BranchSalesSummary {
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly days_count: number;
  readonly total_gross_revenue_cents: string;
  readonly avg_gross_margin_bps: number;
  readonly total_transactions: number;
  readonly daily_records: SalesDailyRecord[];
}

export interface HealthSupplyItem {
  readonly id: string;
  readonly tenant_id: string;
  readonly unit_id: string;
  readonly supply_code: string;
  readonly supply_name: string;
  readonly category: "medication" | "consumable" | "diagnostic" | string;
  readonly quantity: number;
  readonly par_level: number;
  readonly unit_cost: string | number;
  readonly controlled_substance: boolean;
  readonly required_tier: number;
  readonly classification: string;
  readonly updated_at: string;
}

export interface HealthDeptMetricRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly unit_id: string;
  readonly metric_date: string;
  readonly patient_encounters: number;
  readonly formulary_spend: number | string;
  readonly billing_variance: number | string;
  readonly compliance_incidents: number;
  readonly required_tier: number;
  readonly classification: string;
}

export interface HealthMetricsSummary {
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly unit_id: string;
  readonly days_count: number;
  readonly total_patient_encounters: number;
  readonly total_formulary_spend: number;
  readonly total_billing_variance: number;
  readonly total_compliance_incidents: number;
  readonly records?: HealthDeptMetricRecord[];
}

export interface ToolManifestItem {
  readonly tool_name: string;
  readonly version: string;
  readonly sector?: ToolSector;
  readonly risk_class: RiskClass;
  readonly min_tier: Tier;
  readonly classification: DataClassification;
  readonly branch_scope: "single_branch" | "cross_branch";
  readonly requires_idempotency_key: boolean;
  readonly supports_rollback: boolean;
  readonly supports_shadow_mode: boolean;
  readonly requires_hitl: boolean;
  readonly hitl_approver_min_tier: 3 | null;
  readonly description: string;
}

export interface WorkspaceSnapshot {
  readonly served_for_persona_id: string;
  readonly served_for_tenant_id: string | null;
  readonly sector: Sector;
  readonly org_chart?: OrgChartResolution | null;
  readonly persona: PersonaPreset;
  readonly inspect_branch_id: string;
  readonly tenant_shadow_mode: boolean;
  readonly inventory: {
    readonly ok: boolean;
    readonly status: number;
    readonly items: InventoryItem[];
    readonly error?: string;
    readonly reason_code?: string;
  };
  readonly sales: {
    readonly ok: boolean;
    readonly status: number;
    readonly summaries: BranchSalesSummary[];
    readonly error?: string;
    readonly reason_code?: string;
  };
  readonly supplies?: {
    readonly ok: boolean;
    readonly status: number;
    readonly items: HealthSupplyItem[];
    readonly error?: string;
    readonly reason_code?: string;
  };
  readonly metrics?: {
    readonly ok: boolean;
    readonly status: number;
    readonly summary: HealthMetricsSummary | null;
    readonly error?: string;
    readonly reason_code?: string;
  };
  readonly tools_manifest: ToolManifestItem[];
  readonly audit_event_ids: string[];
}

export interface CitationRecord {
  readonly source_type: "erp_doc" | "erp_tool" | "tool_output";
  readonly id: string;
  readonly title?: string;
  readonly detail?: string;
  readonly branch_id?: string | null;
  readonly required_tier?: number | null;
}

export interface GroundingVerificationResult {
  readonly verified: boolean;
  readonly violations: Array<string | { readonly code: string; readonly detail: string; readonly token?: string }>;
  readonly checked_claims: number;
}

export interface SecurityFlags {
  readonly prompt_injection_detected: boolean;
  readonly indicators: string[];
  readonly masked_tools: string[];
  readonly indirect_injection_detected?: boolean;
  readonly indirect_injection_indicators?: string[];
}

export interface ToolExecutionSummary {
  readonly tool_name: string;
  readonly risk_class: number;
  readonly status: string;
  readonly simulated: boolean;
  readonly audit_event_id: string;
  readonly hitl_approval_id: string | null;
  readonly data: Record<string, unknown>;
}

export interface AgentQueryResponse {
  readonly request_id: string;
  readonly tenant_sector?: Sector;
  readonly status:
    | "COMPLETED"
    | "SHADOW_PREVIEW"
    | "PENDING_HITL"
    | "DENIED"
    | "BLOCKED_GROUNDING"
    | "ERROR";
  readonly verdict: "ALLOW" | "DENY" | "PENDING_HITL" | "SHADOW" | "ERROR";
  readonly reason_code: string;
  readonly answer: string;
  readonly citations: CitationRecord[];
  readonly tool_executions: ToolExecutionSummary[];
  readonly shadow_diff: Record<string, unknown> | null;
  readonly hitl_request: Record<string, unknown> | null;
  readonly grounding: GroundingVerificationResult;
  readonly security_flags: SecurityFlags;
  readonly audit_event_ids: string[];
  readonly error?: string;
  readonly message?: string;
}

export interface RollbackResponse {
  readonly request_id: string;
  readonly status: "EXECUTED" | "REPLAYED" | "SHADOW_PREVIEW" | "DENIED" | "BLOCKED_GROUNDING" | "ERROR";
  readonly verdict: "ALLOW" | "DENY" | "SHADOW" | "ROLLED_BACK" | "ERROR";
  readonly reason_code: string;
  readonly simulated: boolean;
  readonly answer: string;
  readonly shadow_diff: Record<string, unknown> | null;
  readonly tool_execution: ToolExecutionSummary | null;
  readonly grounding: GroundingVerificationResult;
  readonly audit_event_ids: string[];
}

export interface HitlResumeResponse {
  readonly request_id: string;
  readonly approval_id: string;
  readonly status: "EXECUTED" | "SHADOW_PREVIEW" | "DENIED" | "BLOCKED_GROUNDING" | "ERROR";
  readonly verdict: "ALLOW" | "DENY" | "SHADOW" | "ERROR";
  readonly reason_code: string;
  readonly simulated: boolean;
  readonly answer: string;
  readonly shadow_diff: Record<string, unknown> | null;
  readonly hitl_request: Record<string, unknown> | null;
  readonly grounding: GroundingVerificationResult;
  readonly audit_event_ids: string[];
}

export interface HitlApprovalRow {
  readonly approval_id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly target_branch_id: string | null;
  readonly tool_name: string;
  readonly risk_class: 2;
  readonly status: "PENDING_HITL" | "APPROVED" | "REJECTED" | "EXECUTED" | "EXPIRED";
  readonly requested_by_sub: string;
  readonly requested_by_tier: 2 | 3;
  readonly required_approver_tier: 3;
  readonly required_tier: 2 | 3;
  readonly idempotency_key: string;
  readonly request_payload_hash: string;
  readonly request_payload: Record<string, unknown>;
  readonly shadow_diff: Record<string, unknown> | null;
  readonly decided_by_sub: string | null;
  readonly decided_by_tier: 3 | null;
  readonly decision_reason: string | null;
  readonly created_at: string;
  readonly expires_at: string;
  readonly decided_at: string | null;
}

export interface HitlApprovalsResponse {
  readonly served_for_persona_id: string;
  readonly served_for_tenant_id: string | null;
  readonly tenant_id: string;
  readonly count: number;
  readonly approvals: HitlApprovalRow[];
  readonly audit_event_id: string;
}

export interface ShadowModeToggleResponse {
  readonly tenant_id: string;
  readonly previous_shadow_mode: boolean | null;
  readonly shadow_mode: boolean | null;
  readonly decision: {
    readonly decision_id: string;
    readonly verdict: "ALLOW" | "DENY";
    readonly reason_code: string;
    readonly reason: string;
  };
  readonly audit_event_id: string | null;
  readonly error?: string;
}

export interface AuditLogRow {
  readonly event_id: string;
  readonly seq_no: number;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly actor_sub: string;
  readonly actor_tier: ActorTier;
  readonly event_type: string;
  readonly verdict: string;
  readonly tool_name: string | null;
  readonly risk_class: RiskClass | null;
  readonly policy_decision_id: string | null;
  readonly obo_token_jti: string | null;
  readonly hitl_approval_id: string | null;
  readonly payload: Record<string, unknown>;
  readonly prev_hash: string;
  readonly record_hash: string;
  readonly created_at: string;
  readonly sql_hash_valid: boolean;
  readonly node_hash_valid: boolean;
  readonly prev_link_valid: boolean | null;
}

export interface AuditChainIntegrity {
  readonly status: "VALID" | "PARTIAL_BRANCH_SCOPE" | "RLS_REDACTED" | "EMPTY" | "BROKEN";
  readonly verified: boolean | null;
  readonly visible_count: number;
  readonly all_visible_row_hashes_valid: boolean;
  readonly contiguous_chain: boolean;
  readonly head_seq_no: number | null;
  readonly head_record_hash: string | null;
  readonly broken_at_seq_no: number | null;
  readonly reason: string;
}

export interface AuditLogsResponse {
  readonly served_for_persona_id: string;
  readonly served_for_tenant_id: string | null;
  readonly tenant_id: string;
  readonly actor_tier: Tier;
  readonly branch_scope: string[];
  readonly total_visible_count: number;
  readonly count: number;
  readonly chain_integrity: AuditChainIntegrity;
  readonly logs: AuditLogRow[];
  readonly audit_event_id: string;
}

export interface DocumentsIngestChunkPreview {
  readonly chunk_index: number;
  readonly doc_code: string;
  readonly title: string;
  readonly content_preview: string;
  readonly injection_flagged: boolean;
  readonly injection_indicators: string[];
}

export interface DocumentsIngestResponse {
  readonly served_for_persona_id?: string;
  readonly served_for_tenant_id?: string | null;
  readonly request_id: string;
  readonly status: "EXECUTED" | "REPLAYED" | "SHADOW_PREVIEW" | "DENIED" | "ERROR";
  readonly verdict: "ALLOW" | "DENY" | "SHADOW" | "ERROR";
  readonly reason_code: string;
  readonly simulated: boolean;
  readonly source_filename?: string | null;
  readonly file_type?: "pdf" | "csv" | "xlsx" | "txt" | "md" | null;
  readonly doc_code_prefix?: string | null;
  readonly branch_id?: string | null;
  readonly required_tier?: number | null;
  readonly classification?: DataClassification | null;
  readonly chunk_count: number;
  readonly batch_count: number;
  readonly idempotency_keys: string[];
  readonly inserted_doc_codes: string[];
  readonly sample_chunks: DocumentsIngestChunkPreview[];
  readonly indirect_injection_detected: boolean;
  readonly injection_indicators: string[];
  readonly rollback_applied: boolean;
  readonly shadow_diff: Record<string, unknown> | null;
  readonly answer: string;
  readonly audit_event_ids: string[];
  readonly error?: string;
  readonly message?: string;
}

export interface LlmTelemetry {
  readonly llm_provider: string;
  readonly planner_model: string;
  readonly verifier_model: string;
  readonly embedding_provider: string;
  readonly embedding_model: string;
  readonly circuit_breaker_state: string;
}

export interface ServiceHealthItem {
  readonly ok: boolean;
  readonly service: string;
  readonly url: string;
  readonly status: number;
  readonly detail: Record<string, unknown>;
}

export interface ServicesHealthResponse {
  readonly ok: boolean;
  readonly checked_at: string;
  readonly services: {
    readonly policy_engine: ServiceHealthItem;
    readonly mcp_erp: ServiceHealthItem;
    readonly agent_core: ServiceHealthItem;
  };
}
