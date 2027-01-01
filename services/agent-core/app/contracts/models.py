from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    model_validator,
)

NonEmptyId = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._:-]+$")]
TenantOrBranchId = Annotated[
    str,
    Field(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$"),
]
ToolName = Annotated[str, Field(pattern=r"^(erp|health)\.[a-z0-9_]+\.[a-z0-9_]+$")]
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
IdempotencyKey = Annotated[str, Field(min_length=8, max_length=128)]

TierLiteral = Literal[1, 2, 3]
ActorTierLiteral = Literal[0, 1, 2, 3]
RiskClassLiteral = Literal[0, 1, 2]
DataClassificationLiteral = Literal["operational", "branch_confidential", "hq_restricted"]
BranchScopeLiteral = Literal["single_branch", "cross_branch"]
SectorLiteral = Literal["retail", "healthcare"]
ToolSectorLiteral = Literal["retail", "healthcare", "shared"]
PolicyVerdictLiteral = Literal["ALLOW", "DENY"]
PolicyReasonCodeLiteral = Literal[
    "ALLOWED",
    "ALLOWED_PENDING_HITL",
    "DENY_MISSING_CONTEXT",
    "DENY_INVALID_CONTEXT",
    "DENY_CROSS_TENANT",
    "DENY_CROSS_BRANCH",
    "DENY_TIER_INSUFFICIENT",
    "DENY_TOOL_NOT_ALLOWED",
    "DENY_UNKNOWN_TOOL",
    "DENY_SECTOR_MISMATCH",
    "DENY_PRINCIPAL_MISMATCH",
    "DENY_INACTIVE_ENTITY",
    "DENY_RISK_CLASS_EXCEEDED",
    "DENY_SHADOW_OVERRIDE_FORBIDDEN",
    "DENY_INVALID_TOKEN",
    "DENY_INTERNAL_ERROR",
]
HitlStatusLiteral = Literal["PENDING_HITL", "APPROVED", "REJECTED", "EXECUTED", "EXPIRED"]
AuditEventTypeLiteral = Literal[
    "POLICY_VERDICT",
    "RETRIEVAL_QUERY",
    "TOOL_EXECUTION",
    "SHADOW_PREVIEW",
    "CLASS1_ROLLBACK",
    "HITL_SUBMITTED",
    "HITL_DECISION",
    "SECURITY_VIOLATION",
    "AUTH_EVENT",
]
AuditVerdictLiteral = Literal["ALLOW", "DENY", "PENDING_HITL", "SHADOW", "ROLLED_BACK", "ERROR"]


class StrictContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _has_unique_items(items: list[str]) -> bool:
    return len(items) == len(set(items))


class OboTokenClaims(StrictContractModel):
    iss: Annotated[str, Field(min_length=1, max_length=128)]
    aud: Annotated[str, Field(min_length=1, max_length=128)]
    sub: NonEmptyId
    tenant_id: TenantOrBranchId
    sector: SectorLiteral | None = None
    tier: Annotated[StrictInt, Field(ge=1, le=3)]
    branch_id: TenantOrBranchId
    authorized_branches: list[TenantOrBranchId] | None = Field(default=None, min_length=1)
    allowed_tools: list[ToolName]
    max_risk_class: Annotated[StrictInt, Field(ge=0, le=2)]
    shadow_mode: StrictBool
    jti: UUID
    iat: Annotated[StrictInt, Field(ge=0)]
    exp: Annotated[StrictInt, Field(ge=1)]

    @model_validator(mode="after")
    def _validate_invariants(self) -> OboTokenClaims:
        if "sector" in self.model_fields_set and self.sector is None:
            raise ValueError("sector cannot be null when provided")
        if "authorized_branches" in self.model_fields_set and self.authorized_branches is None:
            raise ValueError("authorized_branches cannot be null when provided")
        if self.authorized_branches is not None and not _has_unique_items(self.authorized_branches):
            raise ValueError("authorized_branches must contain unique branch IDs")
        if not _has_unique_items(self.allowed_tools):
            raise ValueError("allowed_tools must contain unique tool names")
        if self.tier == 1 and self.max_risk_class != 0:
            raise ValueError("tier 1 OBO tokens must have max_risk_class == 0")
        if self.exp <= self.iat:
            raise ValueError("exp must be strictly greater than iat")
        return self


class PolicyPrincipal(StrictContractModel):
    sub: NonEmptyId
    tenant_id: str | None
    tier: Annotated[StrictInt, Field(ge=1, le=3)] | None
    branch_id: str | None
    authorized_branches: list[TenantOrBranchId] | None = None

    @model_validator(mode="after")
    def _validate_unique(self) -> PolicyPrincipal:
        if "authorized_branches" in self.model_fields_set and self.authorized_branches is None:
            raise ValueError("authorized_branches cannot be null when provided")
        if self.authorized_branches is not None and not _has_unique_items(self.authorized_branches):
            raise ValueError("authorized_branches must be unique")
        return self


class PolicyRequestedAction(StrictContractModel):
    tool_name: Annotated[str, Field(min_length=1, max_length=128)]
    risk_class: Annotated[StrictInt, Field(ge=0, le=2)] | None
    target_tenant_id: str | None
    target_branch_id: str | None
    shadow_mode: StrictBool


class PolicyEffectiveScope(StrictContractModel):
    tenant_id: TenantOrBranchId
    max_tier: Annotated[StrictInt, Field(ge=1, le=3)]
    branch_ids: Annotated[list[TenantOrBranchId], Field(min_length=1)]
    max_risk_class: Annotated[StrictInt, Field(ge=0, le=2)]
    shadow_mode: StrictBool

    @model_validator(mode="after")
    def _validate_unique(self) -> PolicyEffectiveScope:
        if not _has_unique_items(self.branch_ids):
            raise ValueError("branch_ids must be unique")
        return self


class PolicyDecision(StrictContractModel):
    decision_id: UUID
    timestamp: datetime
    verdict: PolicyVerdictLiteral
    reason_code: PolicyReasonCodeLiteral
    reason: Annotated[str, Field(min_length=1, max_length=512)]
    principal: PolicyPrincipal
    requested_action: PolicyRequestedAction
    effective_scope: PolicyEffectiveScope | None
    tenant_sector: SectorLiteral | None = None
    obo_token_jti: UUID | None
    hitl_required: StrictBool

    @model_validator(mode="after")
    def _validate_verdict_consistency(self) -> PolicyDecision:
        if self.verdict == "DENY":
            if self.effective_scope is not None or self.obo_token_jti is not None:
                raise ValueError("DENY decisions must set effective_scope=None and obo_token_jti=None")
            if not self.reason_code.startswith("DENY_"):
                raise ValueError("DENY verdict requires DENY_* reason_code")
        else:
            if self.effective_scope is None or self.obo_token_jti is None:
                raise ValueError("ALLOW decisions must provide effective_scope and obo_token_jti")
            if not self.reason_code.startswith("ALLOWED"):
                raise ValueError("ALLOW verdict requires ALLOWED* reason_code")
        return self


class ToolManifest(StrictContractModel):
    tool_name: ToolName
    version: Annotated[str, Field(pattern=r"^\d+\.\d+\.\d+$")]
    sector: ToolSectorLiteral
    risk_class: Annotated[StrictInt, Field(ge=0, le=2)]
    min_tier: Annotated[StrictInt, Field(ge=1, le=3)]
    classification: DataClassificationLiteral
    branch_scope: BranchScopeLiteral
    requires_idempotency_key: StrictBool
    supports_rollback: StrictBool
    supports_shadow_mode: StrictBool
    requires_hitl: StrictBool
    hitl_approver_min_tier: Literal[3] | None
    description: Annotated[str, Field(min_length=1, max_length=512)]

    @model_validator(mode="after")
    def _validate_risk_invariants(self) -> ToolManifest:
        if self.risk_class == 0:
            if (
                self.requires_idempotency_key
                or self.supports_rollback
                or self.requires_hitl
                or self.hitl_approver_min_tier is not None
            ):
                raise ValueError("Class 0 tools cannot require idempotency, rollback, or HITL")
        elif self.risk_class == 1:
            if (
                not self.requires_idempotency_key
                or self.requires_hitl
                or self.hitl_approver_min_tier is not None
            ):
                raise ValueError("Class 1 tools require idempotency_key and cannot require HITL")
        elif self.risk_class == 2 and (
            not self.requires_idempotency_key
            or not self.requires_hitl
            or self.hitl_approver_min_tier != 3
        ):
            raise ValueError(
                "Class 2 tools require idempotency_key, HITL, and hitl_approver_min_tier=3"
            )
        return self


class ToolInvocation(StrictContractModel):
    invocation_id: UUID
    tool_name: ToolName
    risk_class: Annotated[StrictInt, Field(ge=0, le=2)]
    tenant_id: TenantOrBranchId
    branch_id: TenantOrBranchId
    actor_sub: NonEmptyId
    actor_tier: Annotated[StrictInt, Field(ge=1, le=3)]
    obo_token_jti: UUID
    shadow_mode: StrictBool
    idempotency_key: IdempotencyKey | None
    arguments: dict[str, Any]
    hitl_approval_id: UUID | None
    requested_at: datetime

    @model_validator(mode="after")
    def _validate_gate(self) -> ToolInvocation:
        if self.risk_class in (1, 2) and not self.idempotency_key:
            raise ValueError("Class 1 and Class 2 invocations require a non-empty idempotency_key")
        if self.actor_tier == 1 and self.risk_class != 0:
            raise ValueError("Tier 1 actors cannot invoke tools above risk_class 0")
        return self


class HitlRequest(StrictContractModel):
    approval_id: UUID
    tenant_id: TenantOrBranchId
    branch_id: TenantOrBranchId
    target_branch_id: TenantOrBranchId | None
    tool_name: ToolName
    risk_class: Literal[2]
    status: HitlStatusLiteral
    requested_by_sub: NonEmptyId
    requested_by_tier: Literal[2, 3]
    required_approver_tier: Literal[3]
    idempotency_key: IdempotencyKey
    request_payload_hash: Sha256Hex
    request_payload: dict[str, Any]
    shadow_diff: dict[str, Any] | None
    decided_by_sub: NonEmptyId | None
    decided_by_tier: Literal[3] | None
    decision_reason: Annotated[str, Field(max_length=512)] | None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None

    @model_validator(mode="after")
    def _validate_hitl_state(self) -> HitlRequest:
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be strictly after created_at")
        if self.status == "PENDING_HITL":
            if (
                self.decided_by_sub is not None
                or self.decided_by_tier is not None
                or self.decided_at is not None
            ):
                raise ValueError("PENDING_HITL must not contain decided_* fields")
        elif self.status in ("APPROVED", "REJECTED", "EXECUTED") and (
            self.decided_by_sub is None
            or self.decided_by_tier != 3
            or self.decided_at is None
        ):
            raise ValueError(
                f"{self.status} requires tier_3 decided_by_sub, decided_by_tier=3, decided_at"
            )
        return self


class AuditEvent(StrictContractModel):
    event_id: UUID
    seq_no: Annotated[StrictInt, Field(ge=1)]
    tenant_id: TenantOrBranchId
    branch_id: TenantOrBranchId
    actor_sub: NonEmptyId
    actor_tier: Annotated[StrictInt, Field(ge=0, le=3)]
    event_type: AuditEventTypeLiteral
    verdict: AuditVerdictLiteral
    tool_name: ToolName | None
    risk_class: Annotated[StrictInt, Field(ge=0, le=2)] | None
    policy_decision_id: UUID | None
    obo_token_jti: UUID | None
    hitl_approval_id: UUID | None
    payload: dict[str, Any]
    prev_hash: Sha256Hex
    record_hash: Sha256Hex
    created_at: datetime


TOOL_MANIFESTS: dict[str, ToolManifest] = {
    "erp.inventory.lookup": ToolManifest(
        tool_name="erp.inventory.lookup",
        version="1.0.0",
        sector="retail",
        risk_class=0,
        min_tier=1,
        classification="operational",
        branch_scope="single_branch",
        requires_idempotency_key=False,
        supports_rollback=False,
        supports_shadow_mode=False,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Read-only branch SKU quantities, unit price, and shelf status.",
    ),
    "erp.sales.summary": ToolManifest(
        tool_name="erp.sales.summary",
        version="1.0.0",
        sector="retail",
        risk_class=0,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=False,
        supports_rollback=False,
        supports_shadow_mode=False,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Read-only branch daily revenue and gross margin KPI summary.",
    ),
    "erp.docs.search": ToolManifest(
        tool_name="erp.docs.search",
        version="1.0.0",
        sector="shared",
        risk_class=0,
        min_tier=1,
        classification="operational",
        branch_scope="single_branch",
        requires_idempotency_key=False,
        supports_rollback=False,
        supports_shadow_mode=False,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Pre-filtered SOP, policy, and memo retrieval scoped by (tenant_id, tier, branch_id).",
    ),
    "erp.docs.ingest": ToolManifest(
        tool_name="erp.docs.ingest",
        version="1.0.0",
        sector="shared",
        risk_class=1,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=True,
        supports_rollback=True,
        supports_shadow_mode=True,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description=(
            "Reversible branch-scoped document chunk and 384-d embedding ingestion "
            "with anti-escalation tier ceiling, idempotency, rollback, and Shadow Mode diff."
        ),
    ),
    "erp.inventory.adjust_stock": ToolManifest(
        tool_name="erp.inventory.adjust_stock",
        version="1.0.0",
        sector="retail",
        risk_class=1,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=True,
        supports_rollback=True,
        supports_shadow_mode=True,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Bounded branch-scoped SKU stock adjustment with idempotency key, pre-image, and Shadow Mode diff.",
    ),
    "erp.inventory.rollback_adjustment": ToolManifest(
        tool_name="erp.inventory.rollback_adjustment",
        version="1.0.0",
        sector="retail",
        risk_class=1,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=True,
        supports_rollback=False,
        supports_shadow_mode=True,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Deterministic pre-image compensating rollback for a prior Class 1 stock adjustment.",
    ),
    "erp.pricing.override": ToolManifest(
        tool_name="erp.pricing.override",
        version="1.0.0",
        sector="retail",
        risk_class=2,
        min_tier=2,
        classification="hq_restricted",
        branch_scope="single_branch",
        requires_idempotency_key=True,
        supports_rollback=False,
        supports_shadow_mode=True,
        requires_hitl=True,
        hitl_approver_min_tier=3,
        description="High-impact SKU retail price override paused in PENDING_HITL until Tier 3 HQ Admin approval.",
    ),
    "erp.inventory.transfer_interbranch": ToolManifest(
        tool_name="erp.inventory.transfer_interbranch",
        version="1.0.0",
        sector="retail",
        risk_class=2,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="cross_branch",
        requires_idempotency_key=True,
        supports_rollback=False,
        supports_shadow_mode=True,
        requires_hitl=True,
        hitl_approver_min_tier=3,
        description="Cross-branch inventory transfer paused in PENDING_HITL until Tier 3 HQ Admin approval.",
    ),
    "health.supplies.lookup": ToolManifest(
        tool_name="health.supplies.lookup",
        version="1.0.0",
        sector="healthcare",
        risk_class=0,
        min_tier=1,
        classification="operational",
        branch_scope="single_branch",
        requires_idempotency_key=False,
        supports_rollback=False,
        supports_shadow_mode=False,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description="Read-only clinical ward and pharmacy formulary supply levels under RLS.",
    ),
    "health.metrics.summary": ToolManifest(
        tool_name="health.metrics.summary",
        version="1.0.0",
        sector="healthcare",
        risk_class=0,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=False,
        supports_rollback=False,
        supports_shadow_mode=False,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description=(
            "Confidential department clinical encounters, formulary spend, and billing variance metrics (Tier >= 2)."
        ),
    ),
    "health.supplies.adjust_stock": ToolManifest(
        tool_name="health.supplies.adjust_stock",
        version="1.0.0",
        sector="healthcare",
        risk_class=1,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="single_branch",
        requires_idempotency_key=True,
        supports_rollback=True,
        supports_shadow_mode=True,
        requires_hitl=False,
        hitl_approver_min_tier=None,
        description=(
            "Reversible department supply/formulary quantity adjustment (and compensating rollback action) "
            "with idempotency, pre-image, and Shadow Mode diff."
        ),
    ),
    "health.formulary.transfer": ToolManifest(
        tool_name="health.formulary.transfer",
        version="1.0.0",
        sector="healthcare",
        risk_class=2,
        min_tier=2,
        classification="branch_confidential",
        branch_scope="cross_branch",
        requires_idempotency_key=True,
        supports_rollback=False,
        supports_shadow_mode=True,
        requires_hitl=True,
        hitl_approver_min_tier=3,
        description=(
            "Cross-department controlled formulary transfer paused in PENDING_HITL until Tier 3 CMO SoD approval."
        ),
    ),
}


def get_tool_manifest(tool_name: str) -> ToolManifest | None:
    return TOOL_MANIFESTS.get(tool_name)
