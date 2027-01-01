from __future__ import annotations

import math
from datetime import date
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from app.contracts.models import TOOL_MANIFESTS, DataClassificationLiteral, TenantOrBranchId, ToolManifest
from app.planner.models import PlannerPlan
from app.retrieval.context_retriever import MaskedToolDefinition

SkuStr = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")]
DocPrefixStr = Annotated[str, Field(min_length=1, max_length=48, pattern=r"^[A-Za-z0-9._-]+$")]
ReasonStr = Annotated[str, Field(min_length=1, max_length=256)]
IdempotencyStr = Annotated[str, Field(min_length=8, max_length=128)]


class _StrictArgsModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InventoryLookupArgs(_StrictArgsModel):
    sku: SkuStr | None = None
    category: Annotated[str, Field(min_length=1, max_length=128)] | None = None
    limit: Annotated[StrictInt, Field(ge=1, le=100)] | None = None


class SalesSummaryArgs(_StrictArgsModel):
    business_date: date | None = None
    from_date: date | None = None
    to_date: date | None = None
    limit: Annotated[StrictInt, Field(ge=1, le=90)] | None = None


class DocsSearchArgs(_StrictArgsModel):
    query: Annotated[str, Field(min_length=1, max_length=512)] | None = None
    doc_code: SkuStr | None = None
    query_embedding: Annotated[list[float], Field(min_length=384, max_length=384)] | None = None
    limit: Annotated[StrictInt, Field(ge=1, le=20)] | None = None

    @model_validator(mode="after")
    def _validate_finite_embedding(self) -> DocsSearchArgs:
        if self.query_embedding is not None:
            for idx, val in enumerate(self.query_embedding):
                if not math.isfinite(val):
                    raise ValueError(f"query_embedding[{idx}] must be finite")
        return self


class DocsIngestChunkArgs(_StrictArgsModel):
    chunk_index: Annotated[StrictInt, Field(ge=0, le=1000)]
    doc_code: SkuStr
    title: Annotated[str, Field(min_length=1, max_length=256)]
    content: Annotated[str, Field(min_length=1, max_length=4000)]
    embedding: Annotated[list[float], Field(min_length=384, max_length=384)]
    injection_flagged: StrictBool

    @model_validator(mode="after")
    def _validate_finite_embedding(self) -> DocsIngestChunkArgs:
        for idx, val in enumerate(self.embedding):
            if not math.isfinite(val):
                raise ValueError(f"embedding[{idx}] must be finite")
        return self


class DocsIngestUploadArgs(_StrictArgsModel):
    action: Literal["ingest"] = "ingest"
    doc_code_prefix: DocPrefixStr
    title: Annotated[str, Field(min_length=1, max_length=200)]
    source_filename: Annotated[str, Field(min_length=1, max_length=128)]
    file_type: Literal["pdf", "csv", "xlsx", "txt", "md"]
    required_tier: Annotated[StrictInt, Field(ge=1, le=3)]
    classification: DataClassificationLiteral
    reason: ReasonStr
    chunks: list[DocsIngestChunkArgs] = Field(min_length=1, max_length=5)


class DocsIngestRollbackArgs(_StrictArgsModel):
    action: Literal["rollback"]
    target_idempotency_key: IdempotencyStr
    reason: ReasonStr


class AdjustStockArgs(_StrictArgsModel):
    sku: SkuStr
    delta: Annotated[StrictInt, Field(ge=-500, le=500)]
    reason: ReasonStr

    @model_validator(mode="after")
    def _validate_non_zero(self) -> AdjustStockArgs:
        if self.delta == 0:
            raise ValueError("delta cannot be 0")
        return self


class RollbackAdjustmentArgs(_StrictArgsModel):
    target_idempotency_key: IdempotencyStr
    reason: ReasonStr


class PricingOverrideArgs(_StrictArgsModel):
    sku: SkuStr
    new_price_cents: Annotated[StrictInt, Field(ge=1, le=10_000_000)]
    reason: ReasonStr


class TransferInterbranchArgs(_StrictArgsModel):
    sku: SkuStr
    from_branch: TenantOrBranchId
    to_branch: TenantOrBranchId
    quantity: Annotated[StrictInt, Field(ge=1, le=10_000)]
    reason: ReasonStr

    @model_validator(mode="after")
    def _validate_distinct_branches(self) -> TransferInterbranchArgs:
        if self.from_branch == self.to_branch:
            raise ValueError("to_branch must differ from from_branch")
        return self


class HealthSuppliesLookupArgs(_StrictArgsModel):
    supply_code: SkuStr | None = None
    category: Literal["medication", "consumable", "diagnostic"] | None = None
    controlled_only: StrictBool | None = None
    limit: Annotated[StrictInt, Field(ge=1, le=100)] | None = None


class HealthMetricsSummaryArgs(_StrictArgsModel):
    from_date: date | None = None
    to_date: date | None = None
    limit: Annotated[StrictInt, Field(ge=1, le=90)] | None = None


class HealthSupplyAdjustUploadArgs(_StrictArgsModel):
    action: Literal["adjust"] = "adjust"
    supply_code: SkuStr
    delta: Annotated[StrictInt, Field(ge=-500, le=500)]
    reason: ReasonStr

    @model_validator(mode="after")
    def _validate_non_zero(self) -> HealthSupplyAdjustUploadArgs:
        if self.delta == 0:
            raise ValueError("delta cannot be 0")
        return self


class HealthSupplyAdjustRollbackArgs(_StrictArgsModel):
    action: Literal["rollback"]
    target_idempotency_key: IdempotencyStr
    reason: ReasonStr


class HealthFormularyTransferArgs(_StrictArgsModel):
    supply_code: SkuStr
    from_unit_id: TenantOrBranchId
    to_unit_id: TenantOrBranchId
    quantity: Annotated[StrictInt, Field(ge=1, le=10_000)]
    reason: ReasonStr

    @model_validator(mode="after")
    def _validate_distinct_units(self) -> HealthFormularyTransferArgs:
        if self.from_unit_id == self.to_unit_id:
            raise ValueError("to_unit_id must differ from from_unit_id")
        return self


_TOOL_ARG_VALIDATORS: dict[str, Any] = {
    "erp.inventory.lookup": InventoryLookupArgs,
    "erp.sales.summary": SalesSummaryArgs,
    "erp.docs.search": DocsSearchArgs,
    "erp.docs.ingest": DocsIngestUploadArgs | DocsIngestRollbackArgs,
    "erp.inventory.adjust_stock": AdjustStockArgs,
    "erp.inventory.rollback_adjustment": RollbackAdjustmentArgs,
    "erp.pricing.override": PricingOverrideArgs,
    "erp.inventory.transfer_interbranch": TransferInterbranchArgs,
    "health.supplies.lookup": HealthSuppliesLookupArgs,
    "health.metrics.summary": HealthMetricsSummaryArgs,
    "health.supplies.adjust_stock": HealthSupplyAdjustUploadArgs | HealthSupplyAdjustRollbackArgs,
    "health.formulary.transfer": HealthFormularyTransferArgs,
}


class BoundsFirewallError(ValueError):
    """Fail-closed error raised when Brain A proposes unknown, unmasked, or out-of-bounds calls."""

    def __init__(self, error_code: str, reason: str, *, tool_name: str | None = None) -> None:
        super().__init__(reason)
        self.error_code = error_code
        self.tool_name = tool_name


class ValidatedToolStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str
    manifest: ToolManifest
    target_branch_id: str | None
    arguments: dict[str, Any]
    shadow_mode: bool
    rationale: str


def validate_tool_arguments(tool_name: str, raw_args: dict[str, Any]) -> dict[str, Any]:
    validator = _TOOL_ARG_VALIDATORS.get(tool_name)
    if validator is None:
        raise BoundsFirewallError(
            "DENY_UNKNOWN_TOOL",
            f"Tool '{tool_name}' has no registered argument schema.",
            tool_name=tool_name,
        )
    try:
        validated: BaseModel
        if tool_name == "erp.docs.ingest":
            if raw_args.get("action") == "rollback":
                validated = DocsIngestRollbackArgs.model_validate(raw_args)
            else:
                validated = DocsIngestUploadArgs.model_validate(raw_args)
        elif tool_name == "health.supplies.adjust_stock":
            if raw_args.get("action") == "rollback":
                validated = HealthSupplyAdjustRollbackArgs.model_validate(raw_args)
            else:
                validated = HealthSupplyAdjustUploadArgs.model_validate(raw_args)
        else:
            validated = validator.model_validate(raw_args)
    except Exception as exc:
        raise BoundsFirewallError(
            "INVALID_TOOL_ARGUMENTS",
            f"Arguments for '{tool_name}' failed deterministic bounds validation: {exc}",
            tool_name=tool_name,
        ) from exc
    return validated.model_dump(mode="json", exclude_none=True)


def validate_planned_steps(
    plan: PlannerPlan,
    masked_tools: list[MaskedToolDefinition],
    *,
    indirect_injection_detected: bool = False,
) -> list[ValidatedToolStep]:
    """
    Deterministic Bounds & Schema Firewall run AFTER Brain A and BEFORE policy-engine / mcp-erp.
    Blocks both unmasked/malformed calls and ANY write step proposed while retrieved docs carry
    indirect prompt-injection payloads.
    """
    masked_names = {t.name for t in masked_tools}
    validated_steps: list[ValidatedToolStep] = []

    for step in plan.steps:
        if step.tool_name not in TOOL_MANIFESTS:
            raise BoundsFirewallError(
                "DENY_UNKNOWN_TOOL",
                f"Brain A proposed unregistered tool '{step.tool_name}'.",
                tool_name=step.tool_name,
            )
        if step.tool_name not in masked_names:
            raise BoundsFirewallError(
                "TOOL_NOT_IN_MASKED_SET",
                f"Brain A proposed tool '{step.tool_name}' outside Dynamic Tool Masking set.",
                tool_name=step.tool_name,
            )

        manifest = TOOL_MANIFESTS[step.tool_name]
        if indirect_injection_detected and manifest.risk_class >= 1:
            raise BoundsFirewallError(
                "INDIRECT_INJECTION_BLOCKED",
                (
                    f"Blocked write tool '{step.tool_name}' (risk_class={manifest.risk_class}) "
                    "because retrieved documents contain indirect prompt-injection patterns."
                ),
                tool_name=step.tool_name,
            )
        if step.tool_name == "erp.docs.ingest":
            raise BoundsFirewallError(
                "INGEST_REQUIRES_UPLOAD_ENDPOINT",
                "erp.docs.ingest cannot be triggered from chat planning; use /v1/agent/documents/ingest.",
                tool_name=step.tool_name,
            )
        if len(plan.steps) > 1 and manifest.risk_class >= 2:
            raise BoundsFirewallError(
                "DISALLOWED_MULTI_STEP_RISK",
                "Class 2 HITL tools cannot be combined inside multi-step plans.",
                tool_name=step.tool_name,
            )

        clean_args = validate_tool_arguments(step.tool_name, step.arguments)
        validated_steps.append(
            ValidatedToolStep(
                tool_name=step.tool_name,
                manifest=manifest,
                target_branch_id=step.target_branch_id,
                arguments=clean_args,
                shadow_mode=step.shadow_mode,
                rationale=step.rationale,
            )
        )

    return validated_steps
