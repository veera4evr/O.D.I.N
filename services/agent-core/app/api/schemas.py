from __future__ import annotations

import math
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

from app.contracts.models import (
    DataClassificationLiteral,
    IdempotencyKey,
    PolicyPrincipal,
    SectorLiteral,
    StrictContractModel,
    TenantOrBranchId,
)
from app.verifier.models import CitationRecord, GroundingVerificationResult


class SecurityFlags(StrictContractModel):
    prompt_injection_detected: bool
    indicators: list[str] = Field(default_factory=list)
    masked_tools: list[str] = Field(default_factory=list)
    indirect_injection_detected: bool = False
    indirect_injection_indicators: list[str] = Field(default_factory=list)


class ToolExecutionSummary(StrictContractModel):
    tool_name: str
    risk_class: int
    status: str
    simulated: bool
    audit_event_id: str
    hitl_approval_id: str | None = None
    data: dict[str, Any]


class AgentQueryRequest(StrictContractModel):
    principal: PolicyPrincipal
    query: Annotated[str, Field(min_length=1, max_length=2000)]
    target_branch_id: str | None = None
    shadow_mode: StrictBool = True
    idempotency_key: IdempotencyKey | None = None
    doc_query_embedding: Annotated[list[float], Field(min_length=384, max_length=384)] | None = None

    @model_validator(mode="after")
    def _validate_embedding(self) -> AgentQueryRequest:
        if self.doc_query_embedding is not None:
            for idx, val in enumerate(self.doc_query_embedding):
                if not math.isfinite(val):
                    raise ValueError(f"doc_query_embedding[{idx}] must be finite")
        return self


class AgentQueryResponse(StrictContractModel):
    request_id: UUID
    tenant_sector: SectorLiteral = "retail"
    status: Literal[
        "COMPLETED",
        "SHADOW_PREVIEW",
        "PENDING_HITL",
        "DENIED",
        "BLOCKED_GROUNDING",
        "ERROR",
    ]
    verdict: Literal["ALLOW", "DENY", "PENDING_HITL", "SHADOW", "ERROR"]
    reason_code: str
    answer: str
    citations: list[CitationRecord] = Field(default_factory=list)
    tool_executions: list[ToolExecutionSummary] = Field(default_factory=list)
    shadow_diff: dict[str, Any] | None = None
    hitl_request: dict[str, Any] | None = None
    grounding: GroundingVerificationResult
    security_flags: SecurityFlags
    audit_event_ids: list[str] = Field(default_factory=list)


class HitlResumeRequest(StrictContractModel):
    approver: PolicyPrincipal
    approval_id: UUID
    decision: Literal["APPROVE"] = "APPROVE"
    idempotency_key: IdempotencyKey | None = None
    shadow_mode: StrictBool = False
    reason: Annotated[str, Field(min_length=1, max_length=512)] | None = None


class HitlResumeResponse(StrictContractModel):
    request_id: UUID
    approval_id: UUID
    status: Literal["EXECUTED", "SHADOW_PREVIEW", "DENIED", "BLOCKED_GROUNDING", "ERROR"]
    verdict: Literal["ALLOW", "DENY", "SHADOW", "ERROR"]
    reason_code: str
    simulated: bool
    answer: str
    shadow_diff: dict[str, Any] | None = None
    hitl_request: dict[str, Any] | None = None
    grounding: GroundingVerificationResult
    audit_event_ids: list[str] = Field(default_factory=list)


class RollbackRequest(StrictContractModel):
    principal: PolicyPrincipal
    branch_id: TenantOrBranchId
    tool_name: Literal["erp.inventory.rollback_adjustment", "health.supplies.adjust_stock"] | None = None
    idempotency_key: IdempotencyKey
    target_idempotency_key: IdempotencyKey
    reason: Annotated[str, Field(min_length=1, max_length=256)]
    shadow_mode: StrictBool = False


class RollbackResponse(StrictContractModel):
    request_id: UUID
    tenant_sector: SectorLiteral = "retail"
    status: Literal["EXECUTED", "REPLAYED", "SHADOW_PREVIEW", "DENIED", "BLOCKED_GROUNDING", "ERROR"]
    verdict: Literal["ALLOW", "DENY", "SHADOW", "ROLLED_BACK", "ERROR"]
    reason_code: str
    simulated: bool
    answer: str
    shadow_diff: dict[str, Any] | None = None
    tool_execution: ToolExecutionSummary | None = None
    grounding: GroundingVerificationResult
    audit_event_ids: list[str] = Field(default_factory=list)


class DocumentsIngestChunkPreview(StrictContractModel):
    chunk_index: int
    doc_code: str
    title: str
    content_preview: str
    injection_flagged: bool
    injection_indicators: list[str] = Field(default_factory=list)


class DocumentsIngestResponse(StrictContractModel):
    request_id: UUID
    tenant_sector: SectorLiteral = "retail"
    status: Literal["EXECUTED", "REPLAYED", "SHADOW_PREVIEW", "DENIED", "ERROR"]
    verdict: Literal["ALLOW", "DENY", "SHADOW", "ERROR"]
    reason_code: str
    simulated: bool
    source_filename: str | None = None
    file_type: Literal["pdf", "csv", "xlsx", "txt", "md"] | None = None
    doc_code_prefix: str | None = None
    branch_id: str | None = None
    required_tier: int | None = None
    classification: DataClassificationLiteral | None = None
    chunk_count: int = 0
    batch_count: int = 0
    idempotency_keys: list[str] = Field(default_factory=list)
    inserted_doc_codes: list[str] = Field(default_factory=list)
    sample_chunks: list[DocumentsIngestChunkPreview] = Field(default_factory=list)
    indirect_injection_detected: bool = False
    injection_indicators: list[str] = Field(default_factory=list)
    rollback_applied: bool = False
    shadow_diff: dict[str, Any] | None = None
    answer: str
    audit_event_ids: list[str] = Field(default_factory=list)


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    service: str
    key_id: str
    llm_provider: str
    planner_model: str
    verifier_model: str
    embedding_provider: str
    embedding_model: str
    circuit_breaker_state: str
    circuit_breaker: dict[str, Any]
    dependencies: dict[str, Any]
