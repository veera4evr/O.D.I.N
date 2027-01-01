from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.planner.models import PlannerPlan
from app.retrieval.context_retriever import MaskedToolDefinition, RetrievedDocument


class LlmProviderError(RuntimeError):
    """Fail-closed error raised on LLM timeout, HTTP/SDK failure, or malformed JSON."""


class VerifierSynthesisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str = Field(min_length=1, max_length=4000)
    cited_doc_codes: list[str] = Field(default_factory=list)
    cited_skus: list[str] = Field(default_factory=list)


class LlmAdapter(Protocol):
    async def generate_plan(
        self,
        *,
        query: str,
        principal_tenant_id: str,
        principal_branch_id: str,
        principal_tier: int,
        target_branch_id: str | None,
        shadow_mode: bool,
        masked_tools: list[MaskedToolDefinition],
        documents: list[RetrievedDocument],
        prompt_injection_detected: bool,
        tenant_sector: Literal["retail", "healthcare"] = "retail",
    ) -> PlannerPlan: ...

    async def synthesize_response(
        self,
        *,
        query: str,
        documents: list[RetrievedDocument],
        tool_receipts: list[dict[str, Any]],
        policy_verdict_summary: str | None,
    ) -> VerifierSynthesisOutput: ...
