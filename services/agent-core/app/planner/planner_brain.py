from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from app.planner.models import PlannerPlan
from app.retrieval.context_retriever import MaskedToolDefinition, RetrievedDocument

if TYPE_CHECKING:
    from app.llm.base import LlmAdapter


class PlannerBrain:
    """
    Untrusted Reasoning Plane (Brain A): generates typed intent plans strictly
    from pre-filtered context and masked tools. Never enforces or decides authz.
    """

    def __init__(self, llm: LlmAdapter) -> None:
        self._llm = llm

    async def plan(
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
    ) -> PlannerPlan:
        return await self._llm.generate_plan(
            query=query,
            principal_tenant_id=principal_tenant_id,
            principal_branch_id=principal_branch_id,
            principal_tier=principal_tier,
            target_branch_id=target_branch_id,
            shadow_mode=shadow_mode,
            masked_tools=masked_tools,
            documents=documents,
            prompt_injection_detected=prompt_injection_detected,
            tenant_sector=tenant_sector,
        )
