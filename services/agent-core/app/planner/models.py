from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class PlannedToolStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    target_branch_id: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    shadow_mode: bool = True
    rationale: str = Field(default="", max_length=256)


class PlannerPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    intent_type: Literal[
        "tool_execution",
        "multi_step_class1",
        "answer_from_docs",
        "insufficient_privilege",
        "clarify",
    ]
    steps: list[PlannedToolStep] = Field(default_factory=list, max_length=3)
    attempted_restricted_tool: str | None = None
    refusal_reason: str | None = Field(default=None, max_length=512)
    doc_citations: list[str] = Field(default_factory=list, max_length=10)
