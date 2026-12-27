from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class CitationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: str
    id: str
    title: str | None = None
    branch_id: str | None = None
    required_tier: int | None = None


class GroundingViolation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str
    detail: str
    token: str


class GroundingVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verified: bool
    violations: list[GroundingViolation] = Field(default_factory=list)
    checked_claims: int = 0
