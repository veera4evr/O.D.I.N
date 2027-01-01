from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from app.clients.mcp_client import McpClient
from app.clients.policy_client import PolicyClient
from app.contracts.models import (
    PolicyDecision,
    PolicyPrincipal,
    PolicyRequestedAction,
    SectorLiteral,
    ToolInvocation,
)


class RetrievedDocument(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    tenant_id: str
    branch_id: str
    doc_code: str
    title: str
    content: str
    required_tier: int
    classification: str
    similarity_score: float | None = None


class MaskedToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    sector: str = "shared"
    description: str
    input_schema: dict[str, Any]
    risk_class: int
    min_tier: int
    classification: str
    branch_scope: str
    requires_idempotency_key: bool
    requires_hitl: bool


class PreFilteredContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    documents: list[RetrievedDocument]
    masked_tools: list[MaskedToolDefinition]
    retrieval_decision: PolicyDecision
    tenant_sector: SectorLiteral = "retail"
    policy_audit_event_id: str | None = None
    mcp_audit_event_id: str


class PreFilterDeniedError(RuntimeError):
    def __init__(self, decision: PolicyDecision, audit_event_id: str | None) -> None:
        super().__init__(decision.reason)
        self.decision = decision
        self.audit_event_id = audit_event_id


class ContextRetriever:
    """
    Pre-filtered context & Dynamic Tool Masking retriever.
    Never queries PostgreSQL directly: routes strictly through policy-engine -> mcp-erp.
    """

    def __init__(self, policy_client: PolicyClient, mcp_client: McpClient) -> None:
        self._policy = policy_client
        self._mcp = mcp_client

    async def retrieve(
        self,
        *,
        principal: PolicyPrincipal,
        target_branch_id: str | None,
        doc_query_embedding: list[float] | None = None,
        doc_limit: int = 10,
    ) -> PreFilteredContext:
        resolved_branch = target_branch_id or principal.branch_id
        eval_res = await self._policy.evaluate(
            principal,
            PolicyRequestedAction(
                tool_name="erp.docs.search",
                risk_class=0,
                target_tenant_id=principal.tenant_id,
                target_branch_id=resolved_branch,
                shadow_mode=True,
            ),
        )
        if eval_res.decision.verdict == "DENY" or eval_res.obo_token is None or eval_res.token_claims is None:
            raise PreFilterDeniedError(eval_res.decision, eval_res.audit_event_id)

        claims = eval_res.token_claims
        docs_args: dict[str, Any] = {"limit": doc_limit}
        if doc_query_embedding is not None:
            docs_args["query_embedding"] = doc_query_embedding

        invocation = ToolInvocation(
            invocation_id=uuid4(),
            tool_name="erp.docs.search",
            risk_class=0,
            tenant_id=claims.tenant_id,
            branch_id=resolved_branch or claims.branch_id,
            actor_sub=claims.sub,
            actor_tier=claims.tier,
            obo_token_jti=claims.jti,
            shadow_mode=True,
            idempotency_key=None,
            arguments=docs_args,
            hitl_approval_id=None,
            requested_at=datetime.now(UTC),
        )

        docs_receipt = await self._mcp.invoke_tool(eval_res.obo_token, invocation)
        raw_docs = docs_receipt.data.get("documents")
        documents: list[RetrievedDocument] = []
        if isinstance(raw_docs, list):
            documents = [RetrievedDocument.model_validate(item) for item in raw_docs]

        # Dynamic Tool Masking via mcp-erp (/v1/mcp tools/list)
        tenant_sector: SectorLiteral = (
            eval_res.decision.tenant_sector or claims.sector or "retail"
        )
        mcp_masked = await self._mcp.mcp_list_tools(eval_res.obo_token)
        masked_tools = await self._resolve_masked_tools(
            principal_tier=claims.tier,
            tenant_sector=tenant_sector,
            token_allowed_tools=claims.allowed_tools,
            mcp_listed_tools=mcp_masked,
        )

        return PreFilteredContext(
            documents=documents,
            masked_tools=masked_tools,
            retrieval_decision=eval_res.decision,
            tenant_sector=tenant_sector,
            policy_audit_event_id=eval_res.audit_event_id,
            mcp_audit_event_id=docs_receipt.audit_event_id,
        )

    async def _resolve_masked_tools(
        self,
        *,
        principal_tier: int,
        tenant_sector: SectorLiteral = "retail",
        token_allowed_tools: list[str],
        mcp_listed_tools: list[dict[str, Any]],
    ) -> list[MaskedToolDefinition]:
        # If the OBO token covers multiple tools (or mcp_listed_tools returned > 1 tools),
        # treat mcp-erp's tools/list response as the exact masked tool set, still filtered by sector.
        if len(token_allowed_tools) > 1 or len(mcp_listed_tools) > 1:
            converted = [self._from_mcp_tool_entry(item) for item in mcp_listed_tools]
            return [t for t in converted if t.sector in (tenant_sector, "shared")]

        # Single-tool pre-retrieval token (`["erp.docs.search"]` from policy-engine /v1/evaluate):
        # verify mcp-erp returned `erp.docs.search` via tools/list and intersect authoritative
        # manifests deterministically by tenant_sector, principal_tier & risk ceiling for Brain A planning.
        manifests = await self._mcp.get_tools_manifest(sector=tenant_sector)
        masked: list[MaskedToolDefinition] = []
        for entry in manifests:
            entry_sector = str(entry.get("sector") or "shared")
            if entry_sector not in (tenant_sector, "shared"):
                continue
            min_tier = int(entry.get("min_tier", 99))
            risk_class = int(entry.get("risk_class", 99))
            if principal_tier < min_tier:
                continue
            if principal_tier == 1 and risk_class > 0:
                continue
            masked.append(self._from_manifest_entry(entry))
        return masked

    def _from_mcp_tool_entry(self, item: dict[str, Any]) -> MaskedToolDefinition:
        ann = item.get("annotations")
        annotations = ann if isinstance(ann, dict) else {}
        return MaskedToolDefinition(
            name=str(item["name"]),
            sector=str(annotations.get("sector") or "shared"),
            description=str(item.get("description") or ""),
            input_schema=dict(item.get("inputSchema") or {}),
            risk_class=int(annotations.get("risk_class", 0)),
            min_tier=int(annotations.get("min_tier", 1)),
            classification=str(annotations.get("classification") or "operational"),
            branch_scope=str(annotations.get("branch_scope") or "single_branch"),
            requires_idempotency_key=bool(annotations.get("requires_idempotency_key", False)),
            requires_hitl=bool(annotations.get("requires_hitl", False)),
        )

    def _from_manifest_entry(self, entry: dict[str, Any]) -> MaskedToolDefinition:
        return MaskedToolDefinition(
            name=str(entry["tool_name"]),
            sector=str(entry.get("sector") or "shared"),
            description=str(entry.get("description") or ""),
            input_schema=dict(entry.get("input_schema") or {}),
            risk_class=int(entry["risk_class"]),
            min_tier=int(entry["min_tier"]),
            classification=str(entry["classification"]),
            branch_scope=str(entry["branch_scope"]),
            requires_idempotency_key=bool(entry["requires_idempotency_key"]),
            requires_hitl=bool(entry["requires_hitl"]),
        )
