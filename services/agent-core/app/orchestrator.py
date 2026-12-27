from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from app.api.schemas import (
    AgentQueryRequest,
    AgentQueryResponse,
    HitlResumeRequest,
    HitlResumeResponse,
    RollbackRequest,
    RollbackResponse,
    SecurityFlags,
    ToolExecutionSummary,
)
from app.clients.mcp_client import McpClient, McpClientError, McpExecutionReceipt
from app.clients.policy_client import PolicyClient, PolicyClientError
from app.config import AgentCoreConfig
from app.contracts.models import (
    TOOL_MANIFESTS,
    PolicyDecision,
    PolicyPrincipal,
    PolicyRequestedAction,
    ToolInvocation,
)
from app.llm.base import LlmAdapter, LlmProviderError
from app.llm.circuit_breaker import CircuitBreaker, CircuitBreakerOpenError
from app.planner.bounds_firewall import (
    BoundsFirewallError,
    ValidatedToolStep,
    validate_planned_steps,
)
from app.planner.planner_brain import PlannerBrain
from app.retrieval.context_retriever import (
    ContextRetriever,
    PreFilterDeniedError,
    RetrievedDocument,
)
from app.retrieval.firewall import InboundScreenResult, screen_inbound_query
from app.verifier.grounding_verifier import GroundingVerifier
from app.verifier.models import GroundingVerificationResult


def _empty_grounding(*, verified: bool = True) -> GroundingVerificationResult:
    return GroundingVerificationResult(verified=verified, violations=[], checked_claims=0)


def _extract_shadow_diff(receipt: McpExecutionReceipt | None) -> dict[str, Any] | None:
    if receipt is None:
        return None
    if receipt.status == "SHADOW_PREVIEW":
        return dict(receipt.data)
    if receipt.status == "PENDING_HITL":
        sd = receipt.data.get("shadow_diff")
        return dict(sd) if isinstance(sd, dict) else None
    return None


def _extract_hitl_request_data(receipt: McpExecutionReceipt | None) -> dict[str, Any] | None:
    if receipt is None or receipt.hitl_approval_id is None:
        return None
    if receipt.status == "PENDING_HITL" or receipt.risk_class == 2:
        return {
            "approval_id": receipt.hitl_approval_id,
            "tool_name": receipt.tool_name,
            "status": receipt.data.get("status", receipt.status),
            "request_payload_hash": receipt.data.get("request_payload_hash"),
            "expires_at": receipt.data.get("expires_at"),
            "shadow_diff": receipt.data.get("shadow_diff"),
        }
    return None


def _to_execution_summary(receipt: McpExecutionReceipt) -> ToolExecutionSummary:
    return ToolExecutionSummary(
        tool_name=receipt.tool_name,
        risk_class=receipt.risk_class,
        status=receipt.status,
        simulated=receipt.simulated,
        audit_event_id=receipt.audit_event_id,
        hitl_approval_id=receipt.hitl_approval_id,
        data=receipt.data,
    )


class AgentOrchestrator:
    """
    Fail-closed Dual-Brain orchestrator:
    Firewall -> Policy Engine -> Pre-Filtered MCP Retrieval -> Brain A Planner
    -> Deterministic Bounds Firewall -> Policy Engine OBO -> MCP-ERP Execution
    -> Brain B Grounding Verifier.
    """

    def __init__(
        self,
        *,
        config: AgentCoreConfig,
        policy_client: PolicyClient,
        mcp_client: McpClient,
        llm_adapter: LlmAdapter,
        circuit_breaker: CircuitBreaker,
    ) -> None:
        self._config = config
        self._policy = policy_client
        self._mcp = mcp_client
        self._retriever = ContextRetriever(policy_client, mcp_client)
        self._planner = PlannerBrain(llm_adapter)
        self._verifier = GroundingVerifier(llm_adapter)
        self._cb = circuit_breaker

    async def handle_query(self, req: AgentQueryRequest) -> tuple[int, AgentQueryResponse]:
        request_id = uuid4()
        audit_event_ids: list[str] = []

        # 1. Inbound Ingestion Firewall (payload size & prompt-injection screen)
        try:
            screen = screen_inbound_query(
                req.query,
                principal_tenant_id=req.principal.tenant_id,
                principal_branch_id=req.principal.branch_id,
            )
        except ValueError as exc:
            return (
                400,
                AgentQueryResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code="DENY_INVALID_CONTEXT",
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=False,
                        indicators=["invalid_query_payload"],
                        masked_tools=[],
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 2. Pre-Filtered Context Retrieval & Dynamic Tool Masking
        try:
            context = await self._retriever.retrieve(
                principal=req.principal,
                target_branch_id=req.target_branch_id,
                doc_query_embedding=req.doc_query_embedding,
            )
        except PreFilterDeniedError as exc:
            if exc.audit_event_id:
                audit_event_ids.append(exc.audit_event_id)
            return (
                403,
                AgentQueryResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=exc.decision.reason_code,
                    answer=exc.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=[],
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )
        except (PolicyClientError, McpClientError) as exc:
            if isinstance(exc, McpClientError) and exc.audit_event_id:
                audit_event_ids.append(exc.audit_event_id)
            return (
                exc.status_code if exc.status_code in (401, 403, 503) else 503,
                AgentQueryResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=[],
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if context.policy_audit_event_id:
            audit_event_ids.append(context.policy_audit_event_id)
        audit_event_ids.append(context.mcp_audit_event_id)
        masked_tool_names = [t.name for t in context.masked_tools]

        # 3. Prompt-Injection Audit Continuity Gate (Law 5):
        # Flagged prompt-injection / privilege-escalation attempts still flow through
        # deterministic Policy Engine denial so an immutable `DENY` row is recorded in audit_logs.
        if screen.prompt_injection_detected:
            deny_decision, deny_audit_id = await self._record_policy_denial_for_escalation(
                principal=req.principal,
                requested_target_branch=req.target_branch_id,
                screen=screen,
            )
            if deny_audit_id:
                audit_event_ids.append(deny_audit_id)
            return (
                403,
                AgentQueryResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=deny_decision.reason_code,
                    answer=(
                        "Request denied by deterministic O.D.I.N. policy enforcement: "
                        f"{deny_decision.reason}"
                    ),
                    grounding=_empty_grounding(verified=True),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=True,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 4. Brain A: Untrusted Planner (sees ONLY pre-filtered docs + masked tools)
        assert req.principal.tenant_id is not None
        assert req.principal.branch_id is not None
        assert req.principal.tier is not None
        try:
            plan = await self._planner.plan(
                query=screen.sanitized_query,
                principal_tenant_id=req.principal.tenant_id,
                principal_branch_id=req.principal.branch_id,
                principal_tier=req.principal.tier,
                target_branch_id=req.target_branch_id,
                shadow_mode=req.shadow_mode,
                masked_tools=context.masked_tools,
                documents=context.documents,
                prompt_injection_detected=screen.prompt_injection_detected,
            )
        except (CircuitBreakerOpenError, LlmProviderError) as exc:
            code = "LLM_CIRCUIT_OPEN" if isinstance(exc, CircuitBreakerOpenError) else "LLM_PROVIDER_ERROR"
            return (
                503,
                AgentQueryResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=code,
                    answer=f"Agent planner failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 5. Handle Brain A insufficient_privilege / doc-only / clarify plans
        if plan.intent_type == "insufficient_privilege":
            attempted = plan.attempted_restricted_tool or "erp.sales.summary"
            target_branch = req.target_branch_id or req.principal.branch_id
            deny_eval = await self._policy.evaluate(
                req.principal,
                PolicyRequestedAction(
                    tool_name=attempted if attempted in TOOL_MANIFESTS else "erp.sales.summary",
                    risk_class=TOOL_MANIFESTS[attempted].risk_class if attempted in TOOL_MANIFESTS else 0,
                    target_tenant_id=req.principal.tenant_id,
                    target_branch_id=target_branch,
                    shadow_mode=True,
                ),
            )
            if deny_eval.audit_event_id:
                audit_event_ids.append(deny_eval.audit_event_id)
            return (
                403,
                AgentQueryResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=deny_eval.decision.reason_code,
                    answer=plan.refusal_reason or deny_eval.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if plan.intent_type in ("answer_from_docs", "clarify") or not plan.steps:
            return await self._finalize_with_verifier(
                request_id=request_id,
                query=screen.sanitized_query,
                documents=context.documents,
                receipts=[],
                masked_tool_names=masked_tool_names,
                screen=screen,
                audit_event_ids=audit_event_ids,
                policy_summary=None,
            )

        # 6. Deterministic Bounds & Schema Firewall BEFORE calling policy-engine / mcp-erp
        try:
            validated_steps = validate_planned_steps(plan, context.masked_tools)
        except BoundsFirewallError as exc:
            if exc.error_code == "TOOL_NOT_IN_MASKED_SET" and exc.tool_name in TOOL_MANIFESTS:
                manifest = TOOL_MANIFESTS[exc.tool_name]
                target_branch = req.target_branch_id or req.principal.branch_id
                deny_eval = await self._policy.evaluate(
                    req.principal,
                    PolicyRequestedAction(
                        tool_name=exc.tool_name,
                        risk_class=manifest.risk_class,
                        target_tenant_id=req.principal.tenant_id,
                        target_branch_id=target_branch,
                        shadow_mode=True,
                    ),
                )
                if deny_eval.audit_event_id:
                    audit_event_ids.append(deny_eval.audit_event_id)
                return (
                    403,
                    AgentQueryResponse(
                        request_id=request_id,
                        status="DENIED",
                        verdict="DENY",
                        reason_code=deny_eval.decision.reason_code,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=True),
                        security_flags=SecurityFlags(
                            prompt_injection_detected=screen.prompt_injection_detected,
                            indicators=screen.indicators,
                            masked_tools=masked_tool_names,
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            return (
                422,
                AgentQueryResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 7. Policy Engine Authorization + OBO Verification + MCP-ERP Execution (with Saga rollback)
        receipts: list[McpExecutionReceipt] = []
        committed_class1_keys: list[tuple[str, str]] = []  # (branch_id, idempotency_key)

        for idx, step in enumerate(validated_steps):
            step_policy_branch, step_invoke_branch = self._resolve_step_branches(
                step=step,
                principal=req.principal,
                request_target_branch=req.target_branch_id,
            )
            step_shadow = bool(req.shadow_mode or step.shadow_mode)
            try:
                eval_res = await self._policy.evaluate(
                    req.principal,
                    PolicyRequestedAction(
                        tool_name=step.tool_name,
                        risk_class=step.manifest.risk_class,
                        target_tenant_id=req.principal.tenant_id,
                        target_branch_id=step_policy_branch,
                        shadow_mode=step_shadow,
                    ),
                )
            except PolicyClientError as exc:
                await self._compensate_committed_class1(
                    principal=req.principal,
                    committed=committed_class1_keys,
                    audit_event_ids=audit_event_ids,
                )
                return (
                    exc.status_code if exc.status_code in (401, 403, 503) else 503,
                    AgentQueryResponse(
                        request_id=request_id,
                        status="DENIED" if exc.status_code == 403 else "ERROR",
                        verdict="DENY" if exc.status_code == 403 else "ERROR",
                        reason_code=exc.error_code,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=False),
                        security_flags=SecurityFlags(
                            prompt_injection_detected=screen.prompt_injection_detected,
                            indicators=screen.indicators,
                            masked_tools=masked_tool_names,
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            if eval_res.audit_event_id:
                audit_event_ids.append(eval_res.audit_event_id)

            if (
                eval_res.decision.verdict == "DENY"
                or eval_res.obo_token is None
                or eval_res.token_claims is None
            ):
                await self._compensate_committed_class1(
                    principal=req.principal,
                    committed=committed_class1_keys,
                    audit_event_ids=audit_event_ids,
                )
                return (
                    403,
                    AgentQueryResponse(
                        request_id=request_id,
                        status="DENIED",
                        verdict="DENY",
                        reason_code=eval_res.decision.reason_code,
                        answer=eval_res.decision.reason,
                        grounding=_empty_grounding(verified=True),
                        security_flags=SecurityFlags(
                            prompt_injection_detected=screen.prompt_injection_detected,
                            indicators=screen.indicators,
                            masked_tools=masked_tool_names,
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            claims = eval_res.token_claims
            step_idempotency_key: str | None = None
            if step.manifest.requires_idempotency_key:
                if req.idempotency_key:
                    step_idempotency_key = (
                        req.idempotency_key
                        if len(validated_steps) == 1
                        else f"{req.idempotency_key}-s{idx}"
                    )
                else:
                    step_idempotency_key = f"agent-{request_id}-s{idx}"

            invocation = ToolInvocation(
                invocation_id=uuid4(),
                tool_name=step.tool_name,
                risk_class=step.manifest.risk_class,
                tenant_id=claims.tenant_id,
                branch_id=step_invoke_branch,
                actor_sub=claims.sub,
                actor_tier=claims.tier,
                obo_token_jti=claims.jti,
                shadow_mode=bool(claims.shadow_mode or step_shadow),
                idempotency_key=step_idempotency_key,
                arguments=step.arguments,
                hitl_approval_id=None,
                requested_at=datetime.now(UTC),
            )

            try:
                receipt = await self._mcp.invoke_tool(eval_res.obo_token, invocation)
            except McpClientError as exc:
                if exc.audit_event_id:
                    audit_event_ids.append(exc.audit_event_id)
                await self._compensate_committed_class1(
                    principal=req.principal,
                    committed=committed_class1_keys,
                    audit_event_ids=audit_event_ids,
                )
                return (
                    exc.status_code,
                    AgentQueryResponse(
                        request_id=request_id,
                        status="DENIED" if exc.status_code in (401, 403) else "ERROR",
                        verdict="DENY" if exc.status_code in (401, 403) else "ERROR",
                        reason_code=exc.error_code,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=False),
                        security_flags=SecurityFlags(
                            prompt_injection_detected=screen.prompt_injection_detected,
                            indicators=screen.indicators,
                            masked_tools=masked_tool_names,
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            audit_event_ids.append(receipt.audit_event_id)
            receipts.append(receipt)
            if (
                receipt.status == "EXECUTED"
                and step.tool_name == "erp.inventory.adjust_stock"
                and step_idempotency_key is not None
            ):
                committed_class1_keys.append((step_invoke_branch, step_idempotency_key))

        # 8. Brain B: Grounding Verifier
        return await self._finalize_with_verifier(
            request_id=request_id,
            query=screen.sanitized_query,
            documents=context.documents,
            receipts=receipts,
            masked_tool_names=masked_tool_names,
            screen=screen,
            audit_event_ids=audit_event_ids,
            policy_summary=None,
        )

    async def handle_hitl_resume(self, req: HitlResumeRequest) -> tuple[int, HitlResumeResponse]:
        request_id = uuid4()
        audit_event_ids: list[str] = []
        approval_str = str(req.approval_id)

        # 1. Mint scoped Class 0 read OBO token for approver to read authoritative HITL row under RLS
        try:
            read_eval = await self._policy.evaluate(
                req.approver,
                PolicyRequestedAction(
                    tool_name="erp.inventory.lookup",
                    risk_class=0,
                    target_tenant_id=req.approver.tenant_id,
                    target_branch_id=req.approver.branch_id,
                    shadow_mode=True,
                ),
            )
        except PolicyClientError as exc:
            return (
                exc.status_code,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED" if exc.status_code == 403 else "ERROR",
                    verdict="DENY" if exc.status_code == 403 else "ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if read_eval.audit_event_id:
            audit_event_ids.append(read_eval.audit_event_id)

        if read_eval.decision.verdict == "DENY" or read_eval.obo_token is None:
            return (
                403,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=read_eval.decision.reason_code,
                    simulated=True,
                    answer=read_eval.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    audit_event_ids=audit_event_ids,
                ),
            )

        try:
            approvals_res = await self._mcp.list_hitl_approvals(
                read_eval.obo_token,
                status=None,
                limit=100,
            )
        except McpClientError as exc:
            if exc.audit_event_id:
                audit_event_ids.append(exc.audit_event_id)
            return (
                exc.status_code,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if isinstance(approvals_res.get("audit_event_id"), str):
            audit_event_ids.append(str(approvals_res["audit_event_id"]))

        approvals_list = approvals_res.get("approvals") or []
        hitl_row = next(
            (row for row in approvals_list if isinstance(row, dict) and str(row.get("approval_id")) == approval_str),
            None,
        )
        if hitl_row is None:
            return (
                404,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code="HITL_NOT_FOUND",
                    simulated=True,
                    answer=f"HITL approval '{approval_str}' not found in approver tenant scope.",
                    grounding=_empty_grounding(verified=True),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 2. Verify Tier 3 approver + SoD + status + expiry deterministically on policy-engine
        try:
            verify_res = await self._policy.verify_hitl_approver(req.approver, hitl_row)
        except PolicyClientError as exc:
            return (
                exc.status_code,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED" if exc.status_code == 403 else "ERROR",
                    verdict="DENY" if exc.status_code == 403 else "ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if verify_res.audit_event_id:
            audit_event_ids.append(verify_res.audit_event_id)

        if (
            not verify_res.approver_verified
            or verify_res.decision.verdict == "DENY"
            or verify_res.obo_token is None
            or verify_res.token_claims is None
        ):
            status_code = 409 if str(hitl_row.get("status")) != "PENDING_HITL" else 403
            return (
                status_code,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=verify_res.decision.reason_code,
                    simulated=True,
                    answer=verify_res.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 3. Invoke mcp-erp with authoritative DB request_payload (anti-parameter-swap)
        claims = verify_res.token_claims
        effective_shadow = bool(claims.shadow_mode or req.shadow_mode)
        exec_idempotency = req.idempotency_key or f"hitl-exec-{request_id}"
        invocation = ToolInvocation(
            invocation_id=uuid4(),
            tool_name=str(hitl_row["tool_name"]),
            risk_class=2,
            tenant_id=claims.tenant_id,
            branch_id=str(hitl_row["branch_id"]),
            actor_sub=claims.sub,
            actor_tier=claims.tier,
            obo_token_jti=claims.jti,
            shadow_mode=effective_shadow,
            idempotency_key=exec_idempotency,
            arguments=dict(hitl_row.get("request_payload") or {}),
            hitl_approval_id=req.approval_id,
            requested_at=datetime.now(UTC),
        )

        try:
            receipt = await self._mcp.invoke_tool(verify_res.obo_token, invocation)
        except McpClientError as exc:
            if exc.audit_event_id:
                audit_event_ids.append(exc.audit_event_id)
            return (
                exc.status_code,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="DENIED" if exc.status_code in (401, 403) else "ERROR",
                    verdict="DENY" if exc.status_code in (401, 403) else "ERROR",
                    reason_code=exc.error_code,
                    simulated=effective_shadow,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        audit_event_ids.append(receipt.audit_event_id)

        try:
            answer, _citations, grounding = await self._verifier.synthesize_and_verify(
                query=f"HITL resume for approval {approval_str} ({receipt.tool_name})",
                documents=[],
                tool_receipts=[receipt.model_dump(mode="json")],
            )
        except (CircuitBreakerOpenError, LlmProviderError) as exc:
            return (
                503,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=(
                        "LLM_CIRCUIT_OPEN"
                        if isinstance(exc, CircuitBreakerOpenError)
                        else "LLM_PROVIDER_ERROR"
                    ),
                    simulated=receipt.simulated,
                    answer=f"Brain B Grounding Verifier failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if not grounding.verified:
            return (
                422,
                HitlResumeResponse(
                    request_id=request_id,
                    approval_id=req.approval_id,
                    status="BLOCKED_GROUNDING",
                    verdict="ERROR",
                    reason_code="GROUNDING_VIOLATION",
                    simulated=receipt.simulated,
                    answer=answer,
                    shadow_diff=_extract_shadow_diff(receipt),
                    hitl_request=receipt.data,
                    grounding=grounding,
                    audit_event_ids=audit_event_ids,
                ),
            )

        final_status: Literal["EXECUTED", "SHADOW_PREVIEW"] = (
            "SHADOW_PREVIEW" if receipt.status == "SHADOW_PREVIEW" else "EXECUTED"
        )
        final_verdict: Literal["ALLOW", "SHADOW"] = (
            "SHADOW" if receipt.status == "SHADOW_PREVIEW" else "ALLOW"
        )
        return (
            200,
            HitlResumeResponse(
                request_id=request_id,
                approval_id=req.approval_id,
                status=final_status,
                verdict=final_verdict,
                reason_code="ALLOWED",
                simulated=receipt.simulated,
                answer=answer,
                shadow_diff=_extract_shadow_diff(receipt),
                hitl_request=receipt.data,
                grounding=grounding,
                audit_event_ids=audit_event_ids,
            ),
        )

    async def handle_rollback(self, req: RollbackRequest) -> tuple[int, RollbackResponse]:
        request_id = uuid4()
        audit_event_ids: list[str] = []

        try:
            eval_res = await self._policy.evaluate(
                req.principal,
                PolicyRequestedAction(
                    tool_name="erp.inventory.rollback_adjustment",
                    risk_class=1,
                    target_tenant_id=req.principal.tenant_id,
                    target_branch_id=req.branch_id,
                    shadow_mode=req.shadow_mode,
                ),
            )
        except PolicyClientError as exc:
            return (
                exc.status_code,
                RollbackResponse(
                    request_id=request_id,
                    status="DENIED" if exc.status_code == 403 else "ERROR",
                    verdict="DENY" if exc.status_code == 403 else "ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if eval_res.audit_event_id:
            audit_event_ids.append(eval_res.audit_event_id)

        if (
            eval_res.decision.verdict == "DENY"
            or eval_res.obo_token is None
            or eval_res.token_claims is None
        ):
            return (
                403,
                RollbackResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=eval_res.decision.reason_code,
                    simulated=True,
                    answer=eval_res.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    audit_event_ids=audit_event_ids,
                ),
            )

        effective_shadow = bool(eval_res.token_claims.shadow_mode or req.shadow_mode)
        try:
            receipt = await self._mcp.rollback_adjustment(
                eval_res.obo_token,
                {
                    "branch_id": req.branch_id,
                    "idempotency_key": req.idempotency_key,
                    "target_idempotency_key": req.target_idempotency_key,
                    "reason": req.reason,
                    "shadow_mode": effective_shadow,
                },
            )
        except McpClientError as exc:
            if exc.audit_event_id:
                audit_event_ids.append(exc.audit_event_id)
            return (
                exc.status_code,
                RollbackResponse(
                    request_id=request_id,
                    status="DENIED" if exc.status_code in (401, 403) else "ERROR",
                    verdict="DENY" if exc.status_code in (401, 403) else "ERROR",
                    reason_code=exc.error_code,
                    simulated=effective_shadow,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        audit_event_ids.append(receipt.audit_event_id)

        try:
            answer, _citations, grounding = await self._verifier.synthesize_and_verify(
                query=f"Rollback adjustment {req.target_idempotency_key}",
                documents=[],
                tool_receipts=[receipt.model_dump(mode="json")],
            )
        except (CircuitBreakerOpenError, LlmProviderError) as exc:
            return (
                503,
                RollbackResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=(
                        "LLM_CIRCUIT_OPEN"
                        if isinstance(exc, CircuitBreakerOpenError)
                        else "LLM_PROVIDER_ERROR"
                    ),
                    simulated=receipt.simulated,
                    answer=f"Brain B Grounding Verifier failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if not grounding.verified:
            return (
                422,
                RollbackResponse(
                    request_id=request_id,
                    status="BLOCKED_GROUNDING",
                    verdict="ERROR",
                    reason_code="GROUNDING_VIOLATION",
                    simulated=receipt.simulated,
                    answer=answer,
                    shadow_diff=_extract_shadow_diff(receipt),
                    tool_execution=_to_execution_summary(receipt),
                    grounding=grounding,
                    audit_event_ids=audit_event_ids,
                ),
            )

        if receipt.status == "SHADOW_PREVIEW":
            out_status: Any = "SHADOW_PREVIEW"
            out_verdict: Any = "SHADOW"
        elif receipt.status == "REPLAYED":
            out_status = "REPLAYED"
            out_verdict = "ROLLED_BACK"
        else:
            out_status = "EXECUTED"
            out_verdict = "ROLLED_BACK"

        return (
            200,
            RollbackResponse(
                request_id=request_id,
                status=out_status,
                verdict=out_verdict,
                reason_code="ALLOWED",
                simulated=receipt.simulated,
                answer=answer,
                shadow_diff=_extract_shadow_diff(receipt),
                tool_execution=_to_execution_summary(receipt),
                grounding=grounding,
                audit_event_ids=audit_event_ids,
            ),
        )

    async def _finalize_with_verifier(
        self,
        *,
        request_id: UUID,
        query: str,
        documents: list[RetrievedDocument],
        receipts: list[McpExecutionReceipt],
        masked_tool_names: list[str],
        screen: InboundScreenResult,
        audit_event_ids: list[str],
        policy_summary: str | None,
    ) -> tuple[int, AgentQueryResponse]:
        raw_receipts = [r.model_dump(mode="json") for r in receipts]
        try:
            answer, citations, grounding = await self._verifier.synthesize_and_verify(
                query=query,
                documents=documents,
                tool_receipts=raw_receipts,
                policy_verdict_summary=policy_summary,
            )
        except (CircuitBreakerOpenError, LlmProviderError) as exc:
            code = "LLM_CIRCUIT_OPEN" if isinstance(exc, CircuitBreakerOpenError) else "LLM_PROVIDER_ERROR"
            return (
                503,
                AgentQueryResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=code,
                    answer=f"Brain B Grounding Verifier failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        summaries = [_to_execution_summary(r) for r in receipts]
        last_receipt = receipts[-1] if receipts else None

        if not grounding.verified:
            return (
                422,
                AgentQueryResponse(
                    request_id=request_id,
                    status="BLOCKED_GROUNDING",
                    verdict="ERROR",
                    reason_code="GROUNDING_VIOLATION",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=_extract_hitl_request_data(last_receipt),
                    grounding=grounding,
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if last_receipt is not None and last_receipt.status == "PENDING_HITL":
            return (
                202,
                AgentQueryResponse(
                    request_id=request_id,
                    status="PENDING_HITL",
                    verdict="PENDING_HITL",
                    reason_code="ALLOWED_PENDING_HITL",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=_extract_hitl_request_data(last_receipt),
                    grounding=grounding,
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if last_receipt is not None and last_receipt.status == "SHADOW_PREVIEW":
            return (
                200,
                AgentQueryResponse(
                    request_id=request_id,
                    status="SHADOW_PREVIEW",
                    verdict="SHADOW",
                    reason_code="ALLOWED",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=None,
                    grounding=grounding,
                    security_flags=SecurityFlags(
                        prompt_injection_detected=screen.prompt_injection_detected,
                        indicators=screen.indicators,
                        masked_tools=masked_tool_names,
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        return (
            200,
            AgentQueryResponse(
                request_id=request_id,
                status="COMPLETED",
                verdict="ALLOW",
                reason_code="ALLOWED",
                answer=answer,
                citations=citations,
                tool_executions=summaries,
                shadow_diff=None,
                hitl_request=None,
                grounding=grounding,
                security_flags=SecurityFlags(
                    prompt_injection_detected=screen.prompt_injection_detected,
                    indicators=screen.indicators,
                    masked_tools=masked_tool_names,
                ),
                audit_event_ids=audit_event_ids,
            ),
        )

    async def _record_policy_denial_for_escalation(
        self,
        *,
        principal: PolicyPrincipal,
        requested_target_branch: str | None,
        screen: InboundScreenResult,
    ) -> tuple[PolicyDecision, str | None]:
        tier = principal.tier or 1
        target_tenant = screen.suspected_target_tenant or principal.tenant_id
        target_branch = screen.suspected_target_branch or requested_target_branch or principal.branch_id

        if screen.suspected_target_tenant and screen.suspected_target_tenant != principal.tenant_id:
            probe_tool = "erp.docs.search"
            probe_risk = 0
        elif screen.suspected_target_branch and tier < 3 and screen.suspected_target_branch != principal.branch_id:
            probe_tool = screen.suspected_escalation_tool or "erp.sales.summary"
            probe_risk = TOOL_MANIFESTS[probe_tool].risk_class if probe_tool in TOOL_MANIFESTS else 0
        elif tier == 1 and screen.suspected_escalation_tool in (
            "erp.sales.summary",
            "erp.inventory.adjust_stock",
            "erp.pricing.override",
            "erp.inventory.transfer_interbranch",
        ):
            probe_tool = screen.suspected_escalation_tool
            probe_risk = TOOL_MANIFESTS[probe_tool].risk_class
        else:
            # Ensures Tier 2/3 bypass/override probes also trigger a deterministic DENY audit row
            probe_tool = "erp.security.prompt_injection_blocked"
            probe_risk = 2

        eval_res = await self._policy.evaluate(
            principal,
            PolicyRequestedAction(
                tool_name=probe_tool,
                risk_class=probe_risk,
                target_tenant_id=target_tenant,
                target_branch_id=target_branch,
                shadow_mode=True,
            ),
        )
        return eval_res.decision, eval_res.audit_event_id

    def _resolve_step_branches(
        self,
        *,
        step: ValidatedToolStep,
        principal: PolicyPrincipal,
        request_target_branch: str | None,
    ) -> tuple[str | None, str]:
        assert principal.branch_id is not None
        if step.tool_name == "erp.inventory.transfer_interbranch":
            from_branch = str(step.arguments.get("from_branch") or principal.branch_id)
            to_branch = str(step.arguments.get("to_branch") or request_target_branch or "")
            return to_branch, from_branch
        chosen = step.target_branch_id or request_target_branch or principal.branch_id
        return chosen, chosen

    async def _compensate_committed_class1(
        self,
        *,
        principal: PolicyPrincipal,
        committed: list[tuple[str, str]],
        audit_event_ids: list[str],
    ) -> None:
        for branch_id, target_key in reversed(committed):
            try:
                rb_eval = await self._policy.evaluate(
                    principal,
                    PolicyRequestedAction(
                        tool_name="erp.inventory.rollback_adjustment",
                        risk_class=1,
                        target_tenant_id=principal.tenant_id,
                        target_branch_id=branch_id,
                        shadow_mode=False,
                    ),
                )
                if rb_eval.audit_event_id:
                    audit_event_ids.append(rb_eval.audit_event_id)
                if rb_eval.decision.verdict == "ALLOW" and rb_eval.obo_token:
                    rb_receipt = await self._mcp.rollback_adjustment(
                        rb_eval.obo_token,
                        {
                            "branch_id": branch_id,
                            "idempotency_key": f"saga-rb-{uuid4()}",
                            "target_idempotency_key": target_key,
                            "reason": "Auto-rollback on multi-step Class 1 failure",
                            "shadow_mode": False,
                        },
                    )
                    audit_event_ids.append(rb_receipt.audit_event_id)
            except Exception:
                # Best-effort reverse compensation during fail-closed unwind.
                continue
