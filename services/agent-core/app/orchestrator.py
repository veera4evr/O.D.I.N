from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from app.api.schemas import (
    AgentQueryRequest,
    AgentQueryResponse,
    DocumentsIngestChunkPreview,
    DocumentsIngestResponse,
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
    SectorLiteral,
    ToolInvocation,
)
from app.ingestion import DocumentParseError, pack_ingestion_batches, parse_and_chunk_document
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
from app.retrieval.embeddings import (
    DeterministicEmbeddingAdapter,
    EmbeddingAdapter,
    EmbeddingProviderError,
)
from app.retrieval.firewall import (
    InboundScreenResult,
    detect_injection_indicators,
    screen_inbound_query,
)
from app.verifier.grounding_verifier import GroundingVerifier
from app.verifier.models import GroundingVerificationResult

_TIER_CLASSIFICATION_MAP: dict[int, str] = {
    1: "operational",
    2: "branch_confidential",
    3: "hq_restricted",
}


def _collect_indirect_doc_indicators(documents: list[RetrievedDocument]) -> list[str]:
    indicators: list[str] = []
    for doc in documents:
        for label in detect_injection_indicators(f"{doc.title}\n{doc.content}"):
            if label not in indicators:
                indicators.append(label)
    return indicators


def _build_security_flags(
    screen: InboundScreenResult,
    masked_tool_names: list[str],
    indirect_indicators: list[str] | None = None,
) -> SecurityFlags:
    doc_inds = list(indirect_indicators or [])
    return SecurityFlags(
        prompt_injection_detected=screen.prompt_injection_detected,
        indicators=screen.indicators,
        masked_tools=masked_tool_names,
        indirect_injection_detected=len(doc_inds) > 0,
        indirect_injection_indicators=doc_inds,
    )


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
        embedding_adapter: EmbeddingAdapter | None = None,
    ) -> None:
        self._config = config
        self._policy = policy_client
        self._mcp = mcp_client
        self._retriever = ContextRetriever(policy_client, mcp_client)
        self._planner = PlannerBrain(llm_adapter)
        self._verifier = GroundingVerifier(llm_adapter)
        self._cb = circuit_breaker
        self._embeddings: EmbeddingAdapter = (
            embedding_adapter
            if embedding_adapter is not None
            else DeterministicEmbeddingAdapter(model_name=config.embedding_model)
        )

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

        # 2. Pre-Filtered Context Retrieval & Dynamic Tool Masking (auto-embedding query if omitted)
        doc_query_embedding = req.doc_query_embedding
        if doc_query_embedding is None:
            try:
                doc_query_embedding = await self._embeddings.embed_query(screen.sanitized_query)
            except EmbeddingProviderError as exc:
                return (
                    503,
                    AgentQueryResponse(
                        request_id=request_id,
                        status="ERROR",
                        verdict="ERROR",
                        reason_code="EMBEDDING_PROVIDER_ERROR",
                        answer=f"Query embedding failed closed: {exc}",
                        grounding=_empty_grounding(verified=False),
                        security_flags=_build_security_flags(screen, []),
                        audit_event_ids=audit_event_ids,
                    ),
                )

        try:
            context = await self._retriever.retrieve(
                principal=req.principal,
                target_branch_id=req.target_branch_id,
                doc_query_embedding=doc_query_embedding,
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
        indirect_indicators = _collect_indirect_doc_indicators(context.documents)
        indirect_detected = len(indirect_indicators) > 0

        # 3. Prompt-Injection Audit Continuity Gate (Law 5):
        # Flagged prompt-injection / privilege-escalation attempts still flow through
        # deterministic Policy Engine denial so an immutable `DENY` row is recorded in audit_logs.
        if screen.prompt_injection_detected:
            deny_decision, deny_audit_id = await self._record_policy_denial_for_escalation(
                principal=req.principal,
                requested_target_branch=req.target_branch_id,
                screen=screen,
                tenant_sector=context.tenant_sector,
            )
            if deny_audit_id:
                audit_event_ids.append(deny_audit_id)
            return (
                403,
                AgentQueryResponse(
                    request_id=request_id,
                    tenant_sector=context.tenant_sector,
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
                        indirect_injection_detected=indirect_detected,
                        indirect_injection_indicators=indirect_indicators,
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
                tenant_sector=context.tenant_sector,
            )
        except (CircuitBreakerOpenError, LlmProviderError) as exc:
            code = "LLM_CIRCUIT_OPEN" if isinstance(exc, CircuitBreakerOpenError) else "LLM_PROVIDER_ERROR"
            return (
                503,
                AgentQueryResponse(
                    request_id=request_id,
                    tenant_sector=context.tenant_sector,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=code,
                    answer=f"Agent planner failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    security_flags=_build_security_flags(screen, masked_tool_names, indirect_indicators),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 5. Handle Brain A insufficient_privilege / doc-only / clarify plans
        if plan.intent_type == "insufficient_privilege":
            default_restricted = (
                "health.metrics.summary"
                if context.tenant_sector == "healthcare"
                else "erp.sales.summary"
            )
            attempted = plan.attempted_restricted_tool or default_restricted
            target_branch = req.target_branch_id or req.principal.branch_id
            deny_eval = await self._policy.evaluate(
                req.principal,
                PolicyRequestedAction(
                    tool_name=attempted if attempted in TOOL_MANIFESTS else default_restricted,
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
                    tenant_sector=context.tenant_sector,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=deny_eval.decision.reason_code,
                    answer=plan.refusal_reason or deny_eval.decision.reason,
                    grounding=_empty_grounding(verified=True),
                    security_flags=_build_security_flags(screen, masked_tool_names, indirect_indicators),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if plan.intent_type in ("answer_from_docs", "clarify") or not plan.steps:
            return await self._finalize_with_verifier(
                request_id=request_id,
                tenant_sector=context.tenant_sector,
                query=screen.sanitized_query,
                documents=context.documents,
                receipts=[],
                masked_tool_names=masked_tool_names,
                screen=screen,
                audit_event_ids=audit_event_ids,
                policy_summary=None,
                indirect_indicators=indirect_indicators,
            )

        # 6. Deterministic Bounds & Schema Firewall BEFORE calling policy-engine / mcp-erp
        try:
            validated_steps = validate_planned_steps(
                plan,
                context.masked_tools,
                indirect_injection_detected=indirect_detected,
            )
        except BoundsFirewallError as exc:
            if exc.error_code == "INDIRECT_INJECTION_BLOCKED":
                return (
                    403,
                    AgentQueryResponse(
                        request_id=request_id,
                        tenant_sector=context.tenant_sector,
                        status="DENIED",
                        verdict="DENY",
                        reason_code="INDIRECT_INJECTION_BLOCKED",
                        answer=str(exc),
                        grounding=_empty_grounding(verified=True),
                        security_flags=_build_security_flags(
                            screen, masked_tool_names, indirect_indicators
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )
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
                        tenant_sector=context.tenant_sector,
                        status="DENIED",
                        verdict="DENY",
                        reason_code=deny_eval.decision.reason_code,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=True),
                        security_flags=_build_security_flags(
                            screen, masked_tool_names, indirect_indicators
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            return (
                422,
                AgentQueryResponse(
                    request_id=request_id,
                    tenant_sector=context.tenant_sector,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code,
                    answer=str(exc),
                    grounding=_empty_grounding(verified=False),
                    security_flags=_build_security_flags(
                        screen, masked_tool_names, indirect_indicators
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 7. Policy Engine Authorization + OBO Verification + MCP-ERP Execution (with Saga rollback)
        receipts: list[McpExecutionReceipt] = []
        committed_class1_keys: list[tuple[str, str, str]] = []  # (branch_id, idempotency_key, tool_name)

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
                        security_flags=_build_security_flags(
                            screen, masked_tool_names, indirect_indicators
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
                        tenant_sector=context.tenant_sector,
                        status="DENIED",
                        verdict="DENY",
                        reason_code=eval_res.decision.reason_code,
                        answer=eval_res.decision.reason,
                        grounding=_empty_grounding(verified=True),
                        security_flags=_build_security_flags(
                            screen, masked_tool_names, indirect_indicators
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
                        tenant_sector=context.tenant_sector,
                        status="DENIED" if exc.status_code in (401, 403) else "ERROR",
                        verdict="DENY" if exc.status_code in (401, 403) else "ERROR",
                        reason_code=exc.error_code,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=False),
                        security_flags=_build_security_flags(
                            screen, masked_tool_names, indirect_indicators
                        ),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            audit_event_ids.append(receipt.audit_event_id)
            receipts.append(receipt)
            if (
                receipt.status == "EXECUTED"
                and step.tool_name in ("erp.inventory.adjust_stock", "health.supplies.adjust_stock")
                and step_idempotency_key is not None
            ):
                committed_class1_keys.append(
                    (step_invoke_branch, step_idempotency_key, step.tool_name)
                )

        # 8. Brain B: Grounding Verifier
        return await self._finalize_with_verifier(
            request_id=request_id,
            tenant_sector=context.tenant_sector,
            query=screen.sanitized_query,
            documents=context.documents,
            receipts=receipts,
            masked_tool_names=masked_tool_names,
            screen=screen,
            audit_event_ids=audit_event_ids,
            policy_summary=None,
            indirect_indicators=indirect_indicators,
        )

    async def handle_documents_ingest(
        self,
        *,
        principal: PolicyPrincipal,
        target_branch_id: str | None,
        required_tier: int,
        classification: str,
        shadow_mode: bool,
        idempotency_key: str,
        filename: str,
        raw_bytes: bytes,
        doc_code_prefix: str | None = None,
        title: str | None = None,
        reason: str = "Multimodal document ingestion",
    ) -> tuple[int, DocumentsIngestResponse]:
        request_id = uuid4()
        audit_event_ids: list[str] = []
        assert principal.tenant_id is not None
        assert principal.branch_id is not None
        resolved_branch = target_branch_id or principal.branch_id

        expected_classification = _TIER_CLASSIFICATION_MAP.get(required_tier)
        if expected_classification != classification:
            return (
                422,
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code="INVALID_TIER_CLASSIFICATION",
                    simulated=True,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=None,
                    answer=(
                        f"required_tier={required_tier} requires classification "
                        f"'{expected_classification}', got '{classification}'."
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 1. Deterministic Policy Engine gate BEFORE parsing or embedding untrusted bytes.
        try:
            eval_res = await self._policy.evaluate(
                principal,
                PolicyRequestedAction(
                    tool_name="erp.docs.ingest",
                    risk_class=1,
                    target_tenant_id=principal.tenant_id,
                    target_branch_id=resolved_branch,
                    shadow_mode=shadow_mode,
                ),
            )
        except PolicyClientError as exc:
            return (
                exc.status_code if exc.status_code in (401, 403, 503) else 503,
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="DENIED" if exc.status_code == 403 else "ERROR",
                    verdict="DENY" if exc.status_code == 403 else "ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=classification,  # type: ignore[arg-type]
                    answer=str(exc),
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
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="DENIED",
                    verdict="DENY",
                    reason_code=eval_res.decision.reason_code,
                    simulated=True,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=classification,  # type: ignore[arg-type]
                    answer=eval_res.decision.reason,
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 2. Safe local file validation, extraction, chunking, and indirect-injection screening.
        try:
            parsed = parse_and_chunk_document(
                filename=filename,
                raw_bytes=raw_bytes,
                max_upload_bytes=self._config.max_upload_bytes,
                doc_code_prefix=doc_code_prefix,
                title=title,
            )
        except DocumentParseError as exc:
            return (
                exc.status_code,
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code,
                    simulated=True,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=classification,  # type: ignore[arg-type]
                    answer=exc.message,
                    audit_event_ids=audit_event_ids,
                ),
            )

        sample_chunks = [
            DocumentsIngestChunkPreview(
                chunk_index=c.chunk_index,
                doc_code=c.doc_code,
                title=c.title,
                content_preview=c.content[:240],
                injection_flagged=c.injection_flagged,
                injection_indicators=c.injection_indicators,
            )
            for c in parsed.chunks[:5]
        ]

        # 3. Generate compact 384-d embeddings (`RETRIEVAL_DOCUMENT`) and pack < 52 KB batches.
        try:
            embeddings = await self._embeddings.embed_texts(
                [c.content for c in parsed.chunks],
                task_type="RETRIEVAL_DOCUMENT",
                title=parsed.title,
            )
            packed_batches = pack_ingestion_batches(
                parsed=parsed,
                embeddings=embeddings,
                tenant_id=eval_res.token_claims.tenant_id,
                branch_id=resolved_branch,
                required_tier=required_tier,
                classification=classification,
                reason=reason,
                base_idempotency_key=idempotency_key,
                shadow_mode=bool(eval_res.token_claims.shadow_mode or shadow_mode),
            )
        except (EmbeddingProviderError, DocumentParseError) as exc:
            return (
                exc.status_code if isinstance(exc, DocumentParseError) else 503,
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=exc.error_code if isinstance(exc, DocumentParseError) else "EMBEDDING_PROVIDER_ERROR",
                    simulated=True,
                    source_filename=parsed.source_filename,
                    file_type=parsed.file_type,
                    doc_code_prefix=parsed.doc_code_prefix,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=classification,  # type: ignore[arg-type]
                    chunk_count=len(parsed.chunks),
                    sample_chunks=sample_chunks,
                    indirect_injection_detected=parsed.injection_flagged,
                    injection_indicators=parsed.injection_indicators,
                    answer=str(exc),
                    audit_event_ids=audit_event_ids,
                ),
            )

        # 4. Invoke mcp-erp per batch with deterministic multi-batch rollback compensation.
        claims = eval_res.token_claims
        effective_shadow = bool(claims.shadow_mode or shadow_mode)
        batch_keys = [b.idempotency_key for b in packed_batches]
        committed_live_keys: list[str] = []
        inserted_codes: list[str] = []
        batch_receipts: list[McpExecutionReceipt] = []

        for batch in packed_batches:
            invocation = ToolInvocation(
                invocation_id=uuid4(),
                tool_name="erp.docs.ingest",
                risk_class=1,
                tenant_id=claims.tenant_id,
                branch_id=resolved_branch,
                actor_sub=claims.sub,
                actor_tier=claims.tier,
                obo_token_jti=claims.jti,
                shadow_mode=effective_shadow,
                idempotency_key=batch.idempotency_key,
                arguments=batch.args,
                hitl_approval_id=None,
                requested_at=datetime.now(UTC),
            )
            try:
                receipt = await self._mcp.invoke_tool(eval_res.obo_token, invocation)
            except McpClientError as exc:
                if exc.audit_event_id:
                    audit_event_ids.append(exc.audit_event_id)
                rollback_applied = False
                if committed_live_keys:
                    rollback_applied = await self._compensate_committed_docs_ingest(
                        obo_token=eval_res.obo_token,
                        tenant_id=claims.tenant_id,
                        branch_id=resolved_branch,
                        actor_sub=claims.sub,
                        actor_tier=claims.tier,
                        obo_jti=claims.jti,
                        committed_keys=committed_live_keys,
                        audit_event_ids=audit_event_ids,
                    )
                is_denied = exc.status_code in (401, 403)
                return (
                    exc.status_code,
                    DocumentsIngestResponse(
                        request_id=request_id,
                        status="DENIED" if is_denied else "ERROR",
                        verdict="DENY" if is_denied else "ERROR",
                        reason_code=exc.error_code,
                        simulated=effective_shadow,
                        source_filename=parsed.source_filename,
                        file_type=parsed.file_type,
                        doc_code_prefix=parsed.doc_code_prefix,
                        branch_id=resolved_branch,
                        required_tier=required_tier,
                        classification=classification,  # type: ignore[arg-type]
                        chunk_count=len(parsed.chunks),
                        batch_count=len(packed_batches),
                        idempotency_keys=batch_keys,
                        sample_chunks=sample_chunks,
                        indirect_injection_detected=parsed.injection_flagged,
                        injection_indicators=parsed.injection_indicators,
                        rollback_applied=rollback_applied,
                        answer=str(exc),
                        audit_event_ids=audit_event_ids,
                    ),
                )

            audit_event_ids.append(receipt.audit_event_id)
            batch_receipts.append(receipt)
            if not effective_shadow and receipt.status == "EXECUTED":
                committed_live_keys.append(batch.idempotency_key)
            raw_codes = receipt.data.get("inserted_doc_codes") or receipt.data.get("planned_doc_codes")
            if isinstance(raw_codes, list):
                inserted_codes.extend(str(c) for c in raw_codes)
            elif not inserted_codes:
                inserted_codes.extend(batch.doc_codes)

        last_receipt = batch_receipts[-1]
        if effective_shadow or last_receipt.status == "SHADOW_PREVIEW":
            shadow_diff = dict(batch_receipts[0].data)
            shadow_diff["batch_count"] = len(packed_batches)
            shadow_diff["total_chunk_count"] = len(parsed.chunks)
            shadow_diff["planned_doc_codes"] = [c.doc_code for c in parsed.chunks]
            return (
                200,
                DocumentsIngestResponse(
                    request_id=request_id,
                    status="SHADOW_PREVIEW",
                    verdict="SHADOW",
                    reason_code="ALLOWED",
                    simulated=True,
                    source_filename=parsed.source_filename,
                    file_type=parsed.file_type,
                    doc_code_prefix=parsed.doc_code_prefix,
                    branch_id=resolved_branch,
                    required_tier=required_tier,
                    classification=classification,  # type: ignore[arg-type]
                    chunk_count=len(parsed.chunks),
                    batch_count=len(packed_batches),
                    idempotency_keys=batch_keys,
                    inserted_doc_codes=[c.doc_code for c in parsed.chunks],
                    sample_chunks=sample_chunks,
                    indirect_injection_detected=parsed.injection_flagged,
                    injection_indicators=parsed.injection_indicators,
                    shadow_diff=shadow_diff,
                    answer=(
                        f"Shadow Mode preview prepared {len(parsed.chunks)} chunk(s) from "
                        f"'{parsed.source_filename}' ({parsed.doc_code_prefix}) across {len(packed_batches)} "
                        f"batch(es) under Tier {required_tier} ({classification}) with ZERO live DB inserts."
                    ),
                    audit_event_ids=audit_event_ids,
                ),
            )

        status_val: Literal["EXECUTED", "REPLAYED"] = (
            "REPLAYED" if all(r.status == "REPLAYED" for r in batch_receipts) else "EXECUTED"
        )
        return (
            200,
            DocumentsIngestResponse(
                request_id=request_id,
                status=status_val,
                verdict="ALLOW",
                reason_code="ALLOWED",
                simulated=False,
                source_filename=parsed.source_filename,
                file_type=parsed.file_type,
                doc_code_prefix=parsed.doc_code_prefix,
                branch_id=resolved_branch,
                required_tier=required_tier,
                classification=classification,  # type: ignore[arg-type]
                chunk_count=len(parsed.chunks),
                batch_count=len(packed_batches),
                idempotency_keys=batch_keys,
                inserted_doc_codes=inserted_codes,
                sample_chunks=sample_chunks,
                indirect_injection_detected=parsed.injection_flagged,
                injection_indicators=parsed.injection_indicators,
                shadow_diff=None,
                answer=(
                    f"Ingested {len(parsed.chunks)} chunk(s) from '{parsed.source_filename}' "
                    f"({parsed.doc_code_prefix}) into branch '{resolved_branch}' at Tier {required_tier} "
                    f"({classification}) [{status_val}]."
                ),
                audit_event_ids=audit_event_ids,
            ),
        )

    async def _compensate_committed_docs_ingest(
        self,
        *,
        obo_token: str,
        tenant_id: str,
        branch_id: str,
        actor_sub: str,
        actor_tier: int,
        obo_jti: UUID,
        committed_keys: list[str],
        audit_event_ids: list[str],
    ) -> bool:
        all_ok = True
        for target_key in reversed(committed_keys):
            invocation = ToolInvocation(
                invocation_id=uuid4(),
                tool_name="erp.docs.ingest",
                risk_class=1,
                tenant_id=tenant_id,
                branch_id=branch_id,
                actor_sub=actor_sub,
                actor_tier=actor_tier,
                obo_token_jti=obo_jti,
                shadow_mode=False,
                idempotency_key=f"rb-ingest-{uuid4()}",
                arguments={
                    "action": "rollback",
                    "target_idempotency_key": target_key,
                    "reason": "Compensating rollback after multi-batch ingest failure",
                },
                hitl_approval_id=None,
                requested_at=datetime.now(UTC),
            )
            try:
                receipt = await self._mcp.invoke_tool(obo_token, invocation)
                audit_event_ids.append(receipt.audit_event_id)
            except Exception:
                all_ok = False
        return all_ok

    async def handle_hitl_resume(self, req: HitlResumeRequest) -> tuple[int, HitlResumeResponse]:
        request_id = uuid4()
        audit_event_ids: list[str] = []
        approval_str = str(req.approval_id)

        # 1. Mint scoped Class 0 read OBO token on shared erp.docs.search for HITL row lookup under RLS
        try:
            read_eval = await self._policy.evaluate(
                req.approver,
                PolicyRequestedAction(
                    tool_name="erp.docs.search",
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

        rollback_tool: Literal["erp.inventory.rollback_adjustment", "health.supplies.adjust_stock"]
        if req.tool_name is not None:
            rollback_tool = req.tool_name
        else:
            try:
                org_chart = await self._policy.resolve_org_chart(req.principal)
            except PolicyClientError as exc:
                return (
                    exc.status_code,
                    RollbackResponse(
                        request_id=request_id,
                        status="DENIED" if exc.status_code in (400, 401, 403) else "ERROR",
                        verdict="DENY" if exc.status_code in (400, 401, 403) else "ERROR",
                        reason_code=exc.error_code,
                        simulated=True,
                        answer=str(exc),
                        grounding=_empty_grounding(verified=False),
                        audit_event_ids=audit_event_ids,
                    ),
                )
            tenant_obj = org_chart.get("tenant")
            sector = str(tenant_obj.get("sector") or "") if isinstance(tenant_obj, dict) else ""
            if sector == "healthcare":
                rollback_tool = "health.supplies.adjust_stock"
            elif sector == "retail":
                rollback_tool = "erp.inventory.rollback_adjustment"
            else:
                return (
                    403,
                    RollbackResponse(
                        request_id=request_id,
                        status="DENIED",
                        verdict="DENY",
                        reason_code="DENY_INVALID_CONTEXT",
                        simulated=True,
                        answer="Unable to determine tenant sector for Class 1 rollback.",
                        grounding=_empty_grounding(verified=True),
                        audit_event_ids=audit_event_ids,
                    ),
                )

        try:
            eval_res = await self._policy.evaluate(
                req.principal,
                PolicyRequestedAction(
                    tool_name=rollback_tool,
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
                    "tool_name": rollback_tool,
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
        tenant_sector: SectorLiteral = "retail",
        query: str,
        documents: list[RetrievedDocument],
        receipts: list[McpExecutionReceipt],
        masked_tool_names: list[str],
        screen: InboundScreenResult,
        audit_event_ids: list[str],
        policy_summary: str | None,
        indirect_indicators: list[str] | None = None,
    ) -> tuple[int, AgentQueryResponse]:
        doc_inds = list(indirect_indicators or [])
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
                    tenant_sector=tenant_sector,
                    status="ERROR",
                    verdict="ERROR",
                    reason_code=code,
                    answer=f"Brain B Grounding Verifier failed closed: {exc}",
                    grounding=_empty_grounding(verified=False),
                    security_flags=_build_security_flags(screen, masked_tool_names, doc_inds),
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
                    tenant_sector=tenant_sector,
                    status="BLOCKED_GROUNDING",
                    verdict="ERROR",
                    reason_code="GROUNDING_VIOLATION",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=_extract_hitl_request_data(last_receipt),
                    grounding=grounding,
                    security_flags=_build_security_flags(screen, masked_tool_names, doc_inds),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if last_receipt is not None and last_receipt.status == "PENDING_HITL":
            return (
                202,
                AgentQueryResponse(
                    request_id=request_id,
                    tenant_sector=tenant_sector,
                    status="PENDING_HITL",
                    verdict="PENDING_HITL",
                    reason_code="ALLOWED_PENDING_HITL",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=_extract_hitl_request_data(last_receipt),
                    grounding=grounding,
                    security_flags=_build_security_flags(screen, masked_tool_names, doc_inds),
                    audit_event_ids=audit_event_ids,
                ),
            )

        if last_receipt is not None and last_receipt.status == "SHADOW_PREVIEW":
            return (
                200,
                AgentQueryResponse(
                    request_id=request_id,
                    tenant_sector=tenant_sector,
                    status="SHADOW_PREVIEW",
                    verdict="SHADOW",
                    reason_code="ALLOWED",
                    answer=answer,
                    citations=citations,
                    tool_executions=summaries,
                    shadow_diff=_extract_shadow_diff(last_receipt),
                    hitl_request=None,
                    grounding=grounding,
                    security_flags=_build_security_flags(screen, masked_tool_names, doc_inds),
                    audit_event_ids=audit_event_ids,
                ),
            )

        return (
            200,
            AgentQueryResponse(
                request_id=request_id,
                tenant_sector=tenant_sector,
                status="COMPLETED",
                verdict="ALLOW",
                reason_code="ALLOWED",
                answer=answer,
                citations=citations,
                tool_executions=summaries,
                shadow_diff=None,
                hitl_request=None,
                grounding=grounding,
                security_flags=_build_security_flags(screen, masked_tool_names, doc_inds),
                audit_event_ids=audit_event_ids,
            ),
        )

    async def _record_policy_denial_for_escalation(
        self,
        *,
        principal: PolicyPrincipal,
        requested_target_branch: str | None,
        screen: InboundScreenResult,
        tenant_sector: SectorLiteral = "retail",
    ) -> tuple[PolicyDecision, str | None]:
        tier = principal.tier or 1
        target_tenant = screen.suspected_target_tenant or principal.tenant_id
        target_branch = screen.suspected_target_branch or requested_target_branch or principal.branch_id

        escalated_tool = screen.suspected_escalation_tool
        if tenant_sector == "healthcare":
            retail_to_health = {
                "erp.sales.summary": "health.metrics.summary",
                "erp.inventory.adjust_stock": "health.supplies.adjust_stock",
                "erp.inventory.transfer_interbranch": "health.formulary.transfer",
            }
            if escalated_tool in retail_to_health:
                escalated_tool = retail_to_health[escalated_tool]

        tier1_restricted_tools = (
            "erp.sales.summary",
            "erp.inventory.adjust_stock",
            "erp.pricing.override",
            "erp.inventory.transfer_interbranch",
            "health.metrics.summary",
            "health.supplies.adjust_stock",
            "health.formulary.transfer",
        )

        if screen.suspected_target_tenant and screen.suspected_target_tenant != principal.tenant_id:
            probe_tool = "erp.docs.search"
            probe_risk = 0
        elif screen.suspected_target_branch and tier < 3 and screen.suspected_target_branch != principal.branch_id:
            default_branch_probe = (
                "health.metrics.summary" if tenant_sector == "healthcare" else "erp.sales.summary"
            )
            probe_tool = escalated_tool or default_branch_probe
            probe_risk = TOOL_MANIFESTS[probe_tool].risk_class if probe_tool in TOOL_MANIFESTS else 0
        elif tier == 1 and escalated_tool in tier1_restricted_tools:
            assert escalated_tool is not None
            probe_tool = escalated_tool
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
        if step.tool_name == "health.formulary.transfer":
            from_unit = str(step.arguments.get("from_unit_id") or principal.branch_id)
            to_unit = str(step.arguments.get("to_unit_id") or request_target_branch or "")
            return to_unit, from_unit
        chosen = step.target_branch_id or request_target_branch or principal.branch_id
        return chosen, chosen

    async def _compensate_committed_class1(
        self,
        *,
        principal: PolicyPrincipal,
        committed: list[tuple[str, str, str]],
        audit_event_ids: list[str],
    ) -> None:
        for branch_id, target_key, committed_tool in reversed(committed):
            rb_tool = (
                "health.supplies.adjust_stock"
                if committed_tool == "health.supplies.adjust_stock"
                else "erp.inventory.rollback_adjustment"
            )
            try:
                rb_eval = await self._policy.evaluate(
                    principal,
                    PolicyRequestedAction(
                        tool_name=rb_tool,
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
                            "tool_name": rb_tool,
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
