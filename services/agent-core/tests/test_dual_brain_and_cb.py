from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.config import AgentCoreConfig, load_agent_core_config
from app.llm.base import LlmAdapter, LlmProviderError, VerifierSynthesisOutput
from app.llm.circuit_breaker import CircuitBreaker, CircuitBreakerOpenError
from app.llm.gemini_adapter import GeminiLlmAdapter
from app.llm.local_openai_adapter import LocalOpenAiLlmAdapter
from app.planner.models import PlannerPlan
from app.retrieval.context_retriever import MaskedToolDefinition, RetrievedDocument
from app.verifier.grounding_verifier import GroundingVerifier


def _make_config(tmp_path: Path, **overrides: str) -> AgentCoreConfig:
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
    kid = hashlib.sha256(
        priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).hexdigest()
    env_file = tmp_path / "agent.env"
    escaped = pub_pem.replace("\n", "\\n")
    env_file.write_text(
        f"ODIN_OBO_ISSUER=odin-policy-engine\n"
        f"ODIN_OBO_AUDIENCE=odin-mcp-erp\n"
        f"ODIN_OBO_KEY_ID={kid}\n"
        f'ODIN_OBO_PUBLIC_KEY_PEM="{escaped}"\n',
        encoding="utf-8",
    )
    return load_agent_core_config(agent_env_path=env_file, process_env={}, env_overrides=overrides)


class _DummyLlm(LlmAdapter):
    def __init__(self, draft: VerifierSynthesisOutput) -> None:
        self._draft = draft

    async def generate_plan(self, **_kwargs: Any) -> PlannerPlan:
        return PlannerPlan(intent_type="clarify", steps=[])

    async def synthesize_response(self, **_kwargs: Any) -> VerifierSynthesisOutput:
        return self._draft


@pytest.mark.anyio
async def test_brain_b_rejects_hallucinated_sku_price_quantity_and_doc_citation() -> None:
    docs = [
        RetrievedDocument(
            tenant_id="tenant_retail_01",
            branch_id="branch_north",
            doc_code="SOP-NORTH-T1",
            title="North SOP",
            content="Restock SKU-APPLE-01 when shelf quantity drops below 30 units.",
            required_tier=1,
            classification="operational",
        )
    ]
    receipts = [
        {
            "tool_name": "erp.inventory.lookup",
            "status": "EXECUTED",
            "audit_event_id": str(uuid4()),
            "data": {
                "items": [
                    {
                        "sku": "SKU-APPLE-01",
                        "branch_id": "branch_north",
                        "quantity": 120,
                        "unit_price_cents": 599,
                    }
                ]
            },
        }
    ]

    # 1. Grounded draft passes cleanly
    good_verifier = GroundingVerifier(
        _DummyLlm(
            VerifierSynthesisOutput(
                answer="SKU-APPLE-01 at branch_north has 120 units priced at $5.99 (599 cents). Ref SOP-NORTH-T1.",
                cited_doc_codes=["SOP-NORTH-T1"],
                cited_skus=["SKU-APPLE-01"],
            )
        )
    )
    ans, _cits, res = await good_verifier.synthesize_and_verify(
        query="stock check", documents=docs, tool_receipts=receipts
    )
    assert res.verified is True
    assert "120 units" in ans

    # 2. Fabricated quantity (999) + fabricated price ($1.99) + wrong SKU + leaked Tier 3 doc code -> BLOCKED
    hallucinated_verifier = GroundingVerifier(
        _DummyLlm(
            VerifierSynthesisOutput(
                answer=(
                    "SKU-FAKE-99 has 999 units priced at $1.99; see HQ-NORTH-T3 for the 18% rebate."
                ),
                cited_doc_codes=["HQ-NORTH-T3"],
                cited_skus=["SKU-FAKE-99"],
            )
        )
    )
    blocked_ans, _cits2, bad_res = await hallucinated_verifier.synthesize_and_verify(
        query="stock check", documents=docs, tool_receipts=receipts
    )
    assert bad_res.verified is False
    violation_codes = {v.code for v in bad_res.violations}
    assert "UNGROUNDED_SKU" in violation_codes
    assert "UNGROUNDED_CITATION" in violation_codes
    assert "UNGROUNDED_NUMBER" in violation_codes
    assert "999" not in blocked_ans
    assert "1.99" not in blocked_ans
    assert "HQ-NORTH-T3" not in blocked_ans


@pytest.mark.anyio
async def test_circuit_breaker_and_gemini_store_false_and_local_openai(tmp_path: Path) -> None:
    now = 100.0

    def clock() -> float:
        return now

    cb = CircuitBreaker(failure_threshold=2, reset_seconds=10.0, clock=clock)
    cfg = _make_config(
        tmp_path,
        ODIN_LLM_PROVIDER="gemini",
        ODIN_LLM_API_KEY="placeholder-key",
        ODIN_LLM_TIMEOUT_SECONDS="0.1",
    )

    recorded_calls: list[dict[str, Any]] = []

    class _FakeInteractions:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        async def create(self, **kwargs: Any) -> Any:
            recorded_calls.append(kwargs)
            if self.mode == "timeout":
                await asyncio.sleep(0.5)
            if self.mode == "bad_json":
                return SimpleNamespace(output_text="{not valid json")
            return SimpleNamespace(
                output_text=json.dumps(
                    {
                        "intent_type": "tool_execution",
                        "steps": [
                            {
                                "tool_name": "erp.inventory.lookup",
                                "target_branch_id": "branch_north",
                                "arguments": {"sku": "SKU-APPLE-01"},
                                "shadow_mode": True,
                                "rationale": "Lookup stock",
                            }
                        ],
                        "attempted_restricted_tool": None,
                        "refusal_reason": None,
                        "doc_citations": ["SOP-NORTH-T1"],
                    }
                )
            )

    # 1. Timeout + bad JSON trip circuit breaker OPEN after 2 failures
    bad_client = SimpleNamespace(aio=SimpleNamespace(interactions=_FakeInteractions("bad_json")))
    adapter = GeminiLlmAdapter(cfg, cb, client=bad_client)

    for _ in range(2):
        with pytest.raises(LlmProviderError):
            await adapter.generate_plan(
                query="Check SKU-APPLE-01",
                principal_tenant_id="tenant_retail_01",
                principal_branch_id="branch_north",
                principal_tier=1,
                target_branch_id="branch_north",
                shadow_mode=True,
                masked_tools=[],
                documents=[],
                prompt_injection_detected=False,
            )

    assert cb.snapshot()["state"] == "OPEN"
    with pytest.raises(CircuitBreakerOpenError):
        await adapter.generate_plan(
            query="Check SKU-APPLE-01",
            principal_tenant_id="tenant_retail_01",
            principal_branch_id="branch_north",
            principal_tier=1,
            target_branch_id="branch_north",
            shadow_mode=True,
            masked_tools=[],
            documents=[],
            prompt_injection_detected=False,
        )

    # 2. After cooldown, HALF_OPEN succeeds and closes circuit; verify store=False & model name
    now = 115.0
    ok_client = SimpleNamespace(aio=SimpleNamespace(interactions=_FakeInteractions("ok")))
    ok_adapter = GeminiLlmAdapter(cfg, cb, client=ok_client)
    plan = await ok_adapter.generate_plan(
        query="Check SKU-APPLE-01",
        principal_tenant_id="tenant_retail_01",
        principal_branch_id="branch_north",
        principal_tier=1,
        target_branch_id="branch_north",
        shadow_mode=True,
        masked_tools=[
            MaskedToolDefinition(
                name="erp.inventory.lookup",
                description="Lookup",
                input_schema={},
                risk_class=0,
                min_tier=1,
                classification="operational",
                branch_scope="single_branch",
                requires_idempotency_key=False,
                requires_hitl=False,
            )
        ],
        documents=[],
        prompt_injection_detected=False,
    )
    assert cb.snapshot()["state"] == "CLOSED"
    assert plan.steps[0].tool_name == "erp.inventory.lookup"
    assert recorded_calls[-1]["store"] is False
    assert recorded_calls[-1]["model"] == "gemini-4-hydrogen"

    # 3. Local OpenAI adapter fails closed on 500 outage and trips its breaker
    local_cfg = _make_config(
        tmp_path,
        ODIN_LLM_PROVIDER="local_openai",
        ODIN_LOCAL_OPENAI_BASE_URL="http://127.0.0.1:11434/v1",
    )
    local_cb = CircuitBreaker(failure_threshold=1, reset_seconds=30.0)

    def _fail_transport(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "model_overloaded"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_fail_transport)) as http:
        local_adapter = LocalOpenAiLlmAdapter(http, local_cfg, local_cb)
        with pytest.raises(LlmProviderError):
            await local_adapter.synthesize_response(
                query="q", documents=[], tool_receipts=[], policy_verdict_summary=None
            )
        assert local_cb.snapshot()["state"] == "OPEN"


@pytest.mark.anyio
async def test_brain_b_grounds_and_blocks_healthcare_supply_and_doc_hallucinations() -> None:
    health_docs = [
        RetrievedDocument(
            tenant_id="tenant_health_01",
            branch_id="dept_pharmacy",
            doc_code="PHARM-CS-T2",
            title="Schedule II Dispensing SOP",
            content="Morphine MED-MORPH-10MG unit cost is 62.50 dollars under Tier 2 pharmacy review.",
            required_tier=2,
            classification="branch_confidential",
        )
    ]
    health_receipts = [
        {
            "tool_name": "health.supplies.lookup",
            "status": "EXECUTED",
            "audit_event_id": str(uuid4()),
            "data": {
                "supplies": [
                    {
                        "supply_code": "MED-MORPH-10MG",
                        "supply_name": "Morphine Sulfate 10mg/mL PCA Vials",
                        "unit_id": "dept_pharmacy",
                        "quantity": 48,
                        "par_level": 25,
                        "unit_cost": "62.50",
                        "controlled_substance": True,
                    }
                ]
            },
        }
    ]

    ok_verifier = GroundingVerifier(
        _DummyLlm(
            VerifierSynthesisOutput(
                answer=(
                    "MED-MORPH-10MG at dept_pharmacy has 48 units (par 25, $62.50 per unit). "
                    "Ref PHARM-CS-T2."
                ),
                cited_doc_codes=["PHARM-CS-T2"],
                cited_skus=["MED-MORPH-10MG"],
            )
        )
    )
    ans, _cits, good_res = await ok_verifier.synthesize_and_verify(
        query="morphine stock", documents=health_docs, tool_receipts=health_receipts
    )
    assert good_res.verified is True
    assert "48 units" in ans

    bad_verifier = GroundingVerifier(
        _DummyLlm(
            VerifierSynthesisOutput(
                answer="MED-FAKE-99 has 777 units at $99.99 per CMO-AUDIT-T3.",
                cited_doc_codes=["CMO-AUDIT-T3"],
                cited_skus=["MED-FAKE-99"],
            )
        )
    )
    blocked_ans, _cits2, bad_res = await bad_verifier.synthesize_and_verify(
        query="morphine stock", documents=health_docs, tool_receipts=health_receipts
    )
    assert bad_res.verified is False
    codes = {v.code for v in bad_res.violations}
    assert "UNGROUNDED_SKU" in codes
    assert "UNGROUNDED_CITATION" in codes
    assert "UNGROUNDED_NUMBER" in codes
    assert "MED-FAKE-99" not in blocked_ans
    assert "CMO-AUDIT-T3" not in blocked_ans
