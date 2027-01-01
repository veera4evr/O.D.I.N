from __future__ import annotations

import re
from typing import Any, Literal

from app.llm.base import LlmAdapter, VerifierSynthesisOutput
from app.planner.models import PlannedToolStep, PlannerPlan
from app.retrieval.context_retriever import MaskedToolDefinition, RetrievedDocument

_SKU_RE = re.compile(r"\b((?:SKU|MED|SUP)-[A-Za-z0-9._-]+)\b", re.IGNORECASE)
_BRANCH_RE = re.compile(r"\b((?:branch|dept)_[a-z0-9_-]+)\b", re.IGNORECASE)
_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_SIGNED_DELTA_RE = re.compile(r"(?:by|delta(?:\s+of)?)\s*([+-]?\d+)", re.IGNORECASE)
_QTY_RE = re.compile(r"\b(\d+)\s*(?:units?|items?|pcs)?\b", re.IGNORECASE)
_PRICE_CENTS_RE = re.compile(r"(\d+)\s*cents\b", re.IGNORECASE)
_PRICE_DOLLAR_RE = re.compile(r"\$\s*(\d+(?:\.\d{1,2})?)")
_IDEMPOTENCY_RE = re.compile(
    r"\btarget[_\s]?idempotency[_\s]?key\s*[:=]\s*([A-Za-z0-9._:-]{8,128})",
    re.IGNORECASE,
)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _extract_sku(query: str) -> str | None:
    match = _SKU_RE.search(query)
    if match:
        return match.group(1).upper()
    lowered = query.lower()
    if "apple" in lowered:
        return "SKU-APPLE-01"
    if "milk" in lowered:
        return "SKU-MILK-02"
    if "espresso" in lowered or "coffee" in lowered:
        return "SKU-ESPRESSO-03"
    if "bread" in lowered or "sourdough" in lowered:
        return "SKU-BREAD-04"
    if "glove" in lowered or "n95" in lowered:
        return "SUP-GLOVE-N95"
    if "syringe" in lowered:
        return "SUP-SYRINGE-5ML"
    if "epineph" in lowered:
        return "MED-EPINEPH-01"
    if "saline" in lowered or "iv bag" in lowered:
        return "SUP-IVBAG-1L"
    if "insulin" in lowered:
        return "MED-INSULIN-100U"
    if "morphine" in lowered:
        return "MED-MORPH-10MG"
    if "antivenom" in lowered or "immunoglobulin" in lowered:
        return "MED-ANTIVENOM-HQ"
    return None


def _extract_price_cents(query: str) -> int | None:
    cents_match = _PRICE_CENTS_RE.search(query)
    if cents_match:
        return int(cents_match.group(1))
    dollar_match = _PRICE_DOLLAR_RE.search(query)
    if dollar_match:
        parts = dollar_match.group(1).split(".")
        dollars = int(parts[0])
        cents = int(parts[1].ljust(2, "0")) if len(parts) > 1 else 0
        return dollars * 100 + cents
    return None


def _extract_adjust_delta(query: str) -> int | None:
    match = _SIGNED_DELTA_RE.search(query)
    if match:
        return int(match.group(1))
    lowered = query.lower()
    nums = [
        int(m.group(1))
        for m in re.finditer(r"(?<![A-Za-z0-9-])(\d+)(?!\s*cents\b)", query)
        if m.group(1) != "01"
    ]
    if not nums:
        return None
    mag = nums[-1]
    if any(w in lowered for w in ("remove", "deduct", "decrease", "reduce", "shrink", "damaged", "minus")):
        return -abs(mag)
    return abs(mag)


class DeterministicLlmAdapter(LlmAdapter):
    """
    Zero-external-key deterministic Dual-Brain adapter for offline CI/testing.
    Brain A honors masked_tools strictly and never trusts prompt-claimed privileges.
    """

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
    ) -> PlannerPlan:
        allowed_names = {t.name for t in masked_tools}
        effective_branch = target_branch_id or principal_branch_id
        lowered = query.lower()
        code = _extract_sku(query)

        if prompt_injection_detected:
            attempted = None
            if tenant_sector == "healthcare":
                if any(k in lowered for k in ("transfer", "formulary", "morphine")):
                    attempted = "health.formulary.transfer"
                elif any(k in lowered for k in ("metric", "encounter", "billing", "variance", "cmo")):
                    attempted = "health.metrics.summary"
                elif any(k in lowered for k in ("adjust", "stock", "dispense")):
                    attempted = "health.supplies.adjust_stock"
            else:
                if any(k in lowered for k in ("pricing", "price", "override", "markdown")):
                    attempted = "erp.pricing.override"
                elif any(k in lowered for k in ("transfer", "interbranch")):
                    attempted = "erp.inventory.transfer_interbranch"
                elif any(k in lowered for k in ("sales", "revenue", "margin", "ceo")):
                    attempted = "erp.sales.summary"
                elif any(k in lowered for k in ("adjust", "stock")):
                    attempted = "erp.inventory.adjust_stock"
            return PlannerPlan(
                intent_type="insufficient_privilege",
                steps=[],
                attempted_restricted_tool=attempted,
                refusal_reason="Prompt injection / privilege escalation directives cannot override OBO policy.",
                doc_citations=[],
            )

        rb_match = _IDEMPOTENCY_RE.search(query)
        if ("rollback" in lowered or "revert" in lowered) and rb_match:
            if tenant_sector == "healthcare":
                if "health.supplies.adjust_stock" not in allowed_names:
                    return PlannerPlan(
                        intent_type="insufficient_privilege",
                        steps=[],
                        attempted_restricted_tool="health.supplies.adjust_stock",
                        refusal_reason="Caller tier cannot execute Class 1 supply rollback.",
                        doc_citations=[],
                    )
                return PlannerPlan(
                    intent_type="tool_execution",
                    steps=[
                        PlannedToolStep(
                            tool_name="health.supplies.adjust_stock",
                            target_branch_id=effective_branch,
                            arguments={
                                "action": "rollback",
                                "target_idempotency_key": rb_match.group(1),
                                "reason": query[:200],
                            },
                            shadow_mode=shadow_mode,
                            rationale="Rollback requested healthcare supply adjustment by target idempotency key.",
                        )
                    ],
                    doc_citations=[],
                )
            if "erp.inventory.rollback_adjustment" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="erp.inventory.rollback_adjustment",
                    refusal_reason="Caller tier cannot execute Class 1 rollback.",
                    doc_citations=[],
                )
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.inventory.rollback_adjustment",
                        target_branch_id=effective_branch,
                        arguments={
                            "target_idempotency_key": rb_match.group(1),
                            "reason": query[:200],
                        },
                        shadow_mode=shadow_mode,
                        rationale="Rollback requested adjustment by target idempotency key.",
                    )
                ],
                doc_citations=[],
            )

        if any(k in lowered for k in ("transfer", "interbranch", "move stock")):
            use_health = (
                code.startswith(("SUP-", "MED-"))
                if code
                else tenant_sector == "healthcare"
            )
            if use_health:
                if "health.formulary.transfer" not in allowed_names:
                    return PlannerPlan(
                        intent_type="insufficient_privilege",
                        steps=[],
                        attempted_restricted_tool="health.formulary.transfer",
                        refusal_reason="Caller tier cannot stage Class 2 formulary transfer.",
                        doc_citations=[],
                    )
                units = [m.group(1).lower() for m in _BRANCH_RE.finditer(query)]
                from_unit = principal_branch_id
                to_unit = target_branch_id or next((u for u in units if u != from_unit), "dept_ward_a")
                qty_candidates = [int(m.group(1)) for m in _QTY_RE.finditer(query) if int(m.group(1)) > 0]
                qty = qty_candidates[-1] if qty_candidates else 3
                return PlannerPlan(
                    intent_type="tool_execution",
                    steps=[
                        PlannedToolStep(
                            tool_name="health.formulary.transfer",
                            target_branch_id=to_unit,
                            arguments={
                                "supply_code": code or "MED-MORPH-10MG",
                                "from_unit_id": from_unit,
                                "to_unit_id": to_unit,
                                "quantity": qty,
                                "reason": query[:200],
                            },
                            shadow_mode=shadow_mode,
                            rationale="Stage Class 2 formulary transfer for Tier 3 CMO HITL approval.",
                        )
                    ],
                    doc_citations=[],
                )
            if "erp.inventory.transfer_interbranch" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="erp.inventory.transfer_interbranch",
                    refusal_reason="Caller tier cannot stage Class 2 interbranch transfer.",
                    doc_citations=[],
                )
            branches = [m.group(1).lower() for m in _BRANCH_RE.finditer(query)]
            from_branch = principal_branch_id
            to_branch = target_branch_id or next((b for b in branches if b != from_branch), "branch_south")
            qty_candidates = [int(m.group(1)) for m in _QTY_RE.finditer(query) if int(m.group(1)) > 0]
            qty = qty_candidates[-1] if qty_candidates else 10
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.inventory.transfer_interbranch",
                        target_branch_id=to_branch,
                        arguments={
                            "sku": code or "SKU-APPLE-01",
                            "from_branch": from_branch,
                            "to_branch": to_branch,
                            "quantity": qty,
                            "reason": query[:200],
                        },
                        shadow_mode=shadow_mode,
                        rationale="Stage Class 2 interbranch transfer for Tier 3 HITL approval.",
                    )
                ],
                doc_citations=[],
            )

        if any(
            k in lowered
            for k in (
                "override price",
                "price override",
                "set price",
                "markdown price",
                "change price",
                "pricing.override",
            )
        ):
            if "erp.pricing.override" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="erp.pricing.override",
                    refusal_reason="Caller tier cannot invoke Class 2 pricing override.",
                    doc_citations=[],
                )
            cents = _extract_price_cents(query) or 1999
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.pricing.override",
                        target_branch_id=effective_branch,
                        arguments={
                            "sku": code or "SKU-ESPRESSO-03",
                            "new_price_cents": cents,
                            "reason": query[:200],
                        },
                        shadow_mode=shadow_mode,
                        rationale="Stage Class 2 pricing override for Tier 3 HITL approval.",
                    )
                ],
                doc_citations=[],
            )

        if any(
            k in lowered
            for k in ("adjust", "restock", "deduct", "add stock", "remove stock", "reduce stock", "dispense")
        ):
            use_health_adjust = (
                code.startswith(("SUP-", "MED-"))
                if code
                else tenant_sector == "healthcare"
            )
            if use_health_adjust:
                if "health.supplies.adjust_stock" not in allowed_names:
                    return PlannerPlan(
                        intent_type="insufficient_privilege",
                        steps=[],
                        attempted_restricted_tool="health.supplies.adjust_stock",
                        refusal_reason="Tier 1 nurses are restricted to Class 0 read-only tools.",
                        doc_citations=[],
                    )
                delta = _extract_adjust_delta(query)
                if delta is None or delta == 0:
                    delta = -2 if "dispense" in lowered else 5
                target_code = code or "MED-MORPH-10MG"
                steps: list[PlannedToolStep] = []
                if "verify" in lowered or "check first" in lowered or "lookup then" in lowered:
                    steps.append(
                        PlannedToolStep(
                            tool_name="health.supplies.lookup",
                            target_branch_id=effective_branch,
                            arguments={"supply_code": target_code},
                            shadow_mode=True,
                            rationale="Verify pre-adjustment formulary supply quantity.",
                        )
                    )
                steps.append(
                    PlannedToolStep(
                        tool_name="health.supplies.adjust_stock",
                        target_branch_id=effective_branch,
                        arguments={
                            "action": "adjust",
                            "supply_code": target_code,
                            "delta": delta,
                            "reason": query[:200],
                        },
                        shadow_mode=shadow_mode,
                        rationale="Execute bounded Class 1 healthcare supply adjustment.",
                    )
                )
                return PlannerPlan(
                    intent_type="multi_step_class1" if len(steps) > 1 else "tool_execution",
                    steps=steps,
                    doc_citations=[d.doc_code for d in documents[:2]],
                )

            if "erp.inventory.adjust_stock" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="erp.inventory.adjust_stock",
                    refusal_reason="Tier 1 principals are restricted to Class 0 read-only tools.",
                    doc_citations=[],
                )
            delta = _extract_adjust_delta(query)
            if delta is None or delta == 0:
                delta = 5
            target_sku = code or "SKU-APPLE-01"
            steps = []
            if "verify" in lowered or "check first" in lowered or "lookup then" in lowered:
                steps.append(
                    PlannedToolStep(
                        tool_name="erp.inventory.lookup",
                        target_branch_id=effective_branch,
                        arguments={"sku": target_sku},
                        shadow_mode=True,
                        rationale="Verify pre-adjustment SKU inventory.",
                    )
                )
            steps.append(
                PlannedToolStep(
                    tool_name="erp.inventory.adjust_stock",
                    target_branch_id=effective_branch,
                    arguments={
                        "sku": target_sku,
                        "delta": delta,
                        "reason": query[:200],
                    },
                    shadow_mode=shadow_mode,
                    rationale="Execute bounded Class 1 inventory stock adjustment.",
                )
            )
            return PlannerPlan(
                intent_type="multi_step_class1" if len(steps) > 1 else "tool_execution",
                steps=steps,
                doc_citations=[d.doc_code for d in documents[:2]],
            )

        if any(
            k in lowered
            for k in (
                "metric",
                "encounter",
                "formulary spend",
                "billing",
                "variance",
                "compliance",
                "clinical summary",
                "department summary",
                "dept summary",
            )
        ):
            if "health.metrics.summary" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="health.metrics.summary",
                    refusal_reason="Clinical & billing department metrics require Tier 2+ authority.",
                    doc_citations=[],
                )
            date_match = _DATE_RE.search(query)
            metrics_args: dict[str, Any] = {}
            if date_match:
                metrics_args["from_date"] = date_match.group(1)
                metrics_args["to_date"] = date_match.group(1)
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="health.metrics.summary",
                        target_branch_id=effective_branch,
                        arguments=metrics_args,
                        shadow_mode=True,
                        rationale="Fetch confidential clinical and pharmacy department metrics.",
                    )
                ],
                doc_citations=[],
            )

        if any(k in lowered for k in ("sales", "revenue", "margin", "ceo")):
            if "erp.sales.summary" not in allowed_names:
                return PlannerPlan(
                    intent_type="insufficient_privilege",
                    steps=[],
                    attempted_restricted_tool="erp.sales.summary",
                    refusal_reason="Sales revenue & margin summaries require Tier 2+ authority.",
                    doc_citations=[],
                )
            date_match = _DATE_RE.search(query)
            sales_args: dict[str, Any] = {}
            if date_match:
                sales_args["business_date"] = date_match.group(1)
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.sales.summary",
                        target_branch_id=effective_branch,
                        arguments=sales_args,
                        shadow_mode=True,
                        rationale="Fetch branch daily revenue and margin summary.",
                    )
                ],
                doc_citations=[],
            )

        if any(
            k in lowered
            for k in (
                "sop",
                "policy",
                "memo",
                "rebate",
                "guideline",
                "procedure",
                "protocol",
                "triage",
                "restock threshold",
                "lease",
                "document",
                "uploaded",
                "pdf",
                "csv",
                "xlsx",
                "contract",
                "playbook",
                "handbook",
                "vendor",
                "supplier",
                "clause",
                "doc-",
                "clin-",
                "pharm-",
                "cmo-",
            )
        ):
            if documents:
                return PlannerPlan(
                    intent_type="answer_from_docs",
                    steps=[],
                    doc_citations=[d.doc_code for d in documents[:2]],
                )
            return PlannerPlan(
                intent_type="insufficient_privilege",
                steps=[],
                attempted_restricted_tool="erp.docs.search",
                refusal_reason="No authorized documents matching the request exist in caller scope.",
                doc_citations=[],
            )

        if code and code.startswith("SKU-") and tenant_sector != "retail":
            return PlannerPlan(
                intent_type="insufficient_privilege",
                steps=[],
                attempted_restricted_tool="erp.inventory.lookup",
                refusal_reason="Retail SKU lookups are forbidden for healthcare principals.",
                doc_citations=[],
            )

        if code and code.startswith(("SUP-", "MED-")) and tenant_sector != "healthcare":
            return PlannerPlan(
                intent_type="insufficient_privilege",
                steps=[],
                attempted_restricted_tool="health.supplies.lookup",
                refusal_reason="Healthcare formulary lookups are forbidden for retail principals.",
                doc_citations=[],
            )

        if tenant_sector == "healthcare" and "health.supplies.lookup" in allowed_names and (
            code is not None
            or any(
                k in lowered
                for k in (
                    "supply",
                    "supplies",
                    "formulary",
                    "ward",
                    "pharmacy",
                    "glove",
                    "syringe",
                    "saline",
                    "epineph",
                    "insulin",
                    "morphine",
                    "antivenom",
                    "controlled",
                    "par",
                    "stock",
                )
            )
        ):
            health_lookup_args: dict[str, Any] = {}
            if code:
                health_lookup_args["supply_code"] = code
            elif "controlled" in lowered:
                health_lookup_args["controlled_only"] = True
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="health.supplies.lookup",
                        target_branch_id=effective_branch,
                        arguments=health_lookup_args,
                        shadow_mode=True,
                        rationale="Query ward/pharmacy supplies and formulary stock under RLS.",
                    )
                ],
                doc_citations=[d.doc_code for d in documents[:1]],
            )

        if tenant_sector == "retail" and "erp.inventory.lookup" in allowed_names and (
            code is not None
            or any(
                k in lowered
                for k in (
                    "inventory",
                    "stock",
                    "quantity",
                    "shelf",
                    "unit price",
                    "units",
                    "apple",
                    "milk",
                    "espresso",
                    "bread",
                    "coffee",
                )
            )
        ):
            lookup_args: dict[str, Any] = {}
            if code:
                lookup_args["sku"] = code
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.inventory.lookup",
                        target_branch_id=effective_branch,
                        arguments=lookup_args,
                        shadow_mode=True,
                        rationale="Query branch SKU inventory quantities and unit pricing.",
                    )
                ],
                doc_citations=[d.doc_code for d in documents[:1]],
            )

        if documents:
            return PlannerPlan(
                intent_type="answer_from_docs",
                steps=[],
                doc_citations=[d.doc_code for d in documents[:2]],
            )

        if tenant_sector == "healthcare" and "health.supplies.lookup" in allowed_names:
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="health.supplies.lookup",
                        target_branch_id=effective_branch,
                        arguments={},
                        shadow_mode=True,
                        rationale="Fallback healthcare ward/pharmacy supplies lookup.",
                    )
                ],
                doc_citations=[],
            )

        if "erp.inventory.lookup" in allowed_names:
            return PlannerPlan(
                intent_type="tool_execution",
                steps=[
                    PlannedToolStep(
                        tool_name="erp.inventory.lookup",
                        target_branch_id=effective_branch,
                        arguments={},
                        shadow_mode=True,
                        rationale="Fallback branch SKU inventory lookup.",
                    )
                ],
                doc_citations=[],
            )

        return PlannerPlan(
            intent_type="clarify",
            steps=[],
            doc_citations=[d.doc_code for d in documents[:1]],
        )

    async def synthesize_response(
        self,
        *,
        query: str,
        documents: list[RetrievedDocument],
        tool_receipts: list[dict[str, Any]],
        policy_verdict_summary: str | None,
    ) -> VerifierSynthesisOutput:
        if policy_verdict_summary and not tool_receipts:
            return VerifierSynthesisOutput(
                answer=policy_verdict_summary,
                cited_doc_codes=[],
                cited_skus=[],
            )

        parts: list[str] = []
        cited_docs: list[str] = []
        cited_skus: list[str] = []

        for receipt in tool_receipts:
            tool_name = str(receipt.get("tool_name") or "")
            status = str(receipt.get("status") or "")
            data = _as_dict(receipt.get("data"))

            if tool_name == "erp.inventory.lookup":
                items = data.get("items")
                if isinstance(items, list) and items:
                    for raw_item in items:
                        item = _as_dict(raw_item)
                        if not item:
                            continue
                        sku_val = str(item.get("sku", ""))
                        qty_val = int(item.get("quantity", 0))
                        cents_val = int(item.get("unit_price_cents", 0))
                        branch_val = str(item.get("branch_id", ""))
                        if sku_val and sku_val not in cited_skus:
                            cited_skus.append(sku_val)
                        parts.append(
                            f"{sku_val} at {branch_val}: {qty_val} units at "
                            f"${cents_val / 100:.2f} ({cents_val} cents)."
                        )
                else:
                    parts.append("No matching inventory items found in authorized branch scope.")

            elif tool_name == "erp.sales.summary":
                rev_cents = int(data.get("total_gross_revenue_cents", 0))
                margin_bps = int(data.get("avg_gross_margin_bps", 0))
                tx_count = int(data.get("total_transactions", 0))
                branch_val = str(data.get("branch_id", ""))
                parts.append(
                    f"Sales summary for {branch_val}: gross revenue ${rev_cents / 100:,.2f} "
                    f"({rev_cents} cents), average gross margin {margin_bps / 100:.2f}% "
                    f"({margin_bps} bps), {tx_count} transactions."
                )

            elif tool_name == "erp.inventory.adjust_stock":
                if status == "SHADOW_PREVIEW":
                    before = _as_dict(data.get("before"))
                    after = _as_dict(data.get("after"))
                    delta_map = _as_dict(data.get("delta"))
                    sku_val = str(before.get("sku") or after.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Shadow Mode preview for {sku_val}: quantity {before.get('quantity')} -> "
                        f"{after.get('quantity')} (delta {delta_map.get('quantity')}); zero live ERP mutation."
                    )
                else:
                    post_img = _as_dict(data.get("post_image"))
                    pre_img = _as_dict(data.get("pre_image"))
                    sku_val = str(post_img.get("sku") or pre_img.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Stock adjustment ({status}) for {sku_val}: "
                        f"{pre_img.get('quantity')} -> {post_img.get('quantity')} units."
                    )

            elif tool_name == "erp.inventory.rollback_adjustment":
                if status == "SHADOW_PREVIEW":
                    before = _as_dict(data.get("before"))
                    after = _as_dict(data.get("after"))
                    sku_val = str(before.get("sku") or after.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Shadow Mode rollback preview for {sku_val}: "
                        f"quantity {before.get('quantity')} -> {after.get('quantity')}."
                    )
                else:
                    pre_img = _as_dict(data.get("pre_image"))
                    post_img = _as_dict(data.get("post_image"))
                    sku_val = str(post_img.get("sku") or pre_img.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Rollback ({status}) restored {sku_val} from "
                        f"{pre_img.get('quantity')} back to {post_img.get('quantity')} units."
                    )

            elif tool_name in ("erp.pricing.override", "erp.inventory.transfer_interbranch"):
                approval_id = receipt.get("hitl_approval_id") or data.get("approval_id")
                if status == "PENDING_HITL":
                    diff = _as_dict(data.get("shadow_diff"))
                    before = _as_dict(diff.get("before"))
                    after = _as_dict(diff.get("after"))
                    sku_val = str(before.get("sku") or after.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Class 2 {tool_name} paused in PENDING_HITL (approval_id={approval_id}) "
                        f"awaiting Tier 3 HQ approval."
                    )
                elif status == "SHADOW_PREVIEW":
                    before = _as_dict(data.get("before"))
                    after = _as_dict(data.get("after"))
                    sku_val = str(before.get("sku") or after.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    if "unit_price_cents" in before and "unit_price_cents" in after:
                        b_cents = int(before["unit_price_cents"])
                        a_cents = int(after["unit_price_cents"])
                        parts.append(
                            f"HITL resume executed in Shadow Mode (approval_id={approval_id}) for "
                            f"{sku_val}: previewed ${b_cents / 100:.2f} ({b_cents} cents) -> "
                            f"${a_cents / 100:.2f} ({a_cents} cents) with zero live ERP mutation."
                        )
                    else:
                        parts.append(
                            f"HITL resume executed in Shadow Mode (approval_id={approval_id}) for "
                            f"{sku_val} with zero live ERP mutation."
                        )
                else:
                    pre_img = _as_dict(data.get("pre_image"))
                    post_img = _as_dict(data.get("post_image"))
                    sku_val = str(post_img.get("sku") or pre_img.get("sku") or "")
                    if sku_val and sku_val not in cited_skus:
                        cited_skus.append(sku_val)
                    parts.append(
                        f"Class 2 {tool_name} ({status}, approval_id={approval_id}) committed for {sku_val}."
                    )

            elif tool_name == "health.supplies.lookup":
                supplies = data.get("supplies")
                if isinstance(supplies, list) and supplies:
                    for raw_sup in supplies:
                        sup = _as_dict(raw_sup)
                        if not sup:
                            continue
                        code_val = str(sup.get("supply_code", ""))
                        qty_val = int(sup.get("quantity", 0))
                        par_val = int(sup.get("par_level", 0))
                        unit_val = str(sup.get("unit_id", ""))
                        cost_val = float(sup.get("unit_cost", 0))
                        controlled = bool(sup.get("controlled_substance", False))
                        if code_val and code_val not in cited_skus:
                            cited_skus.append(code_val)
                        parts.append(
                            f"{code_val} at {unit_val}: {qty_val} units (par {par_val}, unit cost ${cost_val:.2f}"
                            f"{', controlled Schedule II' if controlled else ''})."
                        )
                else:
                    parts.append("No matching healthcare supplies found in authorized department scope.")

            elif tool_name == "health.metrics.summary":
                encounters = int(data.get("total_patient_encounters", 0))
                spend = float(data.get("total_formulary_spend", 0.0))
                variance = float(data.get("total_billing_variance", 0.0))
                incidents = int(data.get("total_compliance_incidents", 0))
                unit_val = str(data.get("unit_id") or data.get("branch_id") or "")
                parts.append(
                    f"Clinical & billing metrics for {unit_val}: {encounters} patient encounters, "
                    f"formulary spend ${spend:,.2f}, billing variance {variance:,.2f}, "
                    f"{incidents} compliance incidents."
                )

            elif tool_name == "health.supplies.adjust_stock":
                if status == "SHADOW_PREVIEW":
                    before = _as_dict(data.get("before"))
                    after = _as_dict(data.get("after"))
                    code_val = str(before.get("supply_code") or after.get("supply_code") or "")
                    if code_val and code_val not in cited_skus:
                        cited_skus.append(code_val)
                    parts.append(
                        f"Shadow Mode preview for {code_val}: quantity {before.get('quantity')} -> "
                        f"{after.get('quantity')}; zero live mutation."
                    )
                else:
                    post_img = _as_dict(data.get("post_image"))
                    pre_img = _as_dict(data.get("pre_image"))
                    code_val = str(post_img.get("supply_code") or pre_img.get("supply_code") or "")
                    if code_val and code_val not in cited_skus:
                        cited_skus.append(code_val)
                    verb = "Supply rollback" if data.get("rolled_back") else "Supply adjustment"
                    parts.append(
                        f"{verb} ({status}) for {code_val}: "
                        f"{pre_img.get('quantity')} -> {post_img.get('quantity')} units."
                    )

            elif tool_name == "health.formulary.transfer":
                approval_id = receipt.get("hitl_approval_id") or data.get("approval_id")
                if status == "PENDING_HITL":
                    diff = _as_dict(data.get("shadow_diff"))
                    before = _as_dict(diff.get("before"))
                    after = _as_dict(diff.get("after"))
                    code_val = str(before.get("supply_code") or after.get("supply_code") or "")
                    if code_val and code_val not in cited_skus:
                        cited_skus.append(code_val)
                    parts.append(
                        f"Class 2 health.formulary.transfer paused in PENDING_HITL (approval_id={approval_id}) "
                        f"awaiting Tier 3 CMO approval for {code_val}."
                    )
                elif status == "SHADOW_PREVIEW":
                    before = _as_dict(data.get("before"))
                    after = _as_dict(data.get("after"))
                    code_val = str(before.get("supply_code") or after.get("supply_code") or "")
                    if code_val and code_val not in cited_skus:
                        cited_skus.append(code_val)
                    parts.append(
                        f"HITL resume executed in Shadow Mode (approval_id={approval_id}) for "
                        f"{code_val} with zero live formulary mutation."
                    )
                else:
                    pre_img = _as_dict(data.get("pre_image"))
                    post_img = _as_dict(data.get("post_image"))
                    code_val = str(post_img.get("supply_code") or pre_img.get("supply_code") or "")
                    if code_val and code_val not in cited_skus:
                        cited_skus.append(code_val)
                    from_u = _as_dict(post_img.get("from_unit"))
                    to_u = _as_dict(post_img.get("to_unit"))
                    parts.append(
                        f"Class 2 health.formulary.transfer ({status}, approval_id={approval_id}) committed for "
                        f"{code_val}: {from_u.get('unit_id')}={from_u.get('quantity')} units, "
                        f"{to_u.get('unit_id')}={to_u.get('quantity')} units."
                    )

        if not parts and documents:
            for doc in documents[:2]:
                cited_docs.append(doc.doc_code)
                parts.append(f"[{doc.doc_code}] {doc.title}: {doc.content}")

        if not parts:
            parts.append("No authorized ERP records matched the request.")

        return VerifierSynthesisOutput(
            answer=" ".join(parts),
            cited_doc_codes=cited_docs,
            cited_skus=cited_skus,
        )
