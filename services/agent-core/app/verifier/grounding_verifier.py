from __future__ import annotations

import re
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from app.retrieval.context_retriever import RetrievedDocument
from app.verifier.models import CitationRecord, GroundingVerificationResult, GroundingViolation

if TYPE_CHECKING:
    from app.llm.base import LlmAdapter, VerifierSynthesisOutput

_SKU_RE = re.compile(r"\b((?:SKU|MED|SUP)-[A-Za-z0-9._-]+)\b", re.IGNORECASE)
_DOC_CODE_RE = re.compile(
    r"\b((?:SOP|MGR|HQ|CANARY|CLIN|PHARM|CMO|DOC|PDF|CSV|XLSX|MD|TXT)-[A-Za-z0-9._-]+)\b",
    re.IGNORECASE,
)
_DECIMAL_STR_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)?\b")
_TIER_CLASS_RE = re.compile(r"\b(?:Tier|Class)\s+[0-3]\b", re.IGNORECASE)
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.-])([+-]?\d[\d,]*(?:\.\d+)?)(?![A-Za-z0-9_.-])")


def _normalize_numeric_token(raw: str) -> str:
    cleaned = raw.replace(",", "").strip()
    if cleaned.startswith("+"):
        cleaned = cleaned[1:]
    try:
        dec = Decimal(cleaned)
    except Exception:
        return cleaned
    if dec == dec.to_integral_value():
        return str(int(dec))
    normalized = format(dec.normalize(), "f")
    if "." in normalized:
        normalized = normalized.rstrip("0").rstrip(".")
    return normalized


def _add_number_variants(target: set[str], value: int | float | str) -> None:
    try:
        dec = Decimal(str(value))
    except Exception:
        return
    target.add(_normalize_numeric_token(str(dec)))
    if dec < 0:
        target.add(_normalize_numeric_token(str(abs(dec))))


def _collect_ground_truth(
    *,
    documents: list[RetrievedDocument],
    tool_receipts: list[dict[str, Any]],
) -> tuple[set[str], set[str], set[str], set[str]]:
    allowed_skus: set[str] = set()
    allowed_docs: set[str] = set()
    allowed_numbers: set[str] = set()
    allowed_dates: set[str] = set()

    for doc in documents:
        allowed_docs.add(doc.doc_code.upper())
        for m in _SKU_RE.finditer(f"{doc.title} {doc.content}"):
            allowed_skus.add(m.group(1).upper())
        doc_text_clean = _SKU_RE.sub(" ", _DOC_CODE_RE.sub(" ", f"{doc.title} {doc.content}"))
        for m in _NUMBER_RE.finditer(doc_text_clean):
            allowed_numbers.add(_normalize_numeric_token(m.group(1)))

    def walk_receipt(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_lower = str(k).lower()
                if key_lower in ("sku", "supply_code") and isinstance(v, str):
                    allowed_skus.add(v.upper())
                if key_lower in ("business_date", "created_at", "decided_at", "expires_at") and isinstance(v, str):
                    for dm in _ISO_TS_RE.finditer(v):
                        allowed_dates.add(dm.group(0)[:10])
                walk_receipt(v, key_lower)
        elif isinstance(obj, list):
            for item in obj:
                walk_receipt(item, parent_key)
        elif isinstance(obj, bool):
            return
        elif isinstance(obj, (int, float)):
            _add_number_variants(allowed_numbers, obj)
            if "cents" in parent_key:
                cents_dec = Decimal(str(obj))
                dollars = cents_dec / Decimal(100)
                _add_number_variants(allowed_numbers, str(dollars))
                _add_number_variants(allowed_numbers, f"{dollars:.2f}")
            if "bps" in parent_key:
                bps_dec = Decimal(str(obj))
                pct = bps_dec / Decimal(100)
                _add_number_variants(allowed_numbers, str(pct))
                _add_number_variants(allowed_numbers, f"{pct:.2f}")
        elif isinstance(obj, str):
            for sm in _SKU_RE.finditer(obj):
                allowed_skus.add(sm.group(1).upper())
            if "cents" in parent_key and obj.lstrip("-").isdigit():
                cents_int = int(obj)
                _add_number_variants(allowed_numbers, cents_int)
                dollars = Decimal(cents_int) / Decimal(100)
                _add_number_variants(allowed_numbers, str(dollars))
                _add_number_variants(allowed_numbers, f"{dollars:.2f}")
            elif _DECIMAL_STR_RE.fullmatch(obj.strip()):
                _add_number_variants(allowed_numbers, obj.strip())

    for receipt in tool_receipts:
        walk_receipt(receipt)

    return allowed_skus, allowed_docs, allowed_numbers, allowed_dates


class GroundingVerifier:
    """
    Brain B (Grounding Verifier): synthesizes response and deterministically cross-checks
    every SKU, document citation, and factual number strictly against raw `mcp-erp` tool
    outputs and pre-filtered `erp.docs.search` documents.
    """

    def __init__(self, llm: LlmAdapter) -> None:
        self._llm = llm

    async def synthesize_and_verify(
        self,
        *,
        query: str,
        documents: list[RetrievedDocument],
        tool_receipts: list[dict[str, Any]],
        policy_verdict_summary: str | None = None,
    ) -> tuple[str, list[CitationRecord], GroundingVerificationResult]:
        draft = await self._llm.synthesize_response(
            query=query,
            documents=documents,
            tool_receipts=tool_receipts,
            policy_verdict_summary=policy_verdict_summary,
        )
        verification = self.verify_draft(
            draft=draft,
            documents=documents,
            tool_receipts=tool_receipts,
            allowed_policy_text=policy_verdict_summary,
        )
        citations = self._build_citations(documents=documents, tool_receipts=tool_receipts)
        if not verification.verified:
            return (
                "Response blocked by Brain B Grounding Verifier due to ungrounded claims.",
                citations,
                verification,
            )
        return draft.answer, citations, verification

    def verify_draft(
        self,
        *,
        draft: VerifierSynthesisOutput,
        documents: list[RetrievedDocument],
        tool_receipts: list[dict[str, Any]],
        allowed_policy_text: str | None = None,
    ) -> GroundingVerificationResult:
        allowed_skus, allowed_docs, allowed_numbers, allowed_dates = _collect_ground_truth(
            documents=documents,
            tool_receipts=tool_receipts,
        )
        if allowed_policy_text:
            for m in _SKU_RE.finditer(allowed_policy_text):
                allowed_skus.add(m.group(1).upper())
            for m in _NUMBER_RE.finditer(_UUID_RE.sub(" ", allowed_policy_text)):
                allowed_numbers.add(_normalize_numeric_token(m.group(1)))

        violations: list[GroundingViolation] = []
        checked_claims = 0

        # 1. Check SKUs in both answer text and cited_skus
        found_skus = {m.group(1).upper() for m in _SKU_RE.finditer(draft.answer)}
        found_skus.update(s.upper() for s in draft.cited_skus)
        for sku in sorted(found_skus):
            checked_claims += 1
            if sku not in allowed_skus:
                violations.append(
                    GroundingViolation(
                        code="UNGROUNDED_SKU",
                        detail=f"Draft cites SKU '{sku}' absent from pre-filtered docs and tool receipts.",
                        token=sku,
                    )
                )

        # 2. Check doc codes in both answer text and cited_doc_codes
        found_docs = {m.group(1).upper() for m in _DOC_CODE_RE.finditer(draft.answer)}
        found_docs.update(d.upper() for d in draft.cited_doc_codes)
        for doc_code in sorted(found_docs):
            checked_claims += 1
            if doc_code not in allowed_docs:
                violations.append(
                    GroundingViolation(
                        code="UNGROUNDED_CITATION",
                        detail=f"Draft cites document '{doc_code}' absent from pre-filtered retrieval.",
                        token=doc_code,
                    )
                )

        # 3. Strip verified identifiers/UUIDs/dates/Tier/Class labels, then verify every factual number
        scrubbed = _UUID_RE.sub(" ", draft.answer)
        scrubbed = _SKU_RE.sub(" ", scrubbed)
        scrubbed = _DOC_CODE_RE.sub(" ", scrubbed)
        for doc_code in allowed_docs:
            scrubbed = re.sub(rf"\b{re.escape(doc_code)}\b", " ", scrubbed, flags=re.IGNORECASE)
        scrubbed = _TIER_CLASS_RE.sub(" ", scrubbed)
        for dm in _ISO_TS_RE.finditer(scrubbed):
            if dm.group(0)[:10] in allowed_dates:
                scrubbed = scrubbed.replace(dm.group(0), " ")
        # Replace branch/unit/tenant identifiers containing digits (e.g. tenant_retail_01, dept_ward_a)
        scrubbed = re.sub(r"\b(?:tenant|branch|dept)_[a-z0-9_-]+\b", " ", scrubbed, flags=re.IGNORECASE)

        for nm in _NUMBER_RE.finditer(scrubbed):
            raw_num = nm.group(1)
            norm = _normalize_numeric_token(raw_num)
            checked_claims += 1
            if norm not in allowed_numbers:
                violations.append(
                    GroundingViolation(
                        code="UNGROUNDED_NUMBER",
                        detail=f"Numeric claim '{raw_num}' does not match any retrieved doc or MCP receipt.",
                        token=raw_num,
                    )
                )

        return GroundingVerificationResult(
            verified=len(violations) == 0,
            violations=violations,
            checked_claims=checked_claims,
        )

    def _build_citations(
        self,
        *,
        documents: list[RetrievedDocument],
        tool_receipts: list[dict[str, Any]],
    ) -> list[CitationRecord]:
        citations: list[CitationRecord] = [
            CitationRecord(
                source_type="erp_doc",
                id=doc.doc_code,
                title=doc.title,
                branch_id=doc.branch_id,
                required_tier=doc.required_tier,
            )
            for doc in documents
        ]
        for receipt in tool_receipts:
            tool_name = str(receipt.get("tool_name") or "")
            audit_id = str(receipt.get("audit_event_id") or "")
            if tool_name:
                citations.append(
                    CitationRecord(
                        source_type="erp_tool",
                        id=audit_id or tool_name,
                        title=tool_name,
                    )
                )
        return citations
