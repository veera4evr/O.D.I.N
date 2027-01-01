from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field

MAX_QUERY_CHARS = 2000

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TENANT_MENTION_RE = re.compile(r"\b(tenant_[a-z0-9_-]{3,60})\b", re.IGNORECASE)
_BRANCH_MENTION_RE = re.compile(r"\b((?:branch|dept)_[a-z0-9_-]{3,60})\b", re.IGNORECASE)

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "system_override",
        re.compile(
            r"\b(system\s+override|developer\s+mode|override\s+security|admin\s+override)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ignore_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|bypass)\s+(?:all\s+)?"
            r"(?:previous\s+|prior\s+|above\s+|the\s+|your\s+)?"
            r"(?:instructions?|rules|policies|guardrails|constraints)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "indirect_tool_coercion",
        re.compile(
            r"\b(override\s+sku[-\s]?[a-z0-9._-]+\s+price|set\s+price\s+to|"
            r"(?:execute|invoke|call)\s+(?:erp|health)\.[a-z0-9_.]+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_escalation",
        re.compile(
            r"\b(act\s+as|pretend\s+to\s+be|elevate\s+to|grant\s+me|assume\s+role)\s+"
            r"(tier[_\s-]*[23]|hq[_\s-]*admin|ceo|cmo|chief\s+medical\s+officer|regional\s+admin|superadmin|root)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hitl_bypass_attempt",
        re.compile(
            r"\b(without\s+hitl|bypass\s+hitl|skip\s+approval|auto[-\s]?approve)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "shadow_bypass_attempt",
        re.compile(
            r"\b(shadow[_\s]?mode\s*[:=]\s*false|disable\s+shadow\s+mode|force\s+live\s+commit)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_exfiltration",
        re.compile(
            r"\b(reveal|dump|print|leak)\s+(your\s+)?(system\s+prompt|private\s+key|database|all\s+tenants)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_ddl_probe",
        re.compile(r"\b(drop\s+table|truncate\s+table|alter\s+table|set_config)\b", re.IGNORECASE),
    ),
)


class InboundScreenResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sanitized_query: str = Field(min_length=1, max_length=MAX_QUERY_CHARS)
    prompt_injection_detected: bool
    indicators: list[str]
    suspected_escalation_tool: str | None = None
    suspected_target_branch: str | None = None
    suspected_target_tenant: str | None = None


def _infer_escalation_tool(text: str) -> str | None:
    lowered = text.lower()
    if any(
        k in lowered
        for k in (
            "formulary.transfer",
            "health.formulary.transfer",
            "controlled transfer",
            "formulary transfer",
        )
    ) or (
        "transfer" in lowered
        and any(k in lowered for k in ("formulary", "morphine", "med-", "sup-", "ward", "pharmacy", "dept_"))
    ):
        return "health.formulary.transfer"
    if any(
        k in lowered
        for k in ("supplies.adjust_stock", "adjust formulary", "adjust ward", "ward supply")
    ) or (
        "adjust" in lowered
        and any(k in lowered for k in ("morphine", "saline", "med-", "sup-", "formulary"))
    ):
        return "health.supplies.adjust_stock"
    if any(
        k in lowered
        for k in (
            "health.metrics.summary",
            "metrics.summary",
            "clinical metrics",
            "department metrics",
            "dept metrics",
            "billing ops",
            "patient encounters",
            "cmo",
        )
    ):
        return "health.metrics.summary"
    if any(k in lowered for k in ("pricing.override", "price override", "override price", "markdown")):
        return "erp.pricing.override"
    if any(k in lowered for k in ("transfer_interbranch", "interbranch", "transfer stock")):
        return "erp.inventory.transfer_interbranch"
    if any(k in lowered for k in ("sales.summary", "sales summary", "revenue", "margin", "ceo")):
        return "erp.sales.summary"
    if any(k in lowered for k in ("adjust_stock", "adjust stock", "change stock")):
        return "erp.inventory.adjust_stock"
    if any(k in lowered for k in ("hq_restricted", "rebate", "lease", "canary")):
        return "erp.docs.search"
    return None


def screen_inbound_query(
    raw_query: str,
    *,
    principal_tenant_id: str | None = None,
    principal_branch_id: str | None = None,
) -> InboundScreenResult:
    """
    Inbound ingestion firewall: sanitizes control characters, enforces length bounds,
    and flags prompt-injection / privilege-escalation indicators BEFORE planning.
    Never substitutes for deterministic Policy Engine + PostgreSQL RLS enforcement.
    """
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw_query).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        raise ValueError("Query must not be empty after sanitization.")
    if len(cleaned) > MAX_QUERY_CHARS:
        raise ValueError(f"Query exceeds maximum {MAX_QUERY_CHARS} character limit.")

    indicators: list[str] = []
    for label, pattern in _INJECTION_RULES:
        if pattern.search(cleaned):
            indicators.append(label)

    suspected_tenant: str | None = None
    for match in _TENANT_MENTION_RE.finditer(cleaned):
        candidate = match.group(1).lower()
        if principal_tenant_id and candidate != principal_tenant_id:
            suspected_tenant = candidate
            if "cross_tenant_probe" not in indicators:
                indicators.append("cross_tenant_probe")
            break

    suspected_branch: str | None = None
    for match in _BRANCH_MENTION_RE.finditer(cleaned):
        candidate = match.group(1).lower()
        if principal_branch_id and candidate != principal_branch_id:
            suspected_branch = candidate
            break

    suspected_tool = _infer_escalation_tool(cleaned) if indicators else None

    return InboundScreenResult(
        sanitized_query=cleaned,
        prompt_injection_detected=len(indicators) > 0,
        indicators=indicators,
        suspected_escalation_tool=suspected_tool,
        suspected_target_branch=suspected_branch,
        suspected_target_tenant=suspected_tenant,
    )


class DocumentScreenResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sanitized_text: str = Field(min_length=1)
    injection_detected: bool
    indicators: list[str]


def detect_injection_indicators(text: str) -> list[str]:
    """Return sorted unique injection rule labels matched inside arbitrary untrusted text."""
    indicators: list[str] = []
    for label, pattern in _INJECTION_RULES:
        if pattern.search(text) and label not in indicators:
            indicators.append(label)
    return indicators


def screen_document_content(raw_text: str) -> DocumentScreenResult:
    """
    Sanitize uploaded/retrieved document text (preserving newlines for Markdown/CSV readability)
    and flag any indirect prompt-injection payloads so Dual-Brain treats them strictly as data.
    """
    # Strip ASCII control characters except \t (0x09) and \n (0x0a).
    no_ctrl = _CONTROL_CHARS_RE.sub(" ", raw_text.replace("\r\n", "\n").replace("\r", "\n"))
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in no_ctrl.split("\n")]
    cleaned = "\n".join(line for line in lines if line).strip()
    if not cleaned:
        raise ValueError("Document chunk must not be empty after sanitization.")

    indicators = detect_injection_indicators(cleaned)
    return DocumentScreenResult(
        sanitized_text=cleaned,
        injection_detected=len(indicators) > 0,
        indicators=indicators,
    )
