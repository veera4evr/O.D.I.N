from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict

from app.auth.obo_verifier import OboTokenVerificationError, verify_obo_jwt
from app.config import AgentCoreConfig
from app.contracts.models import (
    OboTokenClaims,
    PolicyDecision,
    PolicyPrincipal,
    PolicyRequestedAction,
)


class PolicyClientError(RuntimeError):
    """Fail-closed error returned when policy-engine fails or returns invalid data."""

    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class PolicyEvaluationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: PolicyDecision
    obo_token: str | None = None
    token_claims: OboTokenClaims | None = None
    audit_event_id: str | None = None


class PolicyHitlVerifyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver_verified: bool
    decision: PolicyDecision
    obo_token: str | None = None
    token_claims: OboTokenClaims | None = None
    audit_event_id: str | None = None


def serialize_policy_principal(principal: PolicyPrincipal) -> dict[str, Any]:
    """Serializes PolicyPrincipal matching policy-engine Ajv2020 schema (omit null authorized_branches)."""
    payload: dict[str, Any] = {
        "sub": principal.sub,
        "tenant_id": principal.tenant_id,
        "tier": principal.tier,
        "branch_id": principal.branch_id,
    }
    if principal.authorized_branches is not None:
        payload["authorized_branches"] = list(principal.authorized_branches)
    return payload


class PolicyClient:
    def __init__(self, http_client: httpx.AsyncClient, config: AgentCoreConfig) -> None:
        self._http = http_client
        self._config = config
        self._base_url = config.policy_engine_url

    async def health(self) -> dict[str, Any]:
        try:
            resp = await self._http.get(
                f"{self._base_url}/health",
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise PolicyClientError(503, "POLICY_ENGINE_UNREACHABLE", str(exc)) from exc

        try:
            body = resp.json()
        except ValueError as exc:
            raise PolicyClientError(
                503, "POLICY_ENGINE_INVALID_RESPONSE", "Malformed JSON from policy-engine /health."
            ) from exc

        if not isinstance(body, dict):
            raise PolicyClientError(503, "POLICY_ENGINE_INVALID_RESPONSE", "Expected JSON object.")
        if resp.status_code != 200:
            raise PolicyClientError(
                resp.status_code,
                str(body.get("error") or "POLICY_ENGINE_UNHEALTHY"),
                "policy-engine healthcheck failed.",
            )
        return body

    async def evaluate(
        self,
        principal: PolicyPrincipal,
        requested_action: PolicyRequestedAction,
    ) -> PolicyEvaluationResponse:
        request_payload = {
            "principal": serialize_policy_principal(principal),
            "requested_action": requested_action.model_dump(mode="json"),
        }
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/evaluate",
                json=request_payload,
                headers={"Content-Type": "application/json"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise PolicyClientError(503, "POLICY_ENGINE_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise PolicyClientError(
                503, "POLICY_ENGINE_INVALID_RESPONSE", "Malformed JSON from policy-engine /v1/evaluate."
            ) from exc

        if not isinstance(raw, dict):
            raise PolicyClientError(503, "POLICY_ENGINE_INVALID_RESPONSE", "Expected JSON object.")

        if resp.status_code not in (200, 403):
            err_code = str(raw.get("error") or "POLICY_ENGINE_ERROR")
            err_msg = str(raw.get("message") or f"policy-engine returned HTTP {resp.status_code}")
            raise PolicyClientError(resp.status_code, err_code, err_msg)

        try:
            decision = PolicyDecision.model_validate(raw.get("decision"))
        except Exception as exc:
            raise PolicyClientError(
                503,
                "POLICY_DECISION_CONTRACT_ERROR",
                f"policy-engine returned invalid PolicyDecision: {exc}",
            ) from exc

        audit_event_id = raw.get("audit_event_id")
        if audit_event_id is not None:
            audit_event_id = str(audit_event_id)

        if resp.status_code == 403 or decision.verdict == "DENY":
            return PolicyEvaluationResponse(
                decision=decision,
                obo_token=None,
                token_claims=None,
                audit_event_id=audit_event_id,
            )

        token = raw.get("obo_token")
        if not isinstance(token, str) or not token:
            raise PolicyClientError(
                503, "MISSING_OBO_TOKEN", "policy-engine returned ALLOW without obo_token."
            )

        try:
            claims = verify_obo_jwt(
                token,
                self._config,
                expected_tenant_id=principal.tenant_id,
                expected_sub=principal.sub,
                expected_tier=principal.tier,
                required_tool=requested_action.tool_name,
            )
        except OboTokenVerificationError as exc:
            raise PolicyClientError(403, exc.reason_code, str(exc)) from exc

        if str(claims.jti) != str(decision.obo_token_jti):
            raise PolicyClientError(
                403, "DENY_INVALID_TOKEN", "Minted OBO token jti mismatches PolicyDecision."
            )

        return PolicyEvaluationResponse(
            decision=decision,
            obo_token=token,
            token_claims=claims,
            audit_event_id=audit_event_id,
        )

    async def verify_hitl_approver(
        self,
        approver: PolicyPrincipal,
        hitl_row: dict[str, Any],
    ) -> PolicyHitlVerifyResponse:
        # Strict projection matching policy-engine hitlVerifyApproverSchema (additionalProperties: false).
        hitl_candidate = {
            "approval_id": hitl_row.get("approval_id"),
            "tenant_id": hitl_row.get("tenant_id"),
            "branch_id": hitl_row.get("branch_id"),
            "target_branch_id": hitl_row.get("target_branch_id"),
            "tool_name": hitl_row.get("tool_name"),
            "risk_class": hitl_row.get("risk_class"),
            "status": hitl_row.get("status"),
            "requested_by_sub": hitl_row.get("requested_by_sub"),
            "requested_by_tier": hitl_row.get("requested_by_tier"),
            "expires_at": hitl_row.get("expires_at"),
        }
        request_payload = {
            "approver": serialize_policy_principal(approver),
            "hitl_request": hitl_candidate,
        }
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/hitl/verify-approver",
                json=request_payload,
                headers={"Content-Type": "application/json"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise PolicyClientError(503, "POLICY_ENGINE_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise PolicyClientError(
                503,
                "POLICY_ENGINE_INVALID_RESPONSE",
                "Malformed JSON from policy-engine /v1/hitl/verify-approver.",
            ) from exc

        if not isinstance(raw, dict):
            raise PolicyClientError(503, "POLICY_ENGINE_INVALID_RESPONSE", "Expected JSON object.")

        if resp.status_code not in (200, 403):
            raise PolicyClientError(
                resp.status_code,
                str(raw.get("error") or "POLICY_ENGINE_ERROR"),
                str(raw.get("message") or f"policy-engine returned HTTP {resp.status_code}"),
            )

        try:
            decision = PolicyDecision.model_validate(raw.get("decision"))
        except Exception as exc:
            raise PolicyClientError(
                503,
                "POLICY_DECISION_CONTRACT_ERROR",
                f"policy-engine returned invalid HITL PolicyDecision: {exc}",
            ) from exc

        audit_event_id = raw.get("audit_event_id")
        if audit_event_id is not None:
            audit_event_id = str(audit_event_id)

        approver_verified = bool(raw.get("approver_verified"))
        if resp.status_code == 403 or not approver_verified or decision.verdict == "DENY":
            return PolicyHitlVerifyResponse(
                approver_verified=False,
                decision=decision,
                obo_token=None,
                token_claims=None,
                audit_event_id=audit_event_id,
            )

        token = raw.get("obo_token")
        if not isinstance(token, str) or not token:
            raise PolicyClientError(
                503, "MISSING_OBO_TOKEN", "policy-engine verified HITL without obo_token."
            )

        try:
            claims = verify_obo_jwt(
                token,
                self._config,
                expected_tenant_id=approver.tenant_id,
                expected_sub=approver.sub,
                expected_tier=3,
                required_tool=str(hitl_candidate["tool_name"]),
                min_risk_class=2,
            )
        except OboTokenVerificationError as exc:
            raise PolicyClientError(403, exc.reason_code, str(exc)) from exc

        return PolicyHitlVerifyResponse(
            approver_verified=True,
            decision=decision,
            obo_token=token,
            token_claims=claims,
            audit_event_id=audit_event_id,
        )

    async def resolve_org_chart(self, principal: PolicyPrincipal) -> dict[str, Any]:
        payload = {"principal": serialize_policy_principal(principal)}
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/org-chart/resolve",
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise PolicyClientError(503, "POLICY_ENGINE_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise PolicyClientError(
                503,
                "POLICY_ENGINE_INVALID_RESPONSE",
                "Malformed JSON from policy-engine /v1/org-chart/resolve.",
            ) from exc

        if not isinstance(raw, dict):
            raise PolicyClientError(503, "POLICY_ENGINE_INVALID_RESPONSE", "Expected JSON object.")

        if resp.status_code != 200:
            raise PolicyClientError(
                resp.status_code,
                str(raw.get("reason_code") or raw.get("error") or "ORG_CHART_RESOLVE_FAILED"),
                str(raw.get("message") or f"policy-engine returned HTTP {resp.status_code}"),
            )

        return raw
