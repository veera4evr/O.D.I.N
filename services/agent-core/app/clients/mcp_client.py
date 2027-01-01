from __future__ import annotations

from typing import Any, Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict

from app.config import AgentCoreConfig
from app.contracts.models import ToolInvocation


class McpClientError(RuntimeError):
    """Fail-closed error returned when mcp-erp rejects or fails a request."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        message: str,
        *,
        audit_event_id: str | None = None,
        hitl_approval_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.audit_event_id = audit_event_id
        self.hitl_approval_id = hitl_approval_id
        self.details = details or {}


class McpExecutionReceipt(BaseModel):
    model_config = ConfigDict(extra="ignore")

    statusCode: int | None = None
    status: Literal["EXECUTED", "REPLAYED", "SHADOW_PREVIEW", "PENDING_HITL"]
    tool_name: str
    risk_class: int
    simulated: bool
    audit_event_id: str
    hitl_approval_id: str | None = None
    data: dict[str, Any]


class McpClient:
    def __init__(self, http_client: httpx.AsyncClient, config: AgentCoreConfig) -> None:
        self._http = http_client
        self._config = config
        self._base_url = config.mcp_erp_url

    async def health(self) -> dict[str, Any]:
        try:
            resp = await self._http.get(
                f"{self._base_url}/health",
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        try:
            body = resp.json()
        except ValueError as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", "Malformed JSON from mcp-erp /health."
            ) from exc

        if not isinstance(body, dict):
            raise McpClientError(503, "MCP_ERP_INVALID_RESPONSE", "Expected JSON object.")
        if resp.status_code != 200:
            raise McpClientError(
                resp.status_code,
                str(body.get("error") or "MCP_ERP_UNHEALTHY"),
                "mcp-erp healthcheck failed.",
            )
        return body

    async def get_tools_manifest(self, *, sector: str | None = None) -> list[dict[str, Any]]:
        params = {"sector": sector} if sector in ("retail", "healthcare") else None
        try:
            resp = await self._http.get(
                f"{self._base_url}/v1/tools/manifest",
                params=params,
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", "Malformed JSON from /v1/tools/manifest."
            ) from exc

        if resp.status_code != 200 or not isinstance(raw, dict) or not isinstance(raw.get("tools"), list):
            raise McpClientError(
                resp.status_code if resp.status_code >= 400 else 503,
                "MCP_MANIFEST_FETCH_FAILED",
                "Failed to load authoritative tool manifest from mcp-erp.",
            )
        return [t for t in raw["tools"] if isinstance(t, dict)]

    async def mcp_list_tools(self, obo_token: str) -> list[dict[str, Any]]:
        rpc_payload = {
            "jsonrpc": "2.0",
            "id": str(uuid4()),
            "method": "tools/list",
        }
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/mcp",
                json=rpc_payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {obo_token}",
                },
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", "Malformed JSON from /v1/mcp tools/list."
            ) from exc

        if resp.status_code != 200 or not isinstance(raw, dict) or "error" in raw:
            err_obj = raw.get("error") if isinstance(raw, dict) else {}
            err_data = err_obj.get("data") if isinstance(err_obj, dict) else {}
            raise McpClientError(
                resp.status_code if resp.status_code >= 400 else 403,
                str(
                    (err_data or {}).get("reason_code")
                    or (err_obj or {}).get("code")
                    or "MCP_TOOLS_LIST_DENIED"
                ),
                str((err_obj or {}).get("message") or "mcp-erp tools/list failed."),
                audit_event_id=(err_data or {}).get("audit_event_id"),
            )

        result = raw.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise McpClientError(503, "MCP_ERP_INVALID_RESPONSE", "Missing tools array in tools/list.")
        return [t for t in result["tools"] if isinstance(t, dict)]

    async def invoke_tool(
        self,
        obo_token: str,
        invocation: ToolInvocation,
    ) -> McpExecutionReceipt:
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/tools/invoke",
                json=invocation.model_dump(mode="json"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {obo_token}",
                },
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        return self._parse_receipt_response(resp, default_error="MCP_TOOL_INVOKE_FAILED")

    async def rollback_adjustment(
        self,
        obo_token: str,
        payload: dict[str, Any],
    ) -> McpExecutionReceipt:
        try:
            resp = await self._http.post(
                f"{self._base_url}/v1/tools/rollback",
                json=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {obo_token}",
                },
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        return self._parse_receipt_response(resp, default_error="MCP_ROLLBACK_FAILED")

    async def list_hitl_approvals(
        self,
        obo_token: str,
        *,
        status: str | None = "PENDING_HITL",
        limit: int = 50,
    ) -> dict[str, Any]:
        params: dict[str, str | int] = {"limit": limit}
        if status is not None:
            params["status"] = status

        try:
            resp = await self._http.get(
                f"{self._base_url}/v1/hitl/approvals",
                params=params,
                headers={"Authorization": f"Bearer {obo_token}"},
                timeout=self._config.http_timeout_seconds,
            )
        except httpx.HTTPError as exc:
            raise McpClientError(503, "MCP_ERP_UNREACHABLE", str(exc)) from exc

        try:
            raw = resp.json()
        except ValueError as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", "Malformed JSON from /v1/hitl/approvals."
            ) from exc

        if not isinstance(raw, dict):
            raise McpClientError(503, "MCP_ERP_INVALID_RESPONSE", "Expected JSON object.")

        if resp.status_code != 200:
            raise McpClientError(
                resp.status_code,
                str(raw.get("error") or "HITL_LIST_FAILED"),
                str(raw.get("message") or "Failed to query HITL approvals."),
                audit_event_id=raw.get("audit_event_id"),
            )
        return raw

    def _parse_receipt_response(
        self,
        resp: httpx.Response,
        *,
        default_error: str,
    ) -> McpExecutionReceipt:
        try:
            raw = resp.json()
        except ValueError as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", "Malformed JSON response from mcp-erp."
            ) from exc

        if not isinstance(raw, dict):
            raise McpClientError(503, "MCP_ERP_INVALID_RESPONSE", "Expected JSON object.")

        if resp.status_code not in (200, 202):
            raise McpClientError(
                resp.status_code,
                str(raw.get("error") or default_error),
                str(raw.get("message") or f"mcp-erp returned HTTP {resp.status_code}."),
                audit_event_id=raw.get("audit_event_id"),
                hitl_approval_id=raw.get("hitl_approval_id"),
                details=raw.get("details") if isinstance(raw.get("details"), dict) else None,
            )

        try:
            return McpExecutionReceipt.model_validate(raw)
        except Exception as exc:
            raise McpClientError(
                503, "MCP_ERP_INVALID_RESPONSE", f"Invalid mcp-erp receipt shape: {exc}"
            ) from exc
