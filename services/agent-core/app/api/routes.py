from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from app.api.schemas import (
    AgentQueryRequest,
    AgentQueryResponse,
    HealthResponse,
    HitlResumeRequest,
    HitlResumeResponse,
    RollbackRequest,
    RollbackResponse,
)
from app.clients.mcp_client import McpClient, McpClientError
from app.clients.policy_client import PolicyClient, PolicyClientError
from app.config import AgentCoreConfig
from app.llm.circuit_breaker import CircuitBreaker
from app.orchestrator import AgentOrchestrator

router = APIRouter()


async def _parse_hardened_json_body(
    request: Request,
    model_cls: type[BaseModel],
    max_bytes: int,
) -> tuple[BaseModel | None, JSONResponse | None]:
    content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if content_type != "application/json":
        return None, JSONResponse(
            status_code=415,
            content={
                "error": "UNSUPPORTED_MEDIA_TYPE",
                "message": "Content-Type must be application/json.",
                "verdict": "DENY",
            },
        )

    content_len_hdr = request.headers.get("content-length")
    if content_len_hdr is not None:
        try:
            declared = int(content_len_hdr)
        except ValueError:
            return None, JSONResponse(
                status_code=400,
                content={
                    "error": "INVALID_CONTENT_LENGTH",
                    "message": "Invalid Content-Length header.",
                    "verdict": "DENY",
                },
            )
        if declared > max_bytes:
            return None, JSONResponse(
                status_code=413,
                content={
                    "error": "PAYLOAD_TOO_LARGE",
                    "message": f"Request body exceeds {max_bytes} byte limit.",
                    "verdict": "DENY",
                },
            )

    body_bytes = await request.body()
    if len(body_bytes) > max_bytes:
        return None, JSONResponse(
            status_code=413,
            content={
                "error": "PAYLOAD_TOO_LARGE",
                "message": f"Request body exceeds {max_bytes} byte limit.",
                "verdict": "DENY",
            },
        )
    if not body_bytes.strip():
        return None, JSONResponse(
            status_code=400,
            content={
                "error": "EMPTY_BODY",
                "message": "Request body must not be empty.",
                "verdict": "DENY",
            },
        )

    try:
        raw_obj: Any = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        return None, JSONResponse(
            status_code=400,
            content={
                "error": "INVALID_JSON",
                "message": "Malformed JSON request body.",
                "verdict": "DENY",
            },
        )

    try:
        parsed = model_cls.model_validate(raw_obj)
    except ValidationError as exc:
        return None, JSONResponse(
            status_code=422,
            content={
                "error": "INVALID_REQUEST_SCHEMA",
                "message": "Request failed strict Pydantic contract validation.",
                "details": exc.errors(),
                "verdict": "DENY",
            },
        )
    return parsed, None


@router.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> JSONResponse:
    config: AgentCoreConfig = request.app.state.config
    policy_client: PolicyClient = request.app.state.policy_client
    mcp_client: McpClient = request.app.state.mcp_client
    circuit_breaker: CircuitBreaker = request.app.state.circuit_breaker

    deps_status: dict[str, Any] = {}
    all_ok = True

    try:
        deps_status["policy_engine"] = await policy_client.health()
    except PolicyClientError as exc:
        all_ok = False
        deps_status["policy_engine"] = {"ok": False, "error": exc.error_code, "message": str(exc)}

    try:
        deps_status["mcp_erp"] = await mcp_client.health()
    except McpClientError as exc:
        all_ok = False
        deps_status["mcp_erp"] = {"ok": False, "error": exc.error_code, "message": str(exc)}

    body = HealthResponse(
        ok=all_ok,
        service="agent-core",
        key_id=config.obo_key_id,
        llm_provider=config.llm_provider,
        circuit_breaker=circuit_breaker.snapshot(),
        dependencies=deps_status,
    )
    return JSONResponse(status_code=200 if all_ok else 503, content=body.model_dump(mode="json"))


@router.post("/v1/agent/query", response_model=AgentQueryResponse)
async def agent_query(request: Request) -> JSONResponse:
    config: AgentCoreConfig = request.app.state.config
    parsed, err_resp = await _parse_hardened_json_body(
        request, AgentQueryRequest, config.max_request_body_bytes
    )
    if err_resp is not None:
        return err_resp
    assert isinstance(parsed, AgentQueryRequest)

    orchestrator: AgentOrchestrator = request.app.state.orchestrator
    status_code, payload = await orchestrator.handle_query(parsed)
    return JSONResponse(status_code=status_code, content=payload.model_dump(mode="json"))


@router.post("/v1/agent/hitl/resume", response_model=HitlResumeResponse)
async def agent_hitl_resume(request: Request) -> JSONResponse:
    config: AgentCoreConfig = request.app.state.config
    parsed, err_resp = await _parse_hardened_json_body(
        request, HitlResumeRequest, config.max_request_body_bytes
    )
    if err_resp is not None:
        return err_resp
    assert isinstance(parsed, HitlResumeRequest)

    orchestrator: AgentOrchestrator = request.app.state.orchestrator
    status_code, payload = await orchestrator.handle_hitl_resume(parsed)
    return JSONResponse(status_code=status_code, content=payload.model_dump(mode="json"))


@router.post("/v1/agent/rollback", response_model=RollbackResponse)
async def agent_rollback(request: Request) -> JSONResponse:
    config: AgentCoreConfig = request.app.state.config
    parsed, err_resp = await _parse_hardened_json_body(
        request, RollbackRequest, config.max_request_body_bytes
    )
    if err_resp is not None:
        return err_resp
    assert isinstance(parsed, RollbackRequest)

    orchestrator: AgentOrchestrator = request.app.state.orchestrator
    status_code, payload = await orchestrator.handle_rollback(parsed)
    return JSONResponse(status_code=status_code, content=payload.model_dump(mode="json"))
