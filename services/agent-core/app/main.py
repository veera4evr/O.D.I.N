from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from app.api.routes import router
from app.clients.mcp_client import McpClient
from app.clients.policy_client import PolicyClient
from app.config import AgentCoreConfig, load_agent_core_config
from app.llm.base import LlmAdapter
from app.llm.circuit_breaker import CircuitBreaker
from app.llm.deterministic_adapter import DeterministicLlmAdapter
from app.llm.gemini_adapter import GeminiLlmAdapter
from app.llm.local_openai_adapter import LocalOpenAiLlmAdapter
from app.orchestrator import AgentOrchestrator
from app.retrieval.embeddings import EmbeddingAdapter, create_embedding_adapter


def _build_llm_adapter(
    *,
    config: AgentCoreConfig,
    http_client: httpx.AsyncClient,
    circuit_breaker: CircuitBreaker,
) -> LlmAdapter:
    if config.llm_provider == "deterministic":
        return DeterministicLlmAdapter()
    if config.llm_provider == "gemini":
        return GeminiLlmAdapter(config, circuit_breaker)
    return LocalOpenAiLlmAdapter(http_client, config, circuit_breaker)


def create_app(
    *,
    config: AgentCoreConfig | None = None,
    http_client: httpx.AsyncClient | None = None,
    llm_adapter_override: LlmAdapter | None = None,
    circuit_breaker_override: CircuitBreaker | None = None,
    embedding_adapter_override: EmbeddingAdapter | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        resolved_config = config or load_agent_core_config()
        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(timeout=resolved_config.http_timeout_seconds)
        cb = circuit_breaker_override or CircuitBreaker(
            failure_threshold=resolved_config.cb_failure_threshold,
            reset_seconds=resolved_config.cb_reset_seconds,
        )
        policy_client = PolicyClient(client, resolved_config)
        mcp_client = McpClient(client, resolved_config)
        llm_adapter = llm_adapter_override or _build_llm_adapter(
            config=resolved_config,
            http_client=client,
            circuit_breaker=cb,
        )
        embedding_adapter = embedding_adapter_override or create_embedding_adapter(resolved_config)
        orchestrator = AgentOrchestrator(
            config=resolved_config,
            policy_client=policy_client,
            mcp_client=mcp_client,
            llm_adapter=llm_adapter,
            circuit_breaker=cb,
            embedding_adapter=embedding_adapter,
        )

        application.state.config = resolved_config
        application.state.http_client = client
        application.state.circuit_breaker = cb
        application.state.policy_client = policy_client
        application.state.mcp_client = mcp_client
        application.state.embedding_adapter = embedding_adapter
        application.state.orchestrator = orchestrator

        try:
            yield
        finally:
            if owns_client:
                await client.aclose()

    application = FastAPI(
        title="O.D.I.N. Dual-Brain Agent Core",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.include_router(router)
    return application


app = create_app()
