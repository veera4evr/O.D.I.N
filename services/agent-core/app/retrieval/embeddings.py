from __future__ import annotations

import hashlib
import itertools
import math
import re
from collections.abc import Sequence
from typing import Any, Literal, Protocol

import httpx
from google import genai
from google.genai import types as genai_types

from app.config import AgentCoreConfig, EmbeddingProviderName

EMBEDDING_DIM = 384
EMBEDDING_ROUND_DECIMALS = 6
EmbeddingTaskType = Literal["RETRIEVAL_DOCUMENT", "RETRIEVAL_QUERY"]

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")
_SUBTOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "how",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "what",
        "when",
        "where",
        "which",
        "who",
        "with",
    }
)


class EmbeddingProviderError(RuntimeError):
    """Raised when an embedding backend fails or returns malformed vectors (fail closed)."""


def normalize_and_round_embedding(values: Sequence[float]) -> list[float]:
    """
    Validate, truncate/preserve 384-d MRL embedding, L2-normalize, and round to 6 decimals
    so JSON payloads remain compact for mcp-erp without sacrificing cosine similarity fidelity.
    """
    if len(values) < EMBEDDING_DIM:
        raise EmbeddingProviderError(
            f"Expected at least {EMBEDDING_DIM} embedding dimensions, got {len(values)}."
        )
    truncated = [float(v) for v in values[:EMBEDDING_DIM]]
    if not all(math.isfinite(v) for v in truncated):
        raise EmbeddingProviderError("Embedding vector contains non-finite float values.")
    norm = math.sqrt(sum(v * v for v in truncated))
    if norm <= 0.0:
        raise EmbeddingProviderError("Embedding vector has zero L2 norm.")
    return [round(v / norm, EMBEDDING_ROUND_DECIMALS) for v in truncated]


class EmbeddingAdapter(Protocol):
    provider_name: EmbeddingProviderName
    model_name: str

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        task_type: EmbeddingTaskType = "RETRIEVAL_DOCUMENT",
        title: str | None = None,
    ) -> list[list[float]]: ...

    async def embed_query(self, text: str) -> list[float]: ...


class DeterministicEmbeddingAdapter:
    """
    Zero-key normalized 384-d signed token/bigram/subtoken hash projection.
    Guarantees identical cosine similarity rankings offline in CI without external APIs.
    """

    provider_name: EmbeddingProviderName = "deterministic"

    def __init__(self, model_name: str = "deterministic-384-v1") -> None:
        self.model_name = model_name

    def embed_sync(self, text: str) -> list[float]:
        vec = [0.0] * EMBEDDING_DIM
        lowered = text.lower()
        raw_tokens = _TOKEN_RE.findall(lowered)

        weighted_features: list[tuple[str, float]] = []
        subtokens: list[str] = []
        for tok in raw_tokens:
            if tok in _STOPWORDS:
                weighted_features.append((f"sw:{tok}", 0.2))
            else:
                weighted_features.append((f"w:{tok}", 1.5))
                if len(tok) > 4 and tok.endswith("s"):
                    weighted_features.append((f"stem:{tok[:-1]}", 0.7))
            parts = _SUBTOKEN_RE.findall(tok)
            for part in parts:
                if len(part) >= 2 and part not in _STOPWORDS:
                    subtokens.append(part)
                    if part != tok:
                        weighted_features.append((f"sub:{part}", 1.1))
                if len(part) >= 5:
                    for idx in range(len(part) - 2):
                        weighted_features.append((f"g3:{part[idx : idx + 3]}", 0.25))

        for left, right in itertools.pairwise(subtokens):
            weighted_features.append((f"bg:{left}_{right}", 1.25))

        if not weighted_features:
            weighted_features.append(("fallback:empty", 1.0))

        for feature, weight in weighted_features:
            digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
            idx_a = int.from_bytes(digest[0:2], "big") % EMBEDDING_DIM
            sign_a = 1.0 if (digest[2] & 1) == 0 else -1.0
            idx_b = int.from_bytes(digest[3:5], "big") % EMBEDDING_DIM
            sign_b = 1.0 if (digest[5] & 1) == 0 else -1.0
            vec[idx_a] += sign_a * weight
            vec[idx_b] += sign_b * (weight * 0.75)

        norm = math.sqrt(sum(v * v for v in vec))
        if norm <= 0.0:
            vec[0] = 1.0
            return vec
        return [round(v / norm, EMBEDDING_ROUND_DECIMALS) for v in vec]

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        task_type: EmbeddingTaskType = "RETRIEVAL_DOCUMENT",
        title: str | None = None,
    ) -> list[list[float]]:
        _ = (task_type, title)
        return [self.embed_sync(text) for text in texts]

    async def embed_query(self, text: str) -> list[float]:
        return self.embed_sync(text)


class GeminiEmbeddingAdapter:
    """
    Official google-genai embedding adapter (`gemini-embedding-001` default)
    projecting cleanly to 384 dimensions with explicit task_type hints.
    """

    provider_name: EmbeddingProviderName = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model_name: str = "gemini-embedding-001",
        client: genai.Client | None = None,
    ) -> None:
        if not api_key:
            raise EmbeddingProviderError("Gemini API key is required for GeminiEmbeddingAdapter.")
        self.model_name = model_name
        self._client = client or genai.Client(api_key=api_key)

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        task_type: EmbeddingTaskType = "RETRIEVAL_DOCUMENT",
        title: str | None = None,
    ) -> list[list[float]]:
        if not texts:
            return []
        results: list[list[float]] = []
        batch_size = 20
        for start in range(0, len(texts), batch_size):
            slice_texts = list(texts[start : start + batch_size])
            cfg = genai_types.EmbedContentConfig(
                output_dimensionality=EMBEDDING_DIM,
                task_type=task_type,
                title=title if task_type == "RETRIEVAL_DOCUMENT" and title else None,
            )
            try:
                response: Any = await self._client.aio.models.embed_content(
                    model=self.model_name,
                    contents=slice_texts,
                    config=cfg,
                )
            except Exception as exc:  # pragma: no cover - network error path
                raise EmbeddingProviderError(f"Gemini embedding request failed: {exc}") from exc

            embeddings = getattr(response, "embeddings", None)
            if not isinstance(embeddings, Sequence) or len(embeddings) != len(slice_texts):
                raise EmbeddingProviderError("Gemini embedding response count mismatch.")
            for item in embeddings:
                values = getattr(item, "values", None)
                if not isinstance(values, Sequence):
                    raise EmbeddingProviderError("Gemini embedding item missing values array.")
                results.append(normalize_and_round_embedding(values))
        return results

    async def embed_query(self, text: str) -> list[float]:
        vectors = await self.embed_texts([text], task_type="RETRIEVAL_QUERY")
        return vectors[0]


class LocalOpenAiEmbeddingAdapter:
    """Private Ollama / vLLM `/v1/embeddings` adapter projecting cleanly to 384 dims."""

    provider_name: EmbeddingProviderName = "local_openai"

    def __init__(
        self,
        *,
        base_url: str,
        model_name: str,
        api_key: str | None = None,
        timeout_seconds: float = 15.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.model_name = model_name
        self._api_key = api_key
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def embed_texts(
        self,
        texts: Sequence[str],
        *,
        task_type: EmbeddingTaskType = "RETRIEVAL_DOCUMENT",
        title: str | None = None,
    ) -> list[list[float]]:
        _ = (task_type, title)
        if not texts:
            return []
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload: dict[str, Any] = {
            "model": self.model_name,
            "input": list(texts),
        }
        try:
            if self._http_client is not None:
                resp = await self._http_client.post(
                    f"{self._base_url}/embeddings",
                    json=payload,
                    headers=headers,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout_seconds) as client:
                    resp = await client.post(
                        f"{self._base_url}/embeddings",
                        json=payload,
                        headers=headers,
                    )
        except httpx.HTTPError as exc:
            raise EmbeddingProviderError(f"local_openai embedding request failed: {exc}") from exc

        if resp.status_code != 200:
            raise EmbeddingProviderError(
                f"local_openai embedding endpoint returned HTTP {resp.status_code}"
            )
        body = resp.json()
        raw_items = body.get("data")
        if not isinstance(raw_items, list) or len(raw_items) != len(texts):
            raise EmbeddingProviderError("local_openai embedding response data mismatch.")
        sorted_items = sorted(raw_items, key=lambda item: int(item.get("index", 0)))
        return [normalize_and_round_embedding(item["embedding"]) for item in sorted_items]

    async def embed_query(self, text: str) -> list[float]:
        vectors = await self.embed_texts([text], task_type="RETRIEVAL_QUERY")
        return vectors[0]


def create_embedding_adapter(config: AgentCoreConfig) -> EmbeddingAdapter:
    if config.embedding_provider == "gemini":
        if not config.llm_api_key:
            raise EmbeddingProviderError("Gemini API key missing for gemini embeddings.")
        return GeminiEmbeddingAdapter(
            api_key=config.llm_api_key,
            model_name=config.embedding_model,
        )
    if config.embedding_provider == "local_openai":
        if not config.local_openai_base_url:
            raise EmbeddingProviderError("ODIN_LOCAL_OPENAI_BASE_URL missing for local embeddings.")
        return LocalOpenAiEmbeddingAdapter(
            base_url=config.local_openai_base_url,
            model_name=config.embedding_model,
            api_key=config.local_openai_api_key,
            timeout_seconds=config.llm_timeout_seconds,
        )
    return DeterministicEmbeddingAdapter(model_name=config.embedding_model)
