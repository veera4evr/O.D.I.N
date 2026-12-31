from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from dotenv import dotenv_values

AGENT_CORE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = AGENT_CORE_ROOT.parents[1]
AGENT_ENV_PATH = AGENT_CORE_ROOT / ".env"
ROOT_ENV_PATH = REPO_ROOT / ".env"

MAX_REQUEST_BODY_BYTES = 65_536
DEFAULT_MAX_UPLOAD_BYTES = 5_242_880
_KID_PATTERN = re.compile(r"^[0-9a-f]{64}$")

LlmProviderName = Literal["deterministic", "gemini", "local_openai"]
EmbeddingProviderName = Literal["deterministic", "gemini", "local_openai"]

# Keys forbidden inside services/agent-core/.env (zero private key or direct DB boundary).
_FORBIDDEN_AGENT_ENV_KEYS = (
    "ODIN_OBO_PRIVATE_KEY_PEM",
    "DATABASE_ADMIN_URL",
    "DATABASE_APP_URL",
    "DATABASE_URL",
)

# Keys forbidden in process environment when booting agent-core.
_FORBIDDEN_RUNTIME_ENV_KEYS = (
    "ODIN_OBO_PRIVATE_KEY_PEM",
    "DATABASE_ADMIN_URL",
)


class AgentCoreConfigError(RuntimeError):
    """Fail-closed configuration error raised during agent-core initialization."""


class SecurityConfigViolation(AgentCoreConfigError):
    """Raised when forbidden signing or database credentials are exposed to agent-core."""


def compute_ed25519_kid(public_key: Ed25519PublicKey) -> str:
    spki_der = public_key.public_bytes(encoding=Encoding.DER, format=PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki_der).hexdigest()


def _read_env_strict(path: Path, label: str) -> dict[str, str]:
    if not path.is_file():
        raise AgentCoreConfigError(f"FAIL_CLOSED: required env file missing ({label}: {path})")
    parsed = dotenv_values(path)
    return {k: v for k, v in parsed.items() if v is not None}


def _read_env_optional(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    parsed = dotenv_values(path)
    return {k: v for k, v in parsed.items() if v is not None}


def _validate_http_url(raw_url: str, label: str) -> str:
    trimmed = raw_url.strip().rstrip("/")
    parsed = urlparse(trimmed)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AgentCoreConfigError(f"FAIL_CLOSED: {label} must be a valid http(s) URL")
    return trimmed


def _parse_port(raw: str | None, default: int = 4003) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise AgentCoreConfigError(f"FAIL_CLOSED: invalid AGENT_CORE_PORT '{raw}'") from exc
    if port < 0 or port > 65535:
        raise AgentCoreConfigError(f"FAIL_CLOSED: AGENT_CORE_PORT out of range ({port})")
    return port


def _parse_positive_float(raw: str | None, default: float, label: str, minimum: float = 0.5) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise AgentCoreConfigError(f"FAIL_CLOSED: invalid float for {label}: '{raw}'") from exc
    if val < minimum:
        raise AgentCoreConfigError(f"FAIL_CLOSED: {label} must be >= {minimum} (got {val})")
    return val


def _parse_positive_int(raw: str | None, default: int, label: str, minimum: int = 1) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise AgentCoreConfigError(f"FAIL_CLOSED: invalid integer for {label}: '{raw}'") from exc
    if val < minimum:
        raise AgentCoreConfigError(f"FAIL_CLOSED: {label} must be >= {minimum} (got {val})")
    return val


def _first_non_empty(*values: str | None) -> str | None:
    for val in values:
        if val is not None and val.strip():
            return val.strip()
    return None


@dataclass(frozen=True, slots=True)
class AgentCoreConfig:
    host: str
    port: int
    obo_issuer: str
    obo_audience: str
    obo_key_id: str
    obo_public_key_pem: str
    obo_public_key: Ed25519PublicKey = field(repr=False)
    policy_engine_url: str
    mcp_erp_url: str
    llm_provider: LlmProviderName
    llm_planner_model: str
    llm_verifier_model: str
    llm_api_key: str | None = field(default=None, repr=False)
    local_openai_base_url: str | None = None
    local_openai_api_key: str | None = field(default=None, repr=False)
    llm_timeout_seconds: float = 15.0
    http_timeout_seconds: float = 10.0
    cb_failure_threshold: int = 3
    cb_reset_seconds: float = 30.0
    max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES
    embedding_provider: EmbeddingProviderName = "deterministic"
    embedding_model: str = "deterministic-384-v1"
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES


def load_agent_core_config(
    *,
    agent_env_path: Path | None = None,
    root_env_path: Path | None = None,
    env_overrides: Mapping[str, str] | None = None,
    process_env: Mapping[str, str] | None = None,
) -> AgentCoreConfig:
    """
    Loads ONLY Ed25519 public key material from `services/agent-core/.env`.
    Refuses to boot if private keys or privileged DB URLs are present.
    """
    resolved_agent_env = agent_env_path or AGENT_ENV_PATH
    resolved_root_env = root_env_path or ROOT_ENV_PATH
    agent_env = _read_env_strict(resolved_agent_env, "services/agent-core/.env")
    root_env = _read_env_optional(resolved_root_env)
    proc_env: Mapping[str, str] = os.environ if process_env is None else process_env
    overrides: Mapping[str, str] = env_overrides or {}

    for forbidden_key in _FORBIDDEN_AGENT_ENV_KEYS:
        val = agent_env.get(forbidden_key)
        if val is not None and val.strip():
            raise SecurityConfigViolation(
                f"SECURITY_VIOLATION: services/agent-core/.env must never contain {forbidden_key}"
            )

    for forbidden_key in _FORBIDDEN_RUNTIME_ENV_KEYS:
        proc_val = proc_env.get(forbidden_key)
        override_val = overrides.get(forbidden_key)
        if (proc_val is not None and proc_val.strip()) or (
            override_val is not None and override_val.strip()
        ):
            raise SecurityConfigViolation(
                f"SECURITY_VIOLATION: agent-core process environment must never receive {forbidden_key}"
            )

    public_pem_raw = (agent_env.get("ODIN_OBO_PUBLIC_KEY_PEM") or "").strip()
    key_id = (agent_env.get("ODIN_OBO_KEY_ID") or "").strip()
    if "BEGIN PUBLIC KEY" not in public_pem_raw:
        raise AgentCoreConfigError(
            "FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM missing or invalid in services/agent-core/.env"
        )
    if not _KID_PATTERN.match(key_id):
        raise AgentCoreConfigError(
            "FAIL_CLOSED: ODIN_OBO_KEY_ID missing or invalid SHA-256 hex in services/agent-core/.env"
        )

    try:
        loaded_key = load_pem_public_key(public_pem_raw.encode("utf-8"))
    except Exception as exc:
        raise AgentCoreConfigError("FAIL_CLOSED: unable to parse ODIN_OBO_PUBLIC_KEY_PEM") from exc

    if not isinstance(loaded_key, Ed25519PublicKey):
        raise AgentCoreConfigError("FAIL_CLOSED: ODIN_OBO_PUBLIC_KEY_PEM must be an Ed25519 key")

    computed_kid = compute_ed25519_kid(loaded_key)
    if computed_kid != key_id:
        raise AgentCoreConfigError(
            f"FAIL_CLOSED: ODIN_OBO_KEY_ID mismatch (expected {computed_kid}, got {key_id})"
        )

    normalized_pem = (
        loaded_key.public_bytes(encoding=Encoding.PEM, format=PublicFormat.SubjectPublicKeyInfo)
        .decode("utf-8")
        .replace("\r\n", "\n")
    )

    obo_issuer = _first_non_empty(agent_env.get("ODIN_OBO_ISSUER")) or "odin-policy-engine"
    obo_audience = _first_non_empty(agent_env.get("ODIN_OBO_AUDIENCE")) or "odin-mcp-erp"

    def lookup(key: str, *, include_root: bool = True) -> str | None:
        return _first_non_empty(
            overrides.get(key),
            proc_env.get(key),
            agent_env.get(key),
            root_env.get(key) if include_root else None,
        )

    policy_engine_url = _validate_http_url(
        lookup("POLICY_ENGINE_URL") or "http://127.0.0.1:4001",
        "POLICY_ENGINE_URL",
    )
    mcp_erp_url = _validate_http_url(
        lookup("MCP_ERP_URL") or "http://127.0.0.1:4002",
        "MCP_ERP_URL",
    )

    agent_url_raw = lookup("AGENT_CORE_URL")
    url_host: str | None = None
    url_port: str | None = None
    if agent_url_raw:
        parsed_agent = urlparse(agent_url_raw)
        if parsed_agent.hostname:
            url_host = parsed_agent.hostname
        if parsed_agent.port is not None:
            url_port = str(parsed_agent.port)

    host = lookup("AGENT_CORE_HOST") or url_host or "127.0.0.1"
    port = _parse_port(lookup("AGENT_CORE_PORT") or url_port, default=4003)

    # Default strictly to "deterministic" unless ODIN_LLM_PROVIDER is explicitly set
    # (or LLM_PROVIDER is set in agent-core/.env / process overrides).
    raw_provider = (
        _first_non_empty(
            overrides.get("ODIN_LLM_PROVIDER"),
            proc_env.get("ODIN_LLM_PROVIDER"),
            agent_env.get("ODIN_LLM_PROVIDER"),
            overrides.get("LLM_PROVIDER"),
            agent_env.get("LLM_PROVIDER"),
        )
        or "deterministic"
    ).lower()

    if raw_provider not in ("deterministic", "gemini", "local_openai"):
        raise AgentCoreConfigError(
            f"FAIL_CLOSED: unsupported ODIN_LLM_PROVIDER '{raw_provider}'"
        )
    llm_provider: LlmProviderName = raw_provider  # type: ignore[assignment]

    llm_api_key = _first_non_empty(
        lookup("ODIN_LLM_API_KEY"),
        lookup("LLM_API_KEY"),
        lookup("GEMINI_API_KEY"),
    )
    local_openai_base_raw = lookup("ODIN_LOCAL_OPENAI_BASE_URL")
    local_openai_api_key = _first_non_empty(
        lookup("ODIN_LOCAL_OPENAI_API_KEY"),
        lookup("LOCAL_OPENAI_API_KEY"),
    )

    if llm_provider == "gemini":
        default_planner = "gemini-4-hydrogen"
        default_verifier = "gemini-3.5-flash-lite"
        if not llm_api_key:
            raise AgentCoreConfigError(
                "FAIL_CLOSED: ODIN_LLM_API_KEY/LLM_API_KEY/GEMINI_API_KEY required for gemini"
            )
    elif llm_provider == "local_openai":
        default_planner = "local-planner"
        default_verifier = "local-verifier"
        if not local_openai_base_raw:
            raise AgentCoreConfigError(
                "FAIL_CLOSED: ODIN_LOCAL_OPENAI_BASE_URL required for local_openai"
            )
    else:
        default_planner = "deterministic-planner-v1"
        default_verifier = "deterministic-verifier-v1"

    local_openai_base_url = (
        _validate_http_url(local_openai_base_raw, "ODIN_LOCAL_OPENAI_BASE_URL")
        if local_openai_base_raw
        else None
    )

    llm_planner_model = (
        _first_non_empty(
            lookup("ODIN_LLM_PLANNER_MODEL"),
            lookup("LLM_PLANNER_MODEL"),
        )
        or default_planner
    )
    llm_verifier_model = (
        _first_non_empty(
            lookup("ODIN_LLM_VERIFIER_MODEL"),
            lookup("LLM_VERIFIER_MODEL"),
        )
        or default_verifier
    )

    llm_timeout_seconds = _parse_positive_float(
        lookup("ODIN_LLM_TIMEOUT_SECONDS"), 15.0, "ODIN_LLM_TIMEOUT_SECONDS", minimum=0.05
    )
    http_timeout_seconds = _parse_positive_float(
        lookup("ODIN_HTTP_TIMEOUT_SECONDS"), 10.0, "ODIN_HTTP_TIMEOUT_SECONDS", minimum=0.1
    )
    cb_failure_threshold = _parse_positive_int(
        lookup("ODIN_LLM_CB_FAILURE_THRESHOLD"), 3, "ODIN_LLM_CB_FAILURE_THRESHOLD"
    )
    cb_reset_seconds = _parse_positive_float(
        lookup("ODIN_LLM_CB_RESET_SECONDS"), 30.0, "ODIN_LLM_CB_RESET_SECONDS", minimum=0.1
    )

    raw_embedding_provider = (
        _first_non_empty(
            overrides.get("ODIN_EMBEDDING_PROVIDER"),
            proc_env.get("ODIN_EMBEDDING_PROVIDER"),
            agent_env.get("ODIN_EMBEDDING_PROVIDER"),
            overrides.get("EMBEDDING_PROVIDER"),
            agent_env.get("EMBEDDING_PROVIDER"),
        )
        or "deterministic"
    ).lower()

    if raw_embedding_provider not in ("deterministic", "gemini", "local_openai"):
        raise AgentCoreConfigError(
            f"FAIL_CLOSED: unsupported ODIN_EMBEDDING_PROVIDER '{raw_embedding_provider}'"
        )
    embedding_provider: EmbeddingProviderName = raw_embedding_provider  # type: ignore[assignment]

    if embedding_provider == "gemini":
        default_embedding_model = "gemini-embedding-001"
        if not llm_api_key:
            raise AgentCoreConfigError(
                "FAIL_CLOSED: ODIN_LLM_API_KEY/LLM_API_KEY/GEMINI_API_KEY required for gemini embeddings"
            )
    elif embedding_provider == "local_openai":
        default_embedding_model = "nomic-embed-text"
        if not local_openai_base_url:
            raise AgentCoreConfigError(
                "FAIL_CLOSED: ODIN_LOCAL_OPENAI_BASE_URL required for local_openai embeddings"
            )
    else:
        default_embedding_model = "deterministic-384-v1"

    embedding_model = (
        _first_non_empty(
            lookup("ODIN_EMBEDDING_MODEL"),
            lookup("EMBEDDING_MODEL"),
        )
        or default_embedding_model
    )
    max_upload_bytes = _parse_positive_int(
        lookup("ODIN_MAX_UPLOAD_BYTES"),
        DEFAULT_MAX_UPLOAD_BYTES,
        "ODIN_MAX_UPLOAD_BYTES",
    )

    return AgentCoreConfig(
        host=host,
        port=port,
        obo_issuer=obo_issuer,
        obo_audience=obo_audience,
        obo_key_id=key_id,
        obo_public_key_pem=normalized_pem,
        obo_public_key=loaded_key,
        policy_engine_url=policy_engine_url,
        mcp_erp_url=mcp_erp_url,
        llm_provider=llm_provider,
        llm_planner_model=llm_planner_model,
        llm_verifier_model=llm_verifier_model,
        llm_api_key=llm_api_key,
        local_openai_base_url=local_openai_base_url,
        local_openai_api_key=local_openai_api_key,
        llm_timeout_seconds=llm_timeout_seconds,
        http_timeout_seconds=http_timeout_seconds,
        cb_failure_threshold=cb_failure_threshold,
        cb_reset_seconds=cb_reset_seconds,
        embedding_provider=embedding_provider,
        embedding_model=embedding_model,
        max_upload_bytes=max_upload_bytes,
    )
