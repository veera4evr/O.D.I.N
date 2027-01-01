from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from app.auth.obo_verifier import OboTokenVerificationError, verify_obo_jwt
from app.config import (
    AGENT_CORE_ROOT,
    AgentCoreConfigError,
    SecurityConfigViolation,
    load_agent_core_config,
)

REPO_ROOT = AGENT_CORE_ROOT.parents[1]
AGENT_ENV_PATH = AGENT_CORE_ROOT / ".env"


def _b64url(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _generate_ephemeral_pair() -> tuple[Ed25519PrivateKey, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
    spki_der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(spki_der).hexdigest()
    return priv, pub_pem, kid


def test_config_loads_public_key_only_and_defaults_deterministic(tmp_path: Path) -> None:
    # Real services/agent-core/.env must load valid public-key-only OBO material cleanly.
    live_cfg = load_agent_core_config(process_env={})
    assert "BEGIN PUBLIC KEY" in live_cfg.obo_public_key_pem
    assert len(live_cfg.obo_key_id) == 64

    # When no provider override exists in agent.env, root.env, or process_env, config defaults to deterministic.
    neutral_root = tmp_path / "neutral_root.env"
    neutral_root.write_text("POLICY_ENGINE_URL=http://127.0.0.1:4001\n", encoding="utf-8")
    neutral_agent = tmp_path / "neutral_agent.env"
    escaped_pub = live_cfg.obo_public_key_pem.replace("\n", "\\n")
    neutral_agent.write_text(
        f"ODIN_OBO_ISSUER={live_cfg.obo_issuer}\n"
        f"ODIN_OBO_AUDIENCE={live_cfg.obo_audience}\n"
        f"ODIN_OBO_KEY_ID={live_cfg.obo_key_id}\n"
        f'ODIN_OBO_PUBLIC_KEY_PEM="{escaped_pub}"\n',
        encoding="utf-8",
    )
    cfg = load_agent_core_config(
        agent_env_path=neutral_agent,
        root_env_path=neutral_root,
        process_env={},
    )
    assert cfg.llm_provider == "deterministic"
    assert "BEGIN PUBLIC KEY" in cfg.obo_public_key_pem
    assert len(cfg.obo_key_id) == 64

    # When ODIN_LLM_PROVIDER=gemini, verify expected defaults and configurable overrides
    gemini_cfg = load_agent_core_config(
        agent_env_path=neutral_agent,
        root_env_path=neutral_root,
        process_env={},
        env_overrides={
            "ODIN_LLM_PROVIDER": "gemini",
            "ODIN_LLM_API_KEY": "ephemeral-test-placeholder",
        },
    )
    assert gemini_cfg.llm_provider == "gemini"
    assert gemini_cfg.llm_planner_model == "gemini-4-hydrogen"
    assert gemini_cfg.llm_verifier_model == "gemini-3.5-flash-lite"

    # Gemini without API key fails closed
    root_no_key = tmp_path / "root.env"
    root_no_key.write_text("POLICY_ENGINE_URL=http://127.0.0.1:4001\n", encoding="utf-8")
    with pytest.raises(AgentCoreConfigError, match="required for gemini"):
        load_agent_core_config(
            agent_env_path=neutral_agent,
            root_env_path=root_no_key,
            process_env={},
            env_overrides={"ODIN_LLM_PROVIDER": "gemini"},
        )

    # Embedding defaults and validation
    assert cfg.embedding_provider == "deterministic"
    assert cfg.embedding_model == "deterministic-384-v1"
    assert cfg.max_upload_bytes == 5_242_880

    gem_emb_cfg = load_agent_core_config(
        agent_env_path=neutral_agent,
        root_env_path=neutral_root,
        process_env={},
        env_overrides={
            "ODIN_EMBEDDING_PROVIDER": "gemini",
            "ODIN_LLM_API_KEY": "ephemeral-test-placeholder",
        },
    )
    assert gem_emb_cfg.embedding_provider == "gemini"
    assert gem_emb_cfg.embedding_model == "gemini-embedding-001"

    with pytest.raises(AgentCoreConfigError, match="unsupported ODIN_EMBEDDING_PROVIDER"):
        load_agent_core_config(
            agent_env_path=neutral_agent,
            root_env_path=neutral_root,
            process_env={},
            env_overrides={"ODIN_EMBEDDING_PROVIDER": "unknown-provider"},
        )


def test_config_rejects_private_key_and_admin_db_url(tmp_path: Path) -> None:
    real_env = AGENT_ENV_PATH.read_text(encoding="utf-8")
    priv, _pub_pem, _kid = _generate_ephemeral_pair()
    priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
    escaped_priv = priv_pem.replace("\n", "\\n")

    # 1. ODIN_OBO_PRIVATE_KEY_PEM inside agent-core/.env
    bad_priv_env = tmp_path / "priv.env"
    bad_priv_env.write_text(f'{real_env}\nODIN_OBO_PRIVATE_KEY_PEM="{escaped_priv}"\n', encoding="utf-8")
    with pytest.raises(SecurityConfigViolation, match="ODIN_OBO_PRIVATE_KEY_PEM"):
        load_agent_core_config(agent_env_path=bad_priv_env, process_env={})

    # 2. DATABASE_ADMIN_URL inside agent-core/.env
    bad_admin_env = tmp_path / "admin.env"
    bad_admin_env.write_text(
        f"{real_env}\nDATABASE_ADMIN_URL=postgresql://neondb_owner:x@127.0.0.1:5432/neondb\n",
        encoding="utf-8",
    )
    with pytest.raises(SecurityConfigViolation, match="DATABASE_ADMIN_URL"):
        load_agent_core_config(agent_env_path=bad_admin_env, process_env={})

    # 3. DATABASE_APP_URL inside agent-core/.env (zero direct DB access)
    bad_app_db_env = tmp_path / "appdb.env"
    bad_app_db_env.write_text(
        f"{real_env}\nDATABASE_APP_URL=postgresql://odin_app:x@127.0.0.1:5432/neondb\n",
        encoding="utf-8",
    )
    with pytest.raises(SecurityConfigViolation, match="DATABASE_APP_URL"):
        load_agent_core_config(agent_env_path=bad_app_db_env, process_env={})

    # 4. Forbidden env vars passed via process environment
    with pytest.raises(SecurityConfigViolation, match="ODIN_OBO_PRIVATE_KEY_PEM"):
        load_agent_core_config(process_env={"ODIN_OBO_PRIVATE_KEY_PEM": priv_pem})

    with pytest.raises(SecurityConfigViolation, match="DATABASE_ADMIN_URL"):
        load_agent_core_config(process_env={"DATABASE_ADMIN_URL": "postgresql://neondb_owner:x@host/db"})

    # 5. Mismatched kid fails closed
    bad_kid_env = tmp_path / "badkid.env"
    lines = [
        f"ODIN_OBO_KEY_ID={'f' * 64}" if ln.startswith("ODIN_OBO_KEY_ID=") else ln
        for ln in real_env.splitlines()
    ]
    bad_kid_env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AgentCoreConfigError, match="ODIN_OBO_KEY_ID mismatch"):
        load_agent_core_config(agent_env_path=bad_kid_env, process_env={})


def test_app_source_has_zero_db_or_private_key_coupling() -> None:
    app_dir = AGENT_CORE_ROOT / "app"
    for py_file in app_dir.rglob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        assert "import psycopg" not in src, f"Direct psycopg import forbidden in {py_file}"
        assert "from psycopg" not in src, f"Direct psycopg import forbidden in {py_file}"
        assert "load_pem_private_key" not in src, f"Private key loader forbidden in {py_file}"
        assert "policy-engine/.env" not in src, f"Cross-service env read forbidden in {py_file}"


def test_local_pyjwt_eddsa_verification_fails_closed(tmp_path: Path) -> None:
    priv, pub_pem, kid = _generate_ephemeral_pair()
    escaped_pub = pub_pem.replace("\n", "\\n")
    env_file = tmp_path / "agent.env"
    env_file.write_text(
        f'ODIN_OBO_ISSUER=odin-policy-engine\n'
        f'ODIN_OBO_AUDIENCE=odin-mcp-erp\n'
        f'ODIN_OBO_KEY_ID={kid}\n'
        f'ODIN_OBO_PUBLIC_KEY_PEM="{escaped_pub}"\n',
        encoding="utf-8",
    )
    cfg = load_agent_core_config(agent_env_path=env_file, process_env={})

    now = int(time.time())
    claims = {
        "iss": "odin-policy-engine",
        "aud": "odin-mcp-erp",
        "sub": "associate_north_01",
        "tenant_id": "tenant_retail_01",
        "tier": 1,
        "branch_id": "branch_north",
        "authorized_branches": ["branch_north"],
        "allowed_tools": ["erp.docs.search"],
        "max_risk_class": 0,
        "shadow_mode": True,
        "jti": str(uuid4()),
        "iat": now,
        "exp": now + 120,
    }
    valid_jwt = jwt.encode(claims, priv, algorithm="EdDSA", headers={"kid": kid})

    verified = verify_obo_jwt(
        valid_jwt,
        cfg,
        expected_tenant_id="tenant_retail_01",
        expected_sub="associate_north_01",
        expected_tier=1,
        required_tool="erp.docs.search",
    )
    assert verified.tier == 1
    assert verified.tenant_id == "tenant_retail_01"

    # HS256 algorithm confusion using public key PEM fails closed
    h_seg, p_seg, s_seg = valid_jwt.split(".")
    hs_hdr = _b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    hs_sig = _b64url(hmac.new(pub_pem.encode("utf-8"), f"{hs_hdr}.{p_seg}".encode(), hashlib.sha256).digest())
    with pytest.raises(OboTokenVerificationError, match="Forbidden JWT algorithm"):
        verify_obo_jwt(f"{hs_hdr}.{p_seg}.{hs_sig}", cfg)

    # alg=none fails closed
    none_hdr = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": kid}).encode("utf-8"))
    with pytest.raises(OboTokenVerificationError, match="Forbidden JWT algorithm"):
        verify_obo_jwt(f"{none_hdr}.{p_seg}.{s_seg}", cfg)

    # Wrong kid fails closed
    bad_kid_jwt = jwt.encode(claims, priv, algorithm="EdDSA", headers={"kid": "0" * 64})
    with pytest.raises(OboTokenVerificationError, match="kid"):
        verify_obo_jwt(bad_kid_jwt, cfg)

    # Expired token fails closed
    expired_claims = {**claims, "iat": now - 300, "exp": now - 10}
    expired_jwt = jwt.encode(expired_claims, priv, algorithm="EdDSA", headers={"kid": kid})
    with pytest.raises(OboTokenVerificationError, match="verification failed"):
        verify_obo_jwt(expired_jwt, cfg)

    # Tampered payload fails signature
    tampered_payload = _b64url(json.dumps({**claims, "tier": 3, "max_risk_class": 2}).encode("utf-8"))
    with pytest.raises(OboTokenVerificationError, match="verification failed"):
        verify_obo_jwt(f"{h_seg}.{tampered_payload}.{s_seg}", cfg)

    # Unrequested tool scope fails closed
    with pytest.raises(OboTokenVerificationError, match="allowed_tools excludes"):
        verify_obo_jwt(valid_jwt, cfg, required_tool="erp.pricing.override")
    assert os.environ.get("ODIN_OBO_PRIVATE_KEY_PEM") is None
