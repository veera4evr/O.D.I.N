import base64
import hashlib
import hmac
import json
import subprocess
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from dotenv import dotenv_values

REPO_ROOT = Path(__file__).resolve().parents[3]
AGENT_ENV_PATH = REPO_ROOT / "services" / "agent-core" / ".env"
MCP_ENV_PATH = REPO_ROOT / "services" / "mcp-erp" / ".env"
ROOT_ENV_PATH = REPO_ROOT / ".env"


def _compute_kid(public_pem: str) -> str:
    key = load_pem_public_key(public_pem.encode("utf-8"))
    assert isinstance(key, Ed25519PublicKey)
    spki_der = key.public_bytes(encoding=Encoding.DER, format=PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki_der).hexdigest()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_env_key_isolation_and_pem_parsing() -> None:
    agent_env = dotenv_values(AGENT_ENV_PATH)
    mcp_env = dotenv_values(MCP_ENV_PATH)
    root_env = dotenv_values(ROOT_ENV_PATH)

    assert not agent_env.get("ODIN_OBO_PRIVATE_KEY_PEM"), "agent-core must never hold private key"
    assert not mcp_env.get("ODIN_OBO_PRIVATE_KEY_PEM"), "mcp-erp must never hold private key"
    assert not root_env.get("ODIN_OBO_PRIVATE_KEY_PEM"), "root .env must never hold private key"

    pub_pem = agent_env.get("ODIN_OBO_PUBLIC_KEY_PEM")
    assert pub_pem is not None and "BEGIN PUBLIC KEY" in pub_pem
    assert "\n" in pub_pem, "Single-line escaped PEM must parse into real newlines via python-dotenv"
    assert agent_env.get("ODIN_OBO_KEY_ID") == _compute_kid(pub_pem)


def test_cross_runtime_eddsa_verify_and_fail_closed() -> None:
    agent_env = dotenv_values(AGENT_ENV_PATH)
    pub_pem = agent_env["ODIN_OBO_PUBLIC_KEY_PEM"]
    expected_kid = agent_env["ODIN_OBO_KEY_ID"]
    issuer = agent_env.get("ODIN_OBO_ISSUER", "odin-policy-engine")
    audience = agent_env.get("ODIN_OBO_AUDIENCE", "odin-mcp-erp")
    assert pub_pem is not None and expected_kid is not None

    proc = subprocess.run(
        ["node", str(REPO_ROOT / "scripts" / "verify-bootstrap.mjs"), "--emit-test-jwt"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    token = proc.stdout.strip()

    header = jwt.get_unverified_header(token)
    assert header["alg"] == "EdDSA"
    assert header["kid"] == expected_kid

    decoded = jwt.decode(
        token,
        pub_pem,
        algorithms=["EdDSA"],
        issuer=issuer,
        audience=audience,
        options={"require": ["exp", "iat", "iss", "aud", "jti"]},
    )
    assert decoded["tenant_id"] == "tenant_retail_01"
    assert decoded["tier"] == 1
    assert decoded["branch_id"] == "branch_north"

    # Negative check 1: Tampered payload fails signature check
    h_part, p_part, s_part = token.split(".")
    padded = p_part + "=" * ((4 - len(p_part) % 4) % 4)
    tampered_claims = json.loads(base64.urlsafe_b64decode(padded))
    tampered_claims["tier"] = 3
    tampered_token = f"{h_part}.{_b64url(json.dumps(tampered_claims).encode('utf-8'))}.{s_part}"
    with pytest.raises(jwt.InvalidTokenError):
        jwt.decode(tampered_token, pub_pem, algorithms=["EdDSA"], issuer=issuer, audience=audience)

    # Negative check 2: HS256 algorithm confusion fails closed
    hs256_header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": expected_kid}).encode("utf-8"))
    hs256_signing_input = f"{hs256_header}.{p_part}".encode()
    hs256_sig = _b64url(hmac.new(pub_pem.encode("utf-8"), hs256_signing_input, hashlib.sha256).digest())
    hs256_token = f"{hs256_header}.{p_part}.{hs256_sig}"
    with pytest.raises(jwt.InvalidTokenError):
        jwt.decode(hs256_token, pub_pem, algorithms=["EdDSA"], issuer=issuer, audience=audience)

    # Negative check 3: alg=none fails closed
    none_header = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": expected_kid}).encode("utf-8"))
    with pytest.raises(jwt.InvalidTokenError):
        jwt.decode(f"{none_header}.{p_part}.", pub_pem, algorithms=["EdDSA"], issuer=issuer, audience=audience)
