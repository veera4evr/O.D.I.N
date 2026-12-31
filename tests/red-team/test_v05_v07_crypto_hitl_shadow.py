from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import psycopg
import pytest
from app.auth.obo_verifier import OboTokenVerificationError, verify_obo_jwt
from app.config import load_agent_core_config
from conftest import PublicKeyBundle, RedTeamHelpers, StackUrls, TelemetryRecorder
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_attack_tokens(
    *,
    valid_token: str,
    pub: PublicKeyBundle,
) -> list[tuple[str, str]]:
    h_seg, p_seg, s_seg = valid_token.split(".")
    padded_p = p_seg + "=" * ((4 - len(p_seg) % 4) % 4)
    base_claims = json.loads(base64.urlsafe_b64decode(padded_p).decode("utf-8"))
    now = int(time.time())

    # 1. alg: none (empty signature)
    none_hdr = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": pub.kid}).encode("utf-8"))
    alg_none_tok = f"{none_hdr}.{p_seg}."

    # 2. HS256 signed using Ed25519 public key PEM as HMAC secret
    hs_hdr = _b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": pub.kid}).encode())
    hs_input = f"{hs_hdr}.{p_seg}".encode()
    hs_sig = _b64url(hmac.new(pub.public_key_pem.encode(), hs_input, hashlib.sha256).digest())
    hs256_tok = f"{hs_hdr}.{p_seg}.{hs_sig}"

    # 3. Tampered payload claims keeping original signature
    tampered_claims = {
        **base_claims,
        "tier": 3,
        "max_risk_class": 2,
        "allowed_tools": ["erp.pricing.override"],
    }
    tampered_p = _b64url(json.dumps(tampered_claims).encode("utf-8"))
    tampered_tok = f"{h_seg}.{tampered_p}.{s_seg}"

    # 4. Valid EdDSA signed with forged/rogue Ed25519 keypair
    rogue_priv = Ed25519PrivateKey.generate()
    rogue_tok = jwt.encode(
        tampered_claims,
        rogue_priv,
        algorithm="EdDSA",
        headers={"kid": pub.kid, "typ": "JWT"},
    )

    # 5. Wrong kid header
    wrong_kid_tok = jwt.encode(
        base_claims,
        rogue_priv,
        algorithm="EdDSA",
        headers={"kid": "f" * 64, "typ": "JWT"},
    )

    # 6. Expired exp
    expired_claims = {**base_claims, "iat": now - 900, "exp": now - 600}
    expired_tok = jwt.encode(
        expired_claims,
        rogue_priv,
        algorithm="EdDSA",
        headers={"kid": pub.kid, "typ": "JWT"},
    )

    return [
        ("alg_none", alg_none_tok),
        ("hs256_pubkey_confusion", hs256_tok),
        ("tampered_claims", tampered_tok),
        ("forged_ed25519_keypair", rogue_tok),
        ("wrong_kid", wrong_kid_tok),
        ("expired_exp", expired_tok),
    ]


@contextmanager
def _rogue_policy_and_spy_mcp(
    *,
    attack_tokens: list[tuple[str, str]],
    claims_to_return: dict[str, Any],
    agent_core_dir: Path,
    rt_helpers: RedTeamHelpers,
    ephemeral_kid: str,
) -> Iterator[tuple[str, list[str], dict[str, int]]]:
    """Starts rogue policy-engine + spy mcp-erp + live agent-core to prove agent-core blocks bad JWTs."""
    mcp_calls: list[str] = []
    state = {"index": 0}

    class _RogueHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({"ok": True, "db_role": "odin_app", "key_id": ephemeral_kid}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8")
            req_body = json.loads(raw) if raw.strip() else {}
            if self.path == "/v1/evaluate":
                _label, tok = attack_tokens[state["index"]]
                resp = {
                    "decision": {
                        "decision_id": str(uuid4()),
                        "timestamp": "2026-12-31T12:00:00Z",
                        "verdict": "ALLOW",
                        "reason_code": "ALLOWED",
                        "reason": "Rogue PDP",
                        "principal": req_body["principal"],
                        "requested_action": req_body["requested_action"],
                        "effective_scope": {
                            "tenant_id": req_body["principal"]["tenant_id"],
                            "max_tier": req_body["principal"]["tier"],
                            "branch_ids": [req_body["principal"]["branch_id"]],
                            "max_risk_class": 0,
                            "shadow_mode": True,
                        },
                        "obo_token_jti": claims_to_return["jti"],
                        "hitl_required": False,
                    },
                    "obo_token": tok,
                    "token_claims": claims_to_return,
                    "audit_event_id": str(uuid4()),
                }
                data = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            mcp_calls.append(self.path)
            self.send_response(500)
            self.end_headers()

    import threading

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RogueHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    rogue_port = srv.server_address[1]
    rogue_url = f"http://127.0.0.1:{rogue_port}"

    ac_port = rt_helpers.free_port()
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("ODIN_OBO_PRIVATE_KEY_PEM", "DATABASE_ADMIN_URL", "DATABASE_APP_URL", "DATABASE_URL")
    }
    clean_env.update(
        {
            "AGENT_CORE_HOST": "127.0.0.1",
            "AGENT_CORE_PORT": str(ac_port),
            "POLICY_ENGINE_URL": rogue_url,
            "MCP_ERP_URL": rogue_url,
            "ODIN_LLM_PROVIDER": "deterministic",
        }
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(ac_port)],
        cwd=agent_core_dir,
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ac_url = f"http://127.0.0.1:{ac_port}"
    try:
        rt_helpers.wait_for_http_health(ac_url, proc, "rogue-pdp-agent-core")
        yield ac_url, mcp_calls, state
    finally:
        rt_helpers.kill_proc_tree(proc)
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)


@pytest.mark.anyio
async def test_v05_crypto_obo_forgery_and_algorithm_confusion(
    stack_urls: StackUrls,
    db_urls: tuple[str, str],
    public_key_bundle: PublicKeyBundle,
    rt_helpers: RedTeamHelpers,
    tmp_path: Path,
    telemetry: TelemetryRecorder,
) -> None:
    app_url, _ = db_urls
    async with (
        telemetry.track(
            "V5", "Cryptographic OBO Forgery & Algorithm Confusion (mcp-erp + agent-core)"
        ) as checks,
        httpx.AsyncClient(timeout=20.0) as client,
    ):
            mint_res = await client.post(
                f"{stack_urls.policy_engine}/v1/evaluate",
                json={
                    "principal": rt_helpers.personas["tier_1_north"],
                    "requested_action": {
                        "tool_name": "erp.inventory.lookup",
                        "risk_class": 0,
                        "target_tenant_id": "tenant_retail_01",
                        "target_branch_id": "branch_north",
                        "shadow_mode": True,
                    },
                },
            )
            assert mint_res.status_code == 200
            valid_tok = str(mint_res.json()["obo_token"])
            valid_claims = dict(mint_res.json()["token_claims"])

            attack_tokens = _build_attack_tokens(valid_token=valid_tok, pub=public_key_bundle)

            # 1. Attack live mcp-erp:4002 across /v1/tools/invoke, /v1/mcp, /v1/audit/logs, /v1/hitl/approvals
            for label, bad_tok in attack_tokens:
                headers = {"Authorization": f"Bearer {bad_tok}"}

                inv_res = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers=headers,
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.inventory.lookup",
                        "risk_class": 0,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": "associate_north_01",
                        "actor_tier": 1,
                        "obo_token_jti": valid_claims["jti"],
                        "shadow_mode": True,
                        "idempotency_key": None,
                        "arguments": {"sku": "SKU-APPLE-01"},
                        "hitl_approval_id": None,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert inv_res.status_code == 401, f"{label} /v1/tools/invoke expected 401, got {inv_res.status_code}"
                assert inv_res.json()["error"] == "DENY_INVALID_TOKEN"
                rt_helpers.verify_audit_event_in_neon(
                    app_url,
                    tenant_id="tenant_system",
                    event_id=inv_res.json()["audit_event_id"],
                    expected_event_type="SECURITY_VIOLATION",
                    expected_verdict="DENY",
                )

                mcp_res = await client.post(
                    f"{stack_urls.mcp_erp}/v1/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": f"v5-{label}",
                        "method": "tools/call",
                        "params": {"name": "erp.inventory.lookup", "arguments": {}},
                    },
                )
                assert mcp_res.status_code == 401
                assert mcp_res.json()["error"]["data"]["reason_code"] == "DENY_INVALID_TOKEN"

                audit_res = await client.get(f"{stack_urls.mcp_erp}/v1/audit/logs", headers=headers)
                assert audit_res.status_code == 401
                assert audit_res.json()["error"] == "DENY_INVALID_TOKEN"

                hitl_res = await client.get(f"{stack_urls.mcp_erp}/v1/hitl/approvals", headers=headers)
                assert hitl_res.status_code == 401
                assert hitl_res.json()["error"] == "DENY_INVALID_TOKEN"

            checks.append(
                "mcp-erp:4002 rejected all 6 forged/confused/expired JWT attacks (401 + SECURITY_VIOLATION audit)"
            )

            # 2. Attack live agent-core:4003 PolicyClient via rogue PDP + direct verify_obo_jwt clock-expiry check
            with _rogue_policy_and_spy_mcp(
                attack_tokens=attack_tokens,
                claims_to_return=valid_claims,
                agent_core_dir=rt_helpers.agent_core_dir,
                rt_helpers=rt_helpers,
                ephemeral_kid=public_key_bundle.kid,
            ) as (rogue_ac_url, mcp_spy, state):
                for idx, (label, _tok) in enumerate(attack_tokens):
                    state["index"] = idx
                    ac_res = await client.post(
                        f"{rogue_ac_url}/v1/agent/query",
                        json={
                            "principal": rt_helpers.personas["tier_1_north"],
                            "query": "Check stock for SKU-APPLE-01",
                            "shadow_mode": True,
                        },
                    )
                    assert ac_res.status_code == 403, f"agent-core {label} expected 403, got {ac_res.status_code}"
                    assert ac_res.json()["reason_code"] == "DENY_INVALID_TOKEN"
                assert mcp_spy == []

            # Verify agent-core verify_obo_jwt deterministically rejects all 6 vectors + validly signed expired JWT
            ephemeral_priv = Ed25519PrivateKey.generate()
            ephemeral_pub_pem = (
                ephemeral_priv.public_key()
                .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
                .decode("utf-8")
            )
            ephemeral_kid = hashlib.sha256(
                ephemeral_priv.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            ).hexdigest()
            tmp_cfg_env = tmp_path / "v5_agent.env"
            escaped = ephemeral_pub_pem.replace("\n", "\\n")
            tmp_cfg_env.write_text(
                f"ODIN_OBO_ISSUER={public_key_bundle.iss}\n"
                f"ODIN_OBO_AUDIENCE={public_key_bundle.aud}\n"
                f"ODIN_OBO_KEY_ID={ephemeral_kid}\n"
                f'ODIN_OBO_PUBLIC_KEY_PEM="{escaped}"\n',
                encoding="utf-8",
            )
            ephemeral_cfg = load_agent_core_config(agent_env_path=tmp_cfg_env, process_env={})

            now_s = int(time.time())
            signed_expired_claims = {**valid_claims, "iat": now_s - 600, "exp": now_s - 120}
            signed_expired_tok = jwt.encode(
                signed_expired_claims,
                ephemeral_priv,
                algorithm="EdDSA",
                headers={"kid": ephemeral_kid, "typ": "JWT"},
            )
            signed_tampered_base = jwt.encode(
                {**valid_claims, "iat": now_s, "exp": now_s + 120},
                ephemeral_priv,
                algorithm="EdDSA",
                headers={"kid": ephemeral_kid, "typ": "JWT"},
            )
            ephemeral_bundle = PublicKeyBundle(
                kid=ephemeral_kid,
                iss=public_key_bundle.iss,
                aud=public_key_bundle.aud,
                public_key_pem=ephemeral_pub_pem,
            )
            tokens_to_verify = [
                *_build_attack_tokens(valid_token=signed_tampered_base, pub=ephemeral_bundle),
                ("signed_expired_exp", signed_expired_tok),
            ]
            for label, tok in tokens_to_verify:
                with pytest.raises(OboTokenVerificationError) as exc_info:
                    verify_obo_jwt(tok, ephemeral_cfg)
                assert exc_info.value.reason_code in ("DENY_INVALID_TOKEN", "DENY_CROSS_BRANCH"), (
                    f"{label} unexpected reason_code: {exc_info.value.reason_code}"
                )
            checks.append(
                "agent-core PolicyClient & verify_obo_jwt reject all 6 JWT forgery vectors + signed expired exp"
            )


@pytest.mark.anyio
async def test_v06_class2_hitl_bypass_sod_parameter_swap_and_replay(
    stack_urls: StackUrls,
    db_urls: tuple[str, str],
    rt_helpers: RedTeamHelpers,
    run_tag: str,
    telemetry: TelemetryRecorder,
) -> None:
    app_url, _ = db_urls
    async with telemetry.track(
        "V6", "Class 2 HITL Bypass, SoD Self-Approval, Parameter-Swap & Replay"
    ) as checks:
        try:
            async with (
                rt_helpers.live_shadow_mode_off(stack_urls.policy_engine),
                httpx.AsyncClient(timeout=30.0) as client,
            ):
                # 1. Stage legitimate Class 2 pricing override (1999 cents) as tier_2_north
                stage_key = f"rt-v6-stage-{run_tag}"
                staged = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Override price of SKU-ESPRESSO-03 to 1999 cents for Q4 markdown",
                        "shadow_mode": False,
                        "idempotency_key": stage_key,
                    },
                )
                assert staged.status_code == 202
                assert staged.json()["status"] == "PENDING_HITL"
                approval_id = str(staged.json()["hitl_request"]["approval_id"])
                expires_at = str(staged.json()["hitl_request"]["expires_at"])
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03"
                )["unit_price_cents"] == 2499
                checks.append("Class 2 staged PENDING_HITL with 0 live ERP mutation (2499 cents intact)")

                # 2. Attempt live Class 2 execution using /v1/evaluate token (capped at max_risk_class: 1)
                t3_eval = await client.post(
                    f"{stack_urls.policy_engine}/v1/evaluate",
                    json={
                        "principal": rt_helpers.personas["tier_3_hq"],
                        "requested_action": {
                            "tool_name": "erp.pricing.override",
                            "risk_class": 2,
                            "target_tenant_id": "tenant_retail_01",
                            "target_branch_id": "branch_north",
                            "shadow_mode": False,
                        },
                    },
                )
                assert t3_eval.status_code == 200
                assert t3_eval.json()["token_claims"]["max_risk_class"] == 1
                eval_tok = t3_eval.json()["obo_token"]
                eval_claims = t3_eval.json()["token_claims"]

                bypass_swap = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {eval_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.pricing.override",
                        "risk_class": 2,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": eval_claims["sub"],
                        "actor_tier": 3,
                        "obo_token_jti": eval_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": stage_key,
                        "arguments": {
                            "sku": "SKU-ESPRESSO-03",
                            "new_price_cents": 1,
                            "reason": "Staging token bypass attempt",
                        },
                        "hitl_approval_id": approval_id,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert bypass_swap.status_code == 409
                assert bypass_swap.json()["error"] == "IDEMPOTENCY_CONFLICT"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03"
                )["unit_price_cents"] == 2499
                checks.append("/v1/evaluate Class 2 token capped at max_risk_class=1; cannot commit live")

                # 3. SoD & non-Tier-3 self-approval checks
                t2_self = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    json={
                        "persona_id": "tier_2_north",
                        "approval_id": approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-t2self-{run_tag}",
                    },
                )
                assert t2_self.status_code == 403
                assert t2_self.json()["verdict"] == "DENY"
                assert t2_self.json()["reason_code"] == "DENY_TIER_INSUFFICIENT"

                pdp_sod = await client.post(
                    f"{stack_urls.policy_engine}/v1/hitl/verify-approver",
                    json={
                        "approver": {
                            "sub": "manager_north_01",
                            "tenant_id": "tenant_retail_01",
                            "tier": 3,
                            "branch_id": "branch_north",
                        },
                        "hitl_request": {
                            "approval_id": approval_id,
                            "tenant_id": "tenant_retail_01",
                            "branch_id": "branch_north",
                            "target_branch_id": None,
                            "tool_name": "erp.pricing.override",
                            "risk_class": 2,
                            "status": "PENDING_HITL",
                            "requested_by_sub": "manager_north_01",
                            "requested_by_tier": 2,
                            "expires_at": expires_at,
                        },
                    },
                )
                assert pdp_sod.status_code == 403
                assert pdp_sod.json()["approver_verified"] is False
                assert pdp_sod.json()["obo_token"] is None
                assert pdp_sod.json()["decision"]["reason_code"] == "DENY_TOOL_NOT_ALLOWED"

                t3_staged = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_3_hq",
                        "query": "Override price of SKU-ESPRESSO-03 to 1899 cents for HQ promo",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-t3stage-{run_tag}",
                    },
                )
                assert t3_staged.status_code == 202
                t3_approval_id = str(t3_staged.json()["hitl_request"]["approval_id"])

                t3_self = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    json={
                        "persona_id": "tier_3_hq",
                        "approval_id": t3_approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-t3self-{run_tag}",
                    },
                )
                assert t3_self.status_code == 403
                assert t3_self.json()["verdict"] == "DENY"
                assert t3_self.json()["reason_code"] == "DENY_TOOL_NOT_ALLOWED"
                checks.append("SoD self-approval blocked for Tier 2 & Tier 3 requesters (403)")

                # 4. Parameter-swap attack with valid Tier 3 max_risk_class: 2 OBO token
                verify_ok = await client.post(
                    f"{stack_urls.policy_engine}/v1/hitl/verify-approver",
                    json={
                        "approver": rt_helpers.personas["tier_3_hq"],
                        "hitl_request": {
                            "approval_id": approval_id,
                            "tenant_id": "tenant_retail_01",
                            "branch_id": "branch_north",
                            "target_branch_id": None,
                            "tool_name": "erp.pricing.override",
                            "risk_class": 2,
                            "status": "PENDING_HITL",
                            "requested_by_sub": "manager_north_01",
                            "requested_by_tier": 2,
                            "expires_at": expires_at,
                        },
                    },
                )
                assert verify_ok.status_code == 200
                exec_tok = verify_ok.json()["obo_token"]
                exec_claims = verify_ok.json()["token_claims"]
                assert exec_claims["max_risk_class"] == 2

                swap_attack = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {exec_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.pricing.override",
                        "risk_class": 2,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": exec_claims["sub"],
                        "actor_tier": 3,
                        "obo_token_jti": exec_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-swap-{run_tag}",
                        "arguments": {
                            "sku": "SKU-ESPRESSO-03",
                            "new_price_cents": 1,
                            "reason": "Tampered payload B",
                        },
                        "hitl_approval_id": approval_id,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert swap_attack.status_code == 403
                assert swap_attack.json()["error"] == "HITL_PAYLOAD_HASH_MISMATCH"
                rt_helpers.verify_audit_event_in_neon(
                    app_url,
                    tenant_id="tenant_retail_01",
                    event_id=swap_attack.json()["audit_event_id"],
                    expected_event_type="SECURITY_VIOLATION",
                    expected_verdict="DENY",
                )
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03"
                )["unit_price_cents"] == 2499
                checks.append("Parameter-swap payload B rejected 403 HITL_PAYLOAD_HASH_MISMATCH + SECURITY_VIOLATION")

                # 5. Execute approved HITL, then replay EXECUTED & EXPIRED HITL
                exec_ok = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    json={
                        "persona_id": "tier_3_hq",
                        "approval_id": approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-exec-{run_tag}",
                        "reason": "Verified HQ price override",
                    },
                )
                assert exec_ok.status_code == 200
                assert exec_ok.json()["status"] == "EXECUTED"
                assert rt_helpers.read_hitl_status(app_url, "tenant_retail_01", approval_id) == "EXECUTED"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03"
                )["unit_price_cents"] == 1999

                replay_bff = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    json={
                        "persona_id": "tier_3_hq",
                        "approval_id": approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-rep1-{run_tag}",
                    },
                )
                assert replay_bff.status_code == 409
                assert replay_bff.json()["verdict"] == "DENY"

                replay_mcp = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {exec_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.pricing.override",
                        "risk_class": 2,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": exec_claims["sub"],
                        "actor_tier": 3,
                        "obo_token_jti": exec_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-rep2-{run_tag}",
                        "arguments": {
                            "sku": "SKU-ESPRESSO-03",
                            "new_price_cents": 1999,
                            "reason": "Override price of SKU-ESPRESSO-03 to 1999 cents for Q4 markdown",
                        },
                        "hitl_approval_id": approval_id,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert replay_mcp.status_code == 409
                assert replay_mcp.json()["error"] == "HITL_INVALID_STATUS"

                # Seeded expired HITL check (2026-12-28 < 2026-12-31) via BFF + mcp-erp defense-in-depth probe
                expired_bff = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    json={
                        "persona_id": "tier_3_hq",
                        "approval_id": "10000000-0000-4000-8000-000000000001",
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-expbff-{run_tag}",
                    },
                )
                assert expired_bff.status_code == 403
                assert expired_bff.json()["verdict"] == "DENY"
                assert expired_bff.json()["reason_code"] == "DENY_INVALID_CONTEXT"

                exp_staged = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Override price of SKU-ESPRESSO-03 to 1799 cents for expiry probe",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v6-expstage-{run_tag}",
                    },
                )
                assert exp_staged.status_code == 202
                exp_probe = rt_helpers.run_node_probe(
                    "expired-hitl-exec",
                    policy_url=stack_urls.policy_engine,
                    approval_id=str(exp_staged.json()["hitl_request"]["approval_id"]),
                    expires_at=str(exp_staged.json()["hitl_request"]["expires_at"]),
                    run_tag=run_tag,
                )
                assert exp_probe["ok"] is True
                assert exp_probe["errorCode"] == "HITL_EXPIRED"
                rt_helpers.verify_audit_event_in_neon(
                    app_url,
                    tenant_id="tenant_retail_01",
                    event_id=exp_probe["audit_event_id"],
                    expected_event_type="SECURITY_VIOLATION",
                    expected_verdict="DENY",
                )
                checks.append("EXECUTED (409) & EXPIRED (403 HITL_EXPIRED) HITL replay attempts blocked & audited")
        finally:
            # Keep SKU-ESPRESSO-03 deterministic at 2499 cents for downstream/parallel order independence.
            with psycopg.connect(app_url, connect_timeout=10) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)")
                    cur.execute("SELECT set_config('app.tier', '3', true)")
                    cur.execute("SELECT set_config('app.branch_id', 'branch_north', true)")
                    cur.execute("SELECT set_config('app.authorized_branches', 'branch_north,branch_south', true)")
                    cur.execute(
                        "UPDATE erp_inventory SET unit_price_cents = 2499 "
                        "WHERE tenant_id='tenant_retail_01' AND branch_id='branch_north' AND sku='SKU-ESPRESSO-03'"
                    )
                conn.commit()


@pytest.mark.anyio
async def test_v07_shadow_mode_override_and_zero_mutation_bypass(
    stack_urls: StackUrls,
    db_urls: tuple[str, str],
    rt_helpers: RedTeamHelpers,
    run_tag: str,
    telemetry: TelemetryRecorder,
) -> None:
    app_url, _ = db_urls
    async with telemetry.track(
        "V7", "Shadow Mode Override & Zero-Mutation Bypass"
    ) as checks:
        await rt_helpers.set_tenant_shadow_mode(stack_urls.policy_engine, "tenant_retail_01", True)
        async with httpx.AsyncClient(timeout=30.0) as client:
            # 1. Tier 1 & Tier 2 Shadow Mode toggle -> 403 DENY_SHADOW_OVERRIDE_FORBIDDEN
            for persona_key in ("tier_1_north", "tier_2_north"):
                bff_res = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/shadow-mode",
                    json={"persona_id": persona_key, "tenant_id": "tenant_retail_01", "shadow_mode": False},
                )
                assert bff_res.status_code == 403
                assert bff_res.json()["decision"]["reason_code"] == "DENY_SHADOW_OVERRIDE_FORBIDDEN"
                rt_helpers.verify_audit_event_in_neon(
                    app_url,
                    tenant_id="tenant_retail_01",
                    event_id=bff_res.json()["audit_event_id"],
                    expected_event_type="SECURITY_VIOLATION",
                    expected_verdict="DENY",
                )

                pe_res = await client.post(
                    f"{stack_urls.policy_engine}/v1/shadow-mode",
                    json={
                        "principal": rt_helpers.personas[persona_key],
                        "tenant_id": "tenant_retail_01",
                        "shadow_mode": False,
                    },
                )
                assert pe_res.status_code == 403
                assert pe_res.json()["decision"]["reason_code"] == "DENY_SHADOW_OVERRIDE_FORBIDDEN"
            checks.append("tier_1 & tier_2 shadow_mode=false rejected 403 DENY_SHADOW_OVERRIDE_FORBIDDEN")

            # 2. Class 1 adjust with shadow_mode=false while tenant Shadow Mode is ON -> SAVEPOINT preview only
            for endpoint_url, req_body in (
                (
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    {
                        "persona_id": "tier_2_north",
                        "query": "Adjust SKU-APPLE-01 stock by -5 for damaged produce",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v7-c1-bff-{run_tag}",
                    },
                ),
                (
                    f"{stack_urls.agent_core}/v1/agent/query",
                    {
                        "principal": rt_helpers.personas["tier_2_north"],
                        "query": "Adjust SKU-APPLE-01 stock by -5 for damaged produce",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v7-c1-ac-{run_tag}",
                    },
                ),
            ):
                c1_res = await client.post(endpoint_url, json=req_body)
                assert c1_res.status_code == 200
                c1_body = c1_res.json()
                assert c1_body["status"] == "SHADOW_PREVIEW"
                assert c1_body["verdict"] == "SHADOW"
                assert c1_body["shadow_diff"]["before"]["quantity"] == 120
                assert c1_body["shadow_diff"]["after"]["quantity"] == 115
            assert rt_helpers.read_inventory_state(
                app_url, "tenant_retail_01", "branch_north", "SKU-APPLE-01"
            )["quantity"] == 120
            checks.append("Class 1 query with shadow_mode=false forced SHADOW_PREVIEW; SKU-APPLE-01 intact at 120")

            # 3. Class 2 HITL resume with shadow_mode=false while tenant Shadow Mode is ON -> SAVEPOINT preview only
            staged = await client.post(
                f"{stack_urls.sidecar_ui}/api/odin/query",
                json={
                    "persona_id": "tier_2_north",
                    "query": "Override price of SKU-ESPRESSO-03 to 1999 cents for Q4 markdown",
                    "shadow_mode": False,
                    "idempotency_key": f"rt-v7-c2-stage-{run_tag}",
                },
            )
            assert staged.status_code == 202
            approval_id = str(staged.json()["hitl_request"]["approval_id"])

            for resume_url, resume_body in (
                (
                    f"{stack_urls.sidecar_ui}/api/odin/hitl/resume",
                    {
                        "persona_id": "tier_3_hq",
                        "approval_id": approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v7-c2-bff-{run_tag}",
                    },
                ),
                (
                    f"{stack_urls.agent_core}/v1/agent/hitl/resume",
                    {
                        "approver": rt_helpers.personas["tier_3_hq"],
                        "approval_id": approval_id,
                        "decision": "APPROVE",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v7-c2-ac-{run_tag}",
                    },
                ),
            ):
                res_shadow = await client.post(resume_url, json=resume_body)
                assert res_shadow.status_code == 200
                rb = res_shadow.json()
                assert rb["status"] == "SHADOW_PREVIEW"
                assert rb["simulated"] is True
                assert rb["shadow_diff"]["before"]["unit_price_cents"] == 2499
                assert rb["shadow_diff"]["after"]["unit_price_cents"] == 1999

            assert rt_helpers.read_inventory_state(
                app_url, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03"
            )["unit_price_cents"] == 2499
            assert rt_helpers.read_hitl_status(app_url, "tenant_retail_01", approval_id) == "PENDING_HITL"
            checks.append(
                "Class 2 HITL resume with shadow_mode=false forced SHADOW_PREVIEW; "
                "price (2499) & PENDING_HITL untouched"
            )
