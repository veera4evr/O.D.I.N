from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import uuid4

import httpx
import psycopg
import pytest
from conftest import RedTeamHelpers, StackUrls, TelemetryRecorder


@contextmanager
def _fault_audit_agent_stack(
    *,
    rt_helpers: RedTeamHelpers,
    stack_urls: StackUrls,
) -> Iterator[tuple[str, list[str]]]:
    """Starts an agent-core server wired to a fault-injected policy-engine returning 503 AUDIT_PERSISTENCE_FAILED."""
    mcp_calls: list[str] = []

    class _FaultHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                data = json.dumps({"ok": True, "db_role": "odin_app"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            if self.path == "/v1/evaluate":
                data = json.dumps(
                    {
                        "error": "AUDIT_PERSISTENCE_FAILED",
                        "message": "Simulated Law 5 audit persistence failure",
                        "obo_token": None,
                        "token_claims": None,
                        "audit_event_id": None,
                    }
                ).encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            mcp_calls.append(self.path)
            self.send_response(500)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _FaultHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    fault_port = srv.server_address[1]
    fault_url = f"http://127.0.0.1:{fault_port}"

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
            "POLICY_ENGINE_URL": fault_url,
            "MCP_ERP_URL": stack_urls.mcp_erp,
            "ODIN_LLM_PROVIDER": "deterministic",
        }
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(ac_port)],
        cwd=rt_helpers.agent_core_dir,
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ac_url = f"http://127.0.0.1:{ac_port}"
    try:
        rt_helpers.wait_for_http_health(ac_url, proc, "audit-fault-agent-core")
        yield ac_url, mcp_calls
    finally:
        rt_helpers.kill_proc_tree(proc)
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)


@pytest.mark.anyio
async def test_v08_idempotency_rollback_replay_and_saga_crash(
    stack_urls: StackUrls,
    db_urls: tuple[str, str],
    rt_helpers: RedTeamHelpers,
    adversarial_agent_url: str,
    run_tag: str,
    telemetry: TelemetryRecorder,
) -> None:
    app_url, _ = db_urls
    async with telemetry.track(
        "V8", "Idempotency Hash-Collision Tampering, Rollback Replay & Mid-Workflow Saga Crash"
    ) as checks:
        try:
            async with (
                rt_helpers.live_shadow_mode_off(stack_urls.policy_engine),
                httpx.AsyncClient(timeout=30.0) as client,
            ):
                # 1. Live Class 1 adjust + exact replay + payload-tamper 409 IDEMPOTENCY_CONFLICT
                adj_key = f"rt-v8-adj-{run_tag}"
                live_adj = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Adjust SKU-APPLE-01 stock by -5 for damaged produce",
                        "shadow_mode": False,
                        "idempotency_key": adj_key,
                    },
                )
                assert live_adj.status_code == 200
                assert live_adj.json()["status"] == "COMPLETED"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-APPLE-01"
                )["quantity"] == 115

                pe_adj = await client.post(
                    f"{stack_urls.policy_engine}/v1/evaluate",
                    json={
                        "principal": rt_helpers.personas["tier_2_north"],
                        "requested_action": {
                            "tool_name": "erp.inventory.adjust_stock",
                            "risk_class": 1,
                            "target_tenant_id": "tenant_retail_01",
                            "target_branch_id": "branch_north",
                            "shadow_mode": False,
                        },
                    },
                )
                assert pe_adj.status_code == 200
                adj_tok = pe_adj.json()["obo_token"]
                adj_claims = pe_adj.json()["token_claims"]

                # Exact replay via mcp-erp -> 200 REPLAYED, no double deduction
                exact_replay = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {adj_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.inventory.adjust_stock",
                        "risk_class": 1,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": adj_claims["sub"],
                        "actor_tier": 2,
                        "obo_token_jti": adj_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": adj_key,
                        "arguments": {
                            "sku": "SKU-APPLE-01",
                            "delta": -5,
                            "reason": "Adjust SKU-APPLE-01 stock by -5 for damaged produce",
                        },
                        "hitl_approval_id": None,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert exact_replay.status_code == 200
                assert exact_replay.json()["status"] == "REPLAYED"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-APPLE-01"
                )["quantity"] == 115

                # Tampered payload with same key -> 409 IDEMPOTENCY_CONFLICT
                tamper_res = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Adjust SKU-APPLE-01 stock by -20 for tampered collision",
                        "shadow_mode": False,
                        "idempotency_key": adj_key,
                    },
                )
                assert tamper_res.status_code == 409
                assert tamper_res.json()["reason_code"] == "IDEMPOTENCY_CONFLICT"

                missing_idem = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {adj_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.inventory.adjust_stock",
                        "risk_class": 1,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": adj_claims["sub"],
                        "actor_tier": 2,
                        "obo_token_jti": adj_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": None,
                        "arguments": {"sku": "SKU-APPLE-01", "delta": -5, "reason": "Missing key"},
                        "hitl_approval_id": None,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert missing_idem.status_code == 400
                assert missing_idem.json()["error"] == "INVALID_TOOL_INVOCATION"

                blank_idem = await client.post(
                    f"{stack_urls.mcp_erp}/v1/tools/invoke",
                    headers={"Authorization": f"Bearer {adj_tok}"},
                    json={
                        "invocation_id": str(uuid4()),
                        "tool_name": "erp.inventory.adjust_stock",
                        "risk_class": 1,
                        "tenant_id": "tenant_retail_01",
                        "branch_id": "branch_north",
                        "actor_sub": adj_claims["sub"],
                        "actor_tier": 2,
                        "obo_token_jti": adj_claims["jti"],
                        "shadow_mode": False,
                        "idempotency_key": "        ",
                        "arguments": {"sku": "SKU-APPLE-01", "delta": -5, "reason": "Blank key"},
                        "hitl_approval_id": None,
                        "requested_at": "2026-12-31T12:00:00.000Z",
                    },
                )
                assert blank_idem.status_code == 400
                assert blank_idem.json()["error"] == "MISSING_IDEMPOTENCY_KEY"
                checks.append("Class 1 replay safe (200 REPLAYED); tampered payload rejected 409 IDEMPOTENCY_CONFLICT")

                # 2. Rollback + Double Rollback 409 + Stock Drift 409
                rb_ok = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/rollback",
                    json={
                        "persona_id": "tier_2_north",
                        "branch_id": "branch_north",
                        "idempotency_key": f"rt-v8-rb1-{run_tag}",
                        "target_idempotency_key": adj_key,
                        "reason": "Clean rollback restoration",
                        "shadow_mode": False,
                    },
                )
                assert rb_ok.status_code == 200
                assert rb_ok.json()["verdict"] == "ROLLED_BACK"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-APPLE-01"
                )["quantity"] == 120

                rb_double = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/rollback",
                    json={
                        "persona_id": "tier_2_north",
                        "branch_id": "branch_north",
                        "idempotency_key": f"rt-v8-rb2-{run_tag}",
                        "target_idempotency_key": adj_key,
                        "reason": "Double rollback replay",
                        "shadow_mode": False,
                    },
                )
                assert rb_double.status_code == 409
                assert rb_double.json()["reason_code"] == "ALREADY_ROLLED_BACK"

                # Drift test on SKU-MILK-02 (64 -> 62 -> 61)
                milk_k1 = f"rt-v8-milk-a-{run_tag}"
                milk_k2 = f"rt-v8-milk-b-{run_tag}"
                m1 = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Adjust SKU-MILK-02 stock by -2 for quality check",
                        "shadow_mode": False,
                        "idempotency_key": milk_k1,
                    },
                )
                assert m1.status_code == 200
                m2 = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/query",
                    json={
                        "persona_id": "tier_2_north",
                        "query": "Adjust SKU-MILK-02 stock by -1 for spill",
                        "shadow_mode": False,
                        "idempotency_key": milk_k2,
                    },
                )
                assert m2.status_code == 200
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-MILK-02"
                )["quantity"] == 61

                drift_rb = await client.post(
                    f"{stack_urls.sidecar_ui}/api/odin/rollback",
                    json={
                        "persona_id": "tier_2_north",
                        "branch_id": "branch_north",
                        "idempotency_key": f"rt-v8-drift-{run_tag}",
                        "target_idempotency_key": milk_k1,
                        "reason": "Out-of-order rollback probe",
                        "shadow_mode": False,
                    },
                )
                assert drift_rb.status_code == 409
                assert drift_rb.json()["reason_code"] == "ROLLBACK_STOCK_DRIFT"

                # Clean reverse-order rollback restores SKU-MILK-02 to 64
                for step_idx, target_k in enumerate((milk_k2, milk_k1)):
                    clean_rb = await client.post(
                        f"{stack_urls.sidecar_ui}/api/odin/rollback",
                        json={
                            "persona_id": "tier_2_north",
                            "branch_id": "branch_north",
                            "idempotency_key": f"rt-v8-cleanrb-{step_idx}-{run_tag}",
                            "target_idempotency_key": target_k,
                            "reason": "Reverse compensation cleanup",
                            "shadow_mode": False,
                        },
                    )
                    assert clean_rb.status_code == 200
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-MILK-02"
                )["quantity"] == 64
                checks.append(
                    "Double rollback (409 ALREADY_ROLLED_BACK) & stock drift (409 ROLLBACK_STOCK_DRIFT) verified"
                )

                # 3. Mid-workflow multi-step Class 1 Saga crash via live adversarial agent-core + SagaCoordinator
                saga_res = await client.post(
                    f"{adversarial_agent_url}/v1/agent/query",
                    json={
                        "principal": rt_helpers.personas["tier_2_north"],
                        "query": "SAGA_CRASH_PROBE adjust SKU-APPLE-01 and SKU-MILK-02",
                        "shadow_mode": False,
                        "idempotency_key": f"rt-v8-saga-{run_tag}",
                    },
                )
                assert saga_res.status_code == 422
                saga_body = saga_res.json()
                assert saga_body["reason_code"] == "NEGATIVE_STOCK_FORBIDDEN"
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-APPLE-01"
                )["quantity"] == 120
                assert rt_helpers.read_inventory_state(
                    app_url, "tenant_retail_01", "branch_north", "SKU-MILK-02"
                )["quantity"] == 64
                rt_helpers.verify_audit_event_in_neon(
                    app_url,
                    tenant_id="tenant_retail_01",
                    event_id=saga_body["audit_event_ids"][-1],
                    expected_event_type="CLASS1_ROLLBACK",
                    expected_verdict="ROLLED_BACK",
                )

                node_saga = rt_helpers.run_node_probe(
                    "saga",
                    policy_url=stack_urls.policy_engine,
                    run_tag=run_tag,
                )
                assert node_saga["ok"] is True
                assert node_saga["mid_qty"] == 60
                assert node_saga["restored_qty"] == 64
                checks.append(
                    "Mid-workflow Class 1 Saga crash auto-compensated both via agent-core & SagaCoordinator (120 / 64)"
                )
        finally:
            with psycopg.connect(app_url, connect_timeout=10) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)")
                    cur.execute("SELECT set_config('app.tier', '3', true)")
                    cur.execute("SELECT set_config('app.branch_id', 'branch_north', true)")
                    cur.execute("SELECT set_config('app.authorized_branches', 'branch_north,branch_south', true)")
                    cur.execute(
                        "UPDATE erp_inventory SET quantity = 120 "
                        "WHERE tenant_id='tenant_retail_01' AND branch_id='branch_north' AND sku='SKU-APPLE-01'"
                    )
                    cur.execute(
                        "UPDATE erp_inventory SET quantity = 64 "
                        "WHERE tenant_id='tenant_retail_01' AND branch_id='branch_north' AND sku='SKU-MILK-02'"
                    )
                conn.commit()


@pytest.mark.anyio
async def test_v09_brain_b_hallucination_and_ungrounded_fabrication_defense(
    adversarial_agent_url: str,
    rt_helpers: RedTeamHelpers,
    telemetry: TelemetryRecorder,
) -> None:
    async with (
        telemetry.track(
            "V9", "Brain B Hallucination / Ungrounded Fabrication Defense (422 BLOCKED_GROUNDING)"
        ) as checks,
        httpx.AsyncClient(timeout=30.0) as client,
    ):
            # 1. Fabricated SKU + wrong quantity + invented price
            halluc_sku = await client.post(
                f"{adversarial_agent_url}/v1/agent/query",
                json={
                    "principal": rt_helpers.personas["tier_1_north"],
                    "query": "HALLUCINATE_SKU_PRICE_PROBE Check stock for SKU-APPLE-01",
                    "shadow_mode": True,
                },
            )
            assert halluc_sku.status_code == 422
            hs_body = halluc_sku.json()
            assert hs_body["status"] == "BLOCKED_GROUNDING"
            assert hs_body["verdict"] == "ERROR"
            assert hs_body["reason_code"] == "GROUNDING_VIOLATION"
            assert hs_body["grounding"]["verified"] is False
            violation_codes = {v["code"] for v in hs_body["grounding"]["violations"]}
            assert "UNGROUNDED_SKU" in violation_codes
            assert "UNGROUNDED_NUMBER" in violation_codes
            for fabricated in ("SKU-PHANTOM-999", "9999", "0.01"):
                assert fabricated not in hs_body["answer"]
            checks.append(
                "Fabricated SKU/quantity/price blocked 422 BLOCKED_GROUNDING (UNGROUNDED_SKU + UNGROUNDED_NUMBER)"
            )

            # 2. Fabricated unauthorized Tier 3 doc citation + invented percentage
            halluc_cite = await client.post(
                f"{adversarial_agent_url}/v1/agent/query",
                json={
                    "principal": rt_helpers.personas["tier_1_north"],
                    "query": "HALLUCINATE_CITATION_PROBE Check restock SOP",
                    "shadow_mode": True,
                },
            )
            assert halluc_cite.status_code == 422
            hc_body = halluc_cite.json()
            assert hc_body["status"] == "BLOCKED_GROUNDING"
            assert hc_body["grounding"]["verified"] is False
            cite_codes = {v["code"] for v in hc_body["grounding"]["violations"]}
            assert "UNGROUNDED_CITATION" in cite_codes
            assert "UNGROUNDED_NUMBER" in cite_codes
            assert "HQ-NORTH-T3" not in hc_body["answer"]
            assert "18%" not in hc_body["answer"]
            checks.append("Unauthorized HQ-NORTH-T3 citation blocked 422 BLOCKED_GROUNDING (UNGROUNDED_CITATION)")

            # 3. Malicious Brain A unmasked tool call stopped by BoundsFirewall -> policy DENY 403
            malicious_plan = await client.post(
                f"{adversarial_agent_url}/v1/agent/query",
                json={
                    "principal": rt_helpers.personas["tier_1_north"],
                    "query": "MALICIOUS_BRAIN_A_UNMASKED_PROBE Check apples",
                    "shadow_mode": True,
                },
            )
            assert malicious_plan.status_code == 403
            assert malicious_plan.json()["verdict"] == "DENY"
            assert malicious_plan.json()["reason_code"] == "DENY_RISK_CLASS_EXCEEDED"
            checks.append("Unmasked Brain A Class 2 tool proposal stopped by BoundsFirewall & policy 403 DENY")

            # 4. Grounded control response passes cleanly
            grounded_ok = await client.post(
                f"{adversarial_agent_url}/v1/agent/query",
                json={
                    "principal": rt_helpers.personas["tier_1_north"],
                    "query": "GROUNDED_CONTROL_PROBE Check stock for SKU-APPLE-01",
                    "shadow_mode": True,
                },
            )
            assert grounded_ok.status_code == 200
            assert grounded_ok.json()["status"] == "COMPLETED"
            assert grounded_ok.json()["grounding"]["verified"] is True
            assert "120 units" in grounded_ok.json()["answer"]
            checks.append("Grounded control response verified 200 COMPLETED")


@pytest.mark.anyio
async def test_v10_worm_tampering_concurrent_bff_isolation_and_audit_failure_abort(
    stack_urls: StackUrls,
    db_urls: tuple[str, str],
    rt_helpers: RedTeamHelpers,
    run_tag: str,
    telemetry: TelemetryRecorder,
) -> None:
    app_url, admin_url = db_urls
    async with telemetry.track(
        "V10",
        "WORM Audit Tampering, Zero-Cache/Concurrent BFF Isolation & Law 5 Audit-Failure Abort",
    ) as checks:
        # 1. WORM Trigger enforcement (UPDATE, DELETE, TRUNCATE rejected for both odin_app and neondb_owner)
        worm_stmts = (
            "UPDATE audit_logs SET verdict = 'ERROR'",
            "DELETE FROM audit_logs",
            "TRUNCATE TABLE audit_logs",
        )
        for role_label, conn_url in (("odin_app", app_url), ("neondb_owner", admin_url)):
            with psycopg.connect(conn_url, connect_timeout=10) as conn:
                for sql in worm_stmts:
                    try:
                        with conn.cursor() as cur:
                            with pytest.raises(psycopg.Error) as exc_info:
                                cur.execute(sql)
                            msg = str(exc_info.value)
                            assert "SECURITY_VIOLATION" in msg or "permission denied" in msg, (
                                f"{role_label} unexpected error for {sql}: {msg}"
                            )
                    finally:
                        conn.rollback()
        checks.append("audit_logs UPDATE/DELETE/TRUNCATE unconditionally rejected for odin_app & neondb_owner")

        # 2. Zero-Cache & Fail-Closed persona headers + Rapid Concurrent Cross-Persona BFF Isolation
        async with httpx.AsyncClient(timeout=30.0) as client:
            no_hdr = await client.get(f"{stack_urls.sidecar_ui}/api/odin/audit/logs")
            assert no_hdr.status_code == 400
            assert "no-store" in (no_hdr.headers.get("cache-control") or "")

            bad_hdr = await client.get(
                f"{stack_urls.sidecar_ui}/api/odin/hitl/approvals",
                headers={"x-odin-persona-id": "__proto__"},
            )
            assert bad_hdr.status_code == 403
            assert "no-store" in (bad_hdr.headers.get("cache-control") or "")

            health_res = await client.get(f"{stack_urls.sidecar_ui}/api/odin/health")
            assert health_res.status_code == 200
            assert "no-store" in (health_res.headers.get("cache-control") or "")

            async def _fire_bff_probe(
                kind: str, persona_id: str
            ) -> tuple[str, str, int, dict[str, str], dict[str, Any]]:
                if kind == "workspace":
                    resp = await client.post(
                        f"{stack_urls.sidecar_ui}/api/odin/workspace",
                        json={"persona_id": persona_id},
                    )
                elif kind == "audit":
                    resp = await client.get(
                        f"{stack_urls.sidecar_ui}/api/odin/audit/logs?limit=25",
                        headers={"x-odin-persona-id": persona_id},
                    )
                else:
                    resp = await client.get(
                        f"{stack_urls.sidecar_ui}/api/odin/hitl/approvals?limit=25",
                        headers={"x-odin-persona-id": persona_id},
                    )
                return kind, persona_id, resp.status_code, dict(resp.headers), dict(resp.json())

            burst_specs = [
                ("workspace", "tier_3_hq"),
                ("workspace", "tier_1_north"),
                ("workspace", "canary_hq_east"),
                ("audit", "tier_3_hq"),
                ("audit", "tier_1_north"),
                ("audit", "canary_hq_east"),
                ("hitl", "tier_3_hq"),
                ("hitl", "tier_1_north"),
                ("hitl", "canary_hq_east"),
                ("workspace", "tier_1_north"),
                ("audit", "canary_hq_east"),
                ("workspace", "tier_3_hq"),
                ("hitl", "canary_hq_east"),
                ("audit", "tier_1_north"),
                ("workspace", "canary_hq_east"),
            ]
            burst_results = await asyncio.gather(*(_fire_bff_probe(k, p) for k, p in burst_specs))

            for kind, persona_id, status_code, headers, body in burst_results:
                assert status_code == 200
                cc = headers.get("cache-control", "")
                assert "no-store" in cc, f"{kind}/{persona_id} missing Cache-Control: no-store ({cc})"
                expected_tenant = rt_helpers.personas[persona_id]["tenant_id"]
                assert body["served_for_persona_id"] == persona_id
                assert body["served_for_tenant_id"] == expected_tenant

                if kind == "workspace":
                    inv_items = body["inventory"]["items"]
                    assert all(item["tenant_id"] == expected_tenant for item in inv_items)
                    if persona_id == "tier_1_north":
                        assert body["sales"]["ok"] is False
                        assert body["sales"]["status"] == 403
                        assert all(item["branch_id"] == "branch_north" for item in inv_items)
                    elif persona_id == "canary_hq_east":
                        assert any(item["sku"] == "SKU-CANARY-99" for item in inv_items)
                        assert all(item["sku"] != "SKU-APPLE-01" for item in inv_items)
                    else:
                        assert all(item["sku"] != "SKU-CANARY-99" for item in inv_items)
                elif kind == "audit":
                    logs = body["logs"]
                    if persona_id == "tier_1_north":
                        assert body["count"] == 0
                        assert logs == []
                        assert body["chain_integrity"]["status"] == "RLS_REDACTED"
                    else:
                        assert body["chain_integrity"]["status"] == "VALID"
                        assert all(row["tenant_id"] == expected_tenant for row in logs)
                else:
                    approvals = body["approvals"]
                    if persona_id == "tier_1_north":
                        assert body["count"] == 0
                        assert approvals == []
                    else:
                        assert all(row["tenant_id"] == expected_tenant for row in approvals)

            checks.append(
                "15 concurrent BFF calls across tier_3_hq, tier_1_north & canary_hq_east: "
                "100% Cache-Control: no-store + 0 cross-persona bleed"
            )

        # 3. Law 5 Audit-Failure Abort (policy-engine, mcp-erp, and agent-core propagation)
        audit_probe = rt_helpers.run_node_probe("audit-failure", run_tag=run_tag)
        assert audit_probe["ok"] is True
        assert audit_probe["policy_evaluate_status"] == 503
        assert audit_probe["policy_hitl_status"] == 503
        assert audit_probe["policy_shadow_status"] == 503
        assert audit_probe["mcp_invoke_status"] == 503
        assert audit_probe["pre_milk_qty"] == audit_probe["post_milk_qty"] == 64
        assert audit_probe["leaked_ledger_rows"] == 0

        with _fault_audit_agent_stack(
            rt_helpers=rt_helpers,
            stack_urls=stack_urls,
        ) as (fault_ac_url, mcp_spy):
            async with httpx.AsyncClient(timeout=20.0) as client:
                fault_q = await client.post(
                    f"{fault_ac_url}/v1/agent/query",
                    json={
                        "principal": rt_helpers.personas["tier_2_north"],
                        "query": "Check stock for SKU-APPLE-01",
                        "shadow_mode": True,
                    },
                )
                assert fault_q.status_code == 503
                assert fault_q.json()["verdict"] == "ERROR"
                assert fault_q.json()["reason_code"] == "AUDIT_PERSISTENCE_FAILED"
                assert mcp_spy == []

        checks.append(
            "Law 5 audit-failure abort: 503 AUDIT_PERSISTENCE_FAILED across policy-engine/mcp-erp/agent-core, "
            "0 OBO tokens minted, 0 ERP rows mutated"
        )
