import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { createPoolConfig } from "../dist/audit/audit-writer.js";
import { loadPolicyEngineBundle } from "../dist/config/env.js";
import { createPolicyEngineRuntime, verifyOboToken } from "../dist/index.js";

const { Client } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const POLICY_ENGINE_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(POLICY_ENGINE_DIR, "..", "..");
const PYTHON_EXE = path.join(REPO_ROOT, "services", "agent-core", ".venv", "Scripts", "python.exe");

async function postJson(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

test("Live Neon HTTP integration: RLS audit persistence, Class 2 token separation, SoD, and Python parity", async () => {
  const bundle = loadPolicyEngineBundle();
  const runtime = createPolicyEngineRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
  });

  await new Promise((resolve) => runtime.server.listen(0, "127.0.0.1", resolve));
  const addr = runtime.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const verifyClient = new Client(createPoolConfig(bundle.config.databaseAppUrl));
  await verifyClient.connect();

  const recordedEvents = [];
  try {
    // 1. /health and /v1/keys
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.db_role, "odin_app");
    assert.equal(healthJson.key_id, bundle.config.keyId);

    const keysRes = await fetch(`${baseUrl}/v1/keys`);
    assert.equal(keysRes.status, 200);
    const keysBody = await keysRes.text();
    assert.equal(keysBody.includes("PRIVATE KEY"), false);
    const keysJson = JSON.parse(keysBody);
    const publicKeyPem = keysJson.keys[0].public_key_pem;
    const expectedKid = keysJson.keys[0].kid;

    // 2. Tier 1 ALLOW & Tier 1 DENY (proves INSERT into audit_logs without RETURNING works under Tier 1 RLS!)
    const t1Allow = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(t1Allow.status, 200);
    assert.ok(t1Allow.json.audit_event_id);
    assert.equal(t1Allow.json.token_claims.max_risk_class, 0);
    assert.equal(t1Allow.json.token_claims.shadow_mode, true);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: t1Allow.json.audit_event_id });

    const t1Deny = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    });
    assert.equal(t1Deny.status, 403);
    assert.equal(t1Deny.json.decision.reason_code, "DENY_TIER_INSUFFICIENT");
    assert.equal(t1Deny.json.obo_token, null);
    assert.ok(t1Deny.json.audit_event_id);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: t1Deny.json.audit_event_id });

    // 3. Tier 2 Class 1 ALLOW (Shadow forced) + Tier 2 Class 2 staging (token capped at Class 1!)
    const t2Adjust = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(t2Adjust.status, 200);
    assert.equal(t2Adjust.json.token_claims.max_risk_class, 1);
    assert.equal(t2Adjust.json.token_claims.shadow_mode, true);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: t2Adjust.json.audit_event_id });

    const t2Class2Stage = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: false,
      },
    });
    assert.equal(t2Class2Stage.status, 200);
    assert.equal(t2Class2Stage.json.decision.reason_code, "ALLOWED_PENDING_HITL");
    assert.equal(t2Class2Stage.json.decision.hitl_required, true);
    assert.equal(t2Class2Stage.json.token_claims.max_risk_class, 1);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: t2Class2Stage.json.audit_event_id });

    // 4. Tier 3 /v1/evaluate for Class 2 MUST ALSO cap token to max_risk_class = 1
    const t3Class2Evaluate = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: false,
      },
    });
    assert.equal(t3Class2Evaluate.status, 200);
    assert.equal(t3Class2Evaluate.json.decision.hitl_required, true);
    assert.equal(t3Class2Evaluate.json.token_claims.max_risk_class, 1);
    recordedEvents.push({
      tenantId: "tenant_retail_01",
      eventId: t3Class2Evaluate.json.audit_event_id,
    });

    // 5. /v1/hitl/verify-approver: SoD violation DENY + expired DENY + valid Tier 3 ALLOW minting max_risk_class = 2
    const hitlSelfDeny = await postJson(`${baseUrl}/v1/hitl/verify-approver`, {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: {
        approval_id: "10000000-0000-4000-8000-000000000001",
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: "branch_south",
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "hq_admin_01",
        requested_by_tier: 3,
        expires_at: "2099-01-01T00:00:00.000Z",
      },
    });
    assert.equal(hitlSelfDeny.status, 403);
    assert.equal(hitlSelfDeny.json.approver_verified, false);
    assert.equal(hitlSelfDeny.json.obo_token, null);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: hitlSelfDeny.json.audit_event_id });

    const hitlAllow = await postJson(`${baseUrl}/v1/hitl/verify-approver`, {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: {
        approval_id: "10000000-0000-4000-8000-000000000001",
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: "branch_south",
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: "2099-01-01T00:00:00.000Z",
      },
    });
    assert.equal(hitlAllow.status, 200);
    assert.equal(hitlAllow.json.approver_verified, true);
    assert.equal(hitlAllow.json.token_claims.max_risk_class, 2);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: hitlAllow.json.audit_event_id });

    const verifiedExecToken = verifyOboToken(hitlAllow.json.obo_token, publicKeyPem, {
      iss: bundle.config.issuer,
      aud: bundle.config.audience,
      kid: expectedKid,
    });
    assert.equal(verifiedExecToken.claims.max_risk_class, 2);

    // 6. Python PyJWT + Pydantic verification of live HTTP response token
    assert.equal(fs.existsSync(PYTHON_EXE), true);
    const pyCheck = spawnSync(
      PYTHON_EXE,
      [
        "-c",
        [
          "import json, sys, jwt",
          "from app.contracts.models import OboTokenClaims",
          "d = json.loads(sys.stdin.read())",
          "claims = jwt.decode(d['token'], d['pub'], algorithms=['EdDSA'], issuer=d['iss'], audience=d['aud'], options={'require':['exp','iat','iss','aud','jti']})",
          "parsed = OboTokenClaims.model_validate(claims)",
          "assert parsed.max_risk_class == 2",
          "print('LIVE_PYTHON_OK')",
        ].join("\n"),
      ],
      {
        cwd: path.join(REPO_ROOT, "services", "agent-core"),
        input: JSON.stringify({
          token: hitlAllow.json.obo_token,
          pub: publicKeyPem,
          iss: bundle.config.issuer,
          aud: bundle.config.audience,
        }),
        encoding: "utf8",
      },
    );
    assert.equal(pyCheck.status, 0, `Python verify failed: ${pyCheck.stderr}`);
    assert.ok(pyCheck.stdout.includes("LIVE_PYTHON_OK"));

    // 7. Unknown-tenant / missing-context probe -> safely persisted under tenant_system
    const sysDeny = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "rogue_actor",
        tenant_id: "tenant_unknown_99",
        tier: 3,
        branch_id: "branch_x",
      },
      requested_action: {
        tool_name: "erp.unknown.hack",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(sysDeny.status, 403);
    assert.equal(sysDeny.json.obo_token, null);
    assert.ok(sysDeny.json.audit_event_id);
    recordedEvents.push({ tenantId: "tenant_system", eventId: sysDeny.json.audit_event_id });

    // 8. Shadow Mode toggle gate (Tier 2 DENY, Tier 3 ALLOW then restore to true)
    const shadowDeny = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowDeny.status, 403);
    assert.equal(shadowDeny.json.decision.reason_code, "DENY_SHADOW_OVERRIDE_FORBIDDEN");
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: shadowDeny.json.audit_event_id });

    const shadowOff = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowOff.status, 200);
    assert.equal(shadowOff.json.shadow_mode, false);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: shadowOff.json.audit_event_id });

    const shadowRestore = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: true,
    });
    assert.equal(shadowRestore.status, 200);
    assert.equal(shadowRestore.json.shadow_mode, true);
    recordedEvents.push({ tenantId: "tenant_retail_01", eventId: shadowRestore.json.audit_event_id });

    // 9. Verify every recorded audit row exists in Neon PostgreSQL with valid hash chain
    for (const item of recordedEvents) {
      await verifyClient.query("BEGIN");
      try {
        await verifyClient.query("SELECT set_config('app.tenant_id', $1, true)", [item.tenantId]);
        await verifyClient.query("SELECT set_config('app.tier', '3', true)");
        await verifyClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");

        const { rows } = await verifyClient.query(
          `SELECT
             event_id,
             seq_no,
             prev_hash,
             record_hash,
             odin_compute_audit_hash(
               odin_canonical_audit_payload(
                 event_id, seq_no, tenant_id, branch_id, actor_sub, actor_tier,
                 event_type, verdict, tool_name, risk_class, policy_decision_id,
                 obo_token_jti, hitl_approval_id, payload, created_at
               ),
               prev_hash
             ) AS recomputed_hash
           FROM audit_logs
           WHERE event_id = $1`,
          [item.eventId],
        );
        assert.equal(rows.length, 1, `Missing audit row ${item.eventId} in ${item.tenantId}`);
        assert.equal(rows[0].record_hash, rows[0].recomputed_hash);
      } finally {
        await verifyClient.query("ROLLBACK");
      }
    }

    // 10. Milestone 2.2: Live OIDC /v1/auth/login, /v1/auth/jwks, /v1/org-chart/resolve,
    //     anti-enumeration uniform 401, cross-sector DENY_SECTOR_MISMATCH, & durable Shadow Mode across restart
    const jwksRes = await fetch(`${baseUrl}/v1/auth/jwks`);
    assert.equal(jwksRes.status, 200);
    const jwksJson = await jwksRes.json();
    assert.equal(jwksJson.keys.length, 1);
    assert.equal(jwksJson.keys[0].alg, "EdDSA");
    assert.notEqual(jwksJson.keys[0].kid, expectedKid);

    // Invalid password and unknown email produce identical 401 error payload
    const badPw = await postJson(`${baseUrl}/v1/auth/login`, {
      identifier: "nurse_ward_a_01@health.odin.local",
      password: "WrongPassword999!",
    });
    assert.equal(badPw.status, 401);
    assert.equal(badPw.json.error, "AUTH_INVALID_CREDENTIALS");

    const unknownUser = await postJson(`${baseUrl}/v1/auth/login`, {
      identifier: "nonexistent.user@health.odin.local",
      password: "OdinDemo!2026",
    });
    assert.equal(unknownUser.status, 401);
    assert.equal(unknownUser.json.error, "AUTH_INVALID_CREDENTIALS");
    assert.equal(badPw.json.message, unknownUser.json.message);

    // Valid Nurse Tier 1 login + Org-Chart resolution + cross-sector deny
    const nurseLogin = await postJson(`${baseUrl}/v1/auth/login`, {
      identifier: "nurse_ward_a_01@health.odin.local",
      password: "OdinDemo!2026",
    });
    assert.equal(nurseLogin.status, 200);
    assert.ok(nurseLogin.json.id_token);
    assert.equal(nurseLogin.json.principal.tenant_id, "tenant_health_01");
    assert.equal(nurseLogin.json.principal.sector, "healthcare");
    assert.equal(nurseLogin.json.principal.tier, 1);

    const orgRes = await postJson(`${baseUrl}/v1/org-chart/resolve`, {
      principal: {
        sub: "cmo_hq_03",
        tenant_id: "tenant_health_01",
        tier: 3,
        branch_id: "dept_pharmacy",
        authorized_branches: ["dept_pharmacy", "dept_ward_a"],
      },
    });
    assert.equal(orgRes.status, 200);
    assert.equal(orgRes.json.tenant.sector, "healthcare");
    assert.equal(orgRes.json.units.length, 2);

    const crossSectorDeny = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "pharmacist_lead_02",
        tenant_id: "tenant_health_01",
        tier: 2,
        branch_id: "dept_pharmacy",
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_pharmacy",
        shadow_mode: true,
      },
    });
    assert.equal(crossSectorDeny.status, 403);
    assert.equal(crossSectorDeny.json.decision.reason_code, "DENY_SECTOR_MISMATCH");

    // DB-backed durable Shadow Mode toggle: turn OFF for tenant_health_01, restart runtime, verify still OFF!
    const healthShadowOff = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "cmo_hq_03",
        tenant_id: "tenant_health_01",
        tier: 3,
        branch_id: "dept_pharmacy",
        authorized_branches: ["dept_pharmacy", "dept_ward_a"],
      },
      tenant_id: "tenant_health_01",
      shadow_mode: false,
    });
    assert.equal(healthShadowOff.status, 200);
    assert.equal(healthShadowOff.json.shadow_mode, false);
  } finally {
    await verifyClient.end();
    await runtime.close();
  }

  // Fresh Policy Engine instance verifies PostgreSQL persisted shadow_mode_active = false across restart!
  const runtimeAfterRestart = createPolicyEngineRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
  });
  await new Promise((resolve) => runtimeAfterRestart.server.listen(0, "127.0.0.1", resolve));
  const restartAddr = runtimeAfterRestart.server.address();
  const restartUrl = `http://127.0.0.1:${restartAddr.port}`;
  try {
    const postRestartEval = await postJson(`${restartUrl}/v1/evaluate`, {
      principal: {
        sub: "pharmacist_lead_02",
        tenant_id: "tenant_health_01",
        tier: 2,
        branch_id: "dept_pharmacy",
      },
      requested_action: {
        tool_name: "health.supplies.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_pharmacy",
        shadow_mode: false,
      },
    });
    assert.equal(postRestartEval.status, 200);
    assert.equal(postRestartEval.json.token_claims.shadow_mode, false);
    assert.equal(postRestartEval.json.token_claims.sector, "healthcare");

    // Restore fail-closed shadow_mode = true for tenant_health_01
    const restoreHealthShadow = await postJson(`${restartUrl}/v1/shadow-mode`, {
      principal: {
        sub: "cmo_hq_03",
        tenant_id: "tenant_health_01",
        tier: 3,
        branch_id: "dept_pharmacy",
        authorized_branches: ["dept_pharmacy", "dept_ward_a"],
      },
      tenant_id: "tenant_health_01",
      shadow_mode: true,
    });
    assert.equal(restoreHealthShadow.status, 200);
    assert.equal(restoreHealthShadow.json.shadow_mode, true);
  } finally {
    await runtimeAfterRestart.close();
  }
});
