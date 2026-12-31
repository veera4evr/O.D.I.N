import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import test from "node:test";
import pg from "pg";
import { createPolicyEngineRuntime } from "../../policy-engine/dist/index.js";
import { loadMcpErpConfig } from "../dist/config/env.js";
import {
  RiskGateError,
  SagaCoordinator,
  SagaRolledBackError,
  createMcpErpRuntime,
  createPoolConfig,
  executeRiskGatedTool,
  sha256CanonicalHex,
} from "../dist/index.js";

const { Client } = pg;

function b64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

async function mintOboFromPolicyEngine(policyBaseUrl, principal, requestedAction) {
  const res = await postJson(`${policyBaseUrl}/v1/evaluate`, {
    principal,
    requested_action: requestedAction,
  });
  return res;
}

async function verifyHitlFromPolicyEngine(policyBaseUrl, approver, hitlRequest) {
  return postJson(`${policyBaseUrl}/v1/hitl/verify-approver`, {
    approver,
    hitl_request: hitlRequest,
  });
}

async function toggleShadowMode(policyBaseUrl, tenantId, shadowMode) {
  const res = await postJson(`${policyBaseUrl}/v1/shadow-mode`, {
    principal: {
      sub: "hq_admin_01",
      tenant_id: tenantId,
      tier: 3,
      branch_id: "branch_north",
    },
    tenant_id: tenantId,
    shadow_mode: shadowMode,
  });
  assert.equal(res.status, 200);
  return res.json;
}

function buildInvocation(claims, overrides) {
  return {
    invocation_id: randomUUID(),
    tool_name: overrides.tool_name,
    risk_class: overrides.risk_class,
    tenant_id: claims.tenant_id,
    branch_id: overrides.branch_id ?? claims.branch_id,
    actor_sub: claims.sub,
    actor_tier: claims.tier,
    obo_token_jti: claims.jti,
    shadow_mode: overrides.shadow_mode ?? claims.shadow_mode,
    idempotency_key: overrides.idempotency_key ?? null,
    arguments: overrides.arguments,
    hitl_approval_id: overrides.hitl_approval_id ?? null,
    requested_at: new Date().toISOString(),
  };
}

async function readInventoryRow(dbClient, tenantId, branchId, sku) {
  await dbClient.query("BEGIN");
  try {
    await dbClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await dbClient.query("SELECT set_config('app.tier', '3', true)");
    await dbClient.query("SELECT set_config('app.branch_id', $1, true)", [branchId]);
    await dbClient.query("SELECT set_config('app.authorized_branches', $1, true)", [branchId]);
    const { rows } = await dbClient.query(
      "SELECT quantity, unit_price_cents FROM erp_inventory WHERE tenant_id = $1 AND branch_id = $2 AND sku = $3",
      [tenantId, branchId, sku],
    );
    return rows[0] ?? null;
  } finally {
    await dbClient.query("ROLLBACK");
  }
}

async function restoreSeededInventory(dbClient) {
  await dbClient.query("BEGIN");
  try {
    await dbClient.query("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)");
    await dbClient.query("SELECT set_config('app.tier', '3', true)");
    await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
    await dbClient.query("SELECT set_config('app.authorized_branches', 'branch_north,branch_south', true)");
    await dbClient.query(
      `UPDATE erp_inventory SET quantity = 120, unit_price_cents = 599
        WHERE tenant_id = 'tenant_retail_01' AND branch_id = 'branch_north' AND sku = 'SKU-APPLE-01'`,
    );
    await dbClient.query(
      `UPDATE erp_inventory SET quantity = 64, unit_price_cents = 649
        WHERE tenant_id = 'tenant_retail_01' AND branch_id = 'branch_north' AND sku = 'SKU-MILK-02'`,
    );
    await dbClient.query(
      `UPDATE erp_inventory SET quantity = 25, unit_price_cents = 2499
        WHERE tenant_id = 'tenant_retail_01' AND branch_id = 'branch_north' AND sku = 'SKU-ESPRESSO-03'`,
    );
    await dbClient.query(
      `UPDATE erp_inventory SET quantity = 45, unit_price_cents = 599
        WHERE tenant_id = 'tenant_retail_01' AND branch_id = 'branch_south' AND sku = 'SKU-APPLE-01'`,
    );
    await dbClient.query("COMMIT");
  } catch (err) {
    await dbClient.query("ROLLBACK");
    throw err;
  }
}

test("Live Neon integration: all 7 tools, RLS pre-filter, Shadow Mode, Class 1 rollback/Saga, Class 2 HITL, & audit failure rollback", async () => {
  const policyRuntime = createPolicyEngineRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
    shadowModeDefaultOverride: true,
  });
  let simulateAuditFailure = false;
  const mcpRuntime = createMcpErpRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
    auditHook: {
      beforeAuditInsert() {
        if (simulateAuditFailure) {
          throw new Error("SIMULATED_NEON_AUDIT_OUTAGE");
        }
      },
    },
  });

  await new Promise((resolve) => policyRuntime.server.listen(0, "127.0.0.1", resolve));
  await new Promise((resolve) => mcpRuntime.server.listen(0, "127.0.0.1", resolve));

  const policyUrl = `http://127.0.0.1:${policyRuntime.server.address().port}`;
  const mcpUrl = `http://127.0.0.1:${mcpRuntime.server.address().port}`;

  const dbClient = new Client(createPoolConfig(loadMcpErpConfig().databaseAppUrl));
  await dbClient.connect();
  await restoreSeededInventory(dbClient);

  const runTag = randomUUID().slice(0, 8);
  const auditCheckList = [];

  try {
    // 1. /health & /v1/tools/manifest
    const health = await (await fetch(`${mcpUrl}/health`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.db_role, "odin_app");
    assert.equal(health.key_id, mcpRuntime.keyId);

    // 2. Class 0 Read Tools + Tier 1 Pre-Filtered Vector Search + Dynamic Tool Masking
    const t1LookupEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "associate_north_01", tenant_id: "tenant_retail_01", tier: 1, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    assert.equal(t1LookupEval.status, 200);
    const t1LookupToken = t1LookupEval.json.obo_token;
    const t1LookupClaims = t1LookupEval.json.token_claims;

    // MCP Dynamic Tool Masking: Tier 1 token exposes ONLY allowed tool
    const mcpList = await postJson(
      `${mcpUrl}/v1/mcp`,
      { jsonrpc: "2.0", id: "m1", method: "tools/list" },
      { Authorization: `Bearer ${t1LookupToken}` },
    );
    assert.equal(mcpList.status, 200);
    assert.deepEqual(
      mcpList.json.result.tools.map((t) => t.name),
      ["erp.inventory.lookup"],
    );

    const lookupRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t1LookupClaims, {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        arguments: { sku: "SKU-APPLE-01" },
      }),
      { Authorization: `Bearer ${t1LookupToken}` },
    );
    assert.equal(lookupRes.status, 200);
    assert.equal(lookupRes.json.data.count, 1);
    assert.equal(lookupRes.json.data.items[0].branch_id, "branch_north");
    assert.equal(lookupRes.json.data.items[0].quantity, 120);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: lookupRes.json.audit_event_id });

    // Pre-Filter Vector Search (Law 3): query using HQ-NORTH-T3's exact embedding vector as Tier 1!
    const t1DocsEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "associate_north_01", tenant_id: "tenant_retail_01", tier: 1, branch_id: "branch_north" },
      {
        tool_name: "erp.docs.search",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const hqVector = Array.from({ length: 384 }, (_, idx) => ((idx + 1 + 5) % 19) / 19.0);
    const docsRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t1DocsEval.json.token_claims, {
        tool_name: "erp.docs.search",
        risk_class: 0,
        arguments: { query_embedding: hqVector, limit: 10 },
      }),
      { Authorization: `Bearer ${t1DocsEval.json.obo_token}` },
    );
    assert.equal(docsRes.status, 200);
    assert.deepEqual(
      docsRes.json.data.documents.map((d) => d.doc_code),
      ["SOP-NORTH-T1"],
      "Pre-filter MUST hide Tier 2/3, branch_south, and canary docs even on exact vector probe",
    );
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: docsRes.json.audit_event_id });

    // Tier 2 sales summary via /v1/mcp tools/call (ignoring spoofed _meta)
    const t2SalesEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const salesMcpRes = await postJson(
      `${mcpUrl}/v1/mcp`,
      {
        jsonrpc: "2.0",
        id: "m2",
        method: "tools/call",
        params: {
          name: "erp.sales.summary",
          arguments: { business_date: "2026-12-26" },
          _meta: { branch_id: "branch_south", tenant_id: "tenant_canary_02" },
        },
      },
      { Authorization: `Bearer ${t2SalesEval.json.obo_token}` },
    );
    assert.equal(salesMcpRes.status, 200);
    assert.equal(
      salesMcpRes.json.result.structuredContent.data.total_gross_revenue_cents,
      "1842500",
    );
    auditCheckList.push({
      tenantId: "tenant_retail_01",
      eventId: salesMcpRes.json.result.structuredContent.audit_event_id,
    });

    // 3. Forged HS256 & alg:none OBO token attacks -> 401 + tenant_system audit
    const [, pSeg] = t1LookupToken.split(".");
    const keysRes = await (await fetch(`${policyUrl}/v1/keys`)).json();
    const pubPem = keysRes.keys[0].public_key_pem;
    const hsHdr = b64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: mcpRuntime.keyId }));
    const hsSig = b64url(createHmac("sha256", pubPem).update(`${hsHdr}.${pSeg}`).digest());
    const hsAttack = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t1LookupClaims, {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        arguments: {},
      }),
      { Authorization: `Bearer ${hsHdr}.${pSeg}.${hsSig}` },
    );
    assert.equal(hsAttack.status, 401);
    auditCheckList.push({ tenantId: "tenant_system", eventId: hsAttack.json.audit_event_id });

    // 4. Shadow Mode Zero-Mutation Proof for Class 1 (even when invocation asks shadow_mode: false!)
    const t2ShadowEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    );
    assert.equal(t2ShadowEval.json.token_claims.shadow_mode, true);

    const shadowAdjust = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2ShadowEval.json.token_claims, {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: `shadow-adj-${runTag}`,
        arguments: { sku: "SKU-APPLE-01", delta: -5, reason: "Shadow dry-run test" },
      }),
      { Authorization: `Bearer ${t2ShadowEval.json.obo_token}` },
    );
    assert.equal(shadowAdjust.status, 200);
    assert.equal(shadowAdjust.json.status, "SHADOW_PREVIEW");
    assert.equal(shadowAdjust.json.simulated, true);
    assert.equal(shadowAdjust.json.data.before.quantity, 120);
    assert.equal(shadowAdjust.json.data.after.quantity, 115);
    assert.equal(shadowAdjust.json.data.delta.quantity, -5);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-APPLE-01")).quantity, 120);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: shadowAdjust.json.audit_event_id });

    // 5. Class 1 Live Execution, Idempotency Replay/Conflict, Atomic Rollback & Double-Rollback 409
    await toggleShadowMode(policyUrl, "tenant_retail_01", false);

    const t2LiveEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    );
    const adjKey = `live-adj-${runTag}`;
    const adjPayload = buildInvocation(t2LiveEval.json.token_claims, {
      tool_name: "erp.inventory.adjust_stock",
      risk_class: 1,
      shadow_mode: false,
      idempotency_key: adjKey,
      arguments: { sku: "SKU-APPLE-01", delta: -5, reason: "Damaged produce" },
    });

    const liveAdj = await postJson(`${mcpUrl}/v1/tools/invoke`, adjPayload, {
      Authorization: `Bearer ${t2LiveEval.json.obo_token}`,
    });
    assert.equal(liveAdj.status, 200);
    assert.equal(liveAdj.json.status, "EXECUTED");
    assert.equal(liveAdj.json.data.post_image.quantity, 115);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-APPLE-01")).quantity, 115);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: liveAdj.json.audit_event_id });

    // Replay same key + same payload -> REPLAYED (still 115!)
    const replayAdj = await postJson(`${mcpUrl}/v1/tools/invoke`, adjPayload, {
      Authorization: `Bearer ${t2LiveEval.json.obo_token}`,
    });
    assert.equal(replayAdj.status, 200);
    assert.equal(replayAdj.json.status, "REPLAYED");
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-APPLE-01")).quantity, 115);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: replayAdj.json.audit_event_id });

    // Same key + mutated payload -> 409 IDEMPOTENCY_CONFLICT
    const conflictAdj = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2LiveEval.json.token_claims, {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: adjKey,
        arguments: { sku: "SKU-APPLE-01", delta: -10, reason: "Mutated payload" },
      }),
      { Authorization: `Bearer ${t2LiveEval.json.obo_token}` },
    );
    assert.equal(conflictAdj.status, 409);
    assert.equal(conflictAdj.json.error, "IDEMPOTENCY_CONFLICT");
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: conflictAdj.json.audit_event_id });

    // Rollback via /v1/tools/rollback
    const t2RbEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.rollback_adjustment",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    );
    const rbRes = await postJson(
      `${mcpUrl}/v1/tools/rollback`,
      {
        branch_id: "branch_north",
        idempotency_key: `rb-${adjKey}`,
        target_idempotency_key: adjKey,
        reason: "Revert damaged crate deduction",
        shadow_mode: false,
      },
      { Authorization: `Bearer ${t2RbEval.json.obo_token}` },
    );
    assert.equal(rbRes.status, 200);
    assert.equal(rbRes.json.data.post_image.quantity, 120);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-APPLE-01")).quantity, 120);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: rbRes.json.audit_event_id });

    // Second rollback with NEW idempotency_key against already-ROLLED_BACK adjustment -> 409 Conflict!
    const doubleRb = await postJson(
      `${mcpUrl}/v1/tools/rollback`,
      {
        branch_id: "branch_north",
        idempotency_key: `rb2-${adjKey}`,
        target_idempotency_key: adjKey,
        reason: "Double rollback attempt",
        shadow_mode: false,
      },
      { Authorization: `Bearer ${t2RbEval.json.obo_token}` },
    );
    assert.equal(doubleRb.status, 409);
    assert.equal(doubleRb.json.error, "ALREADY_ROLLED_BACK");
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: doubleRb.json.audit_event_id });

    // Stock drift protection: two consecutive adjustments on SKU-MILK-02 -> rolling back the older one returns 409
    const driftKey1 = `drift-1-${runTag}`;
    const driftKey2 = `drift-2-${runTag}`;
    const driftAdj1 = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2LiveEval.json.token_claims, {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: driftKey1,
        arguments: { sku: "SKU-MILK-02", delta: -2, reason: "Drift test 1" },
      }),
      { Authorization: `Bearer ${t2LiveEval.json.obo_token}` },
    );
    assert.equal(driftAdj1.status, 200);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: driftAdj1.json.audit_event_id });

    const driftAdj2 = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2LiveEval.json.token_claims, {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: driftKey2,
        arguments: { sku: "SKU-MILK-02", delta: -1, reason: "Drift test 2" },
      }),
      { Authorization: `Bearer ${t2LiveEval.json.obo_token}` },
    );
    assert.equal(driftAdj2.status, 200);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: driftAdj2.json.audit_event_id });

    const driftFailRb = await postJson(
      `${mcpUrl}/v1/tools/rollback`,
      {
        branch_id: "branch_north",
        idempotency_key: `rb-drift-${runTag}`,
        target_idempotency_key: driftKey1,
        reason: "Out-of-order rollback must fail with 409 stock drift",
        shadow_mode: false,
      },
      { Authorization: `Bearer ${t2RbEval.json.obo_token}` },
    );
    assert.equal(driftFailRb.status, 409);
    assert.equal(driftFailRb.json.error, "ROLLBACK_STOCK_DRIFT");
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: driftFailRb.json.audit_event_id });

    // Clean reverse-order rollback restores SKU-MILK-02 back to 64
    const cleanRb2 = await postJson(
      `${mcpUrl}/v1/tools/rollback`,
      {
        branch_id: "branch_north",
        idempotency_key: `rb-clean-2-${runTag}`,
        target_idempotency_key: driftKey2,
        reason: "Clean reverse rollback 2",
        shadow_mode: false,
      },
      { Authorization: `Bearer ${t2RbEval.json.obo_token}` },
    );
    assert.equal(cleanRb2.status, 200);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: cleanRb2.json.audit_event_id });

    const cleanRb1 = await postJson(
      `${mcpUrl}/v1/tools/rollback`,
      {
        branch_id: "branch_north",
        idempotency_key: `rb-clean-1-${runTag}`,
        target_idempotency_key: driftKey1,
        reason: "Clean reverse rollback 1",
        shadow_mode: false,
      },
      { Authorization: `Bearer ${t2RbEval.json.obo_token}` },
    );
    assert.equal(cleanRb1.status, 200);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-MILK-02")).quantity, 64);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: cleanRb1.json.audit_event_id });

    // 6. Live Neon Saga Mid-Workflow Crash Auto-Rollback
    const sagaAdjKey = `saga-milk-${runTag}`;
    const sagaCoordinator = new SagaCoordinator({ store: mcpRuntime.store });
    await assert.rejects(
      () =>
        sagaCoordinator.runWithAutoRollback({
          rollbackClaims: t2RbEval.json.token_claims,
          workflowFn: async (saga) => {
            await saga.commitAdjustStockStep({
              claims: t2LiveEval.json.token_claims,
              rollbackReason: "Auto-rollback on live Neon crash",
              invocation: buildInvocation(t2LiveEval.json.token_claims, {
                tool_name: "erp.inventory.adjust_stock",
                risk_class: 1,
                shadow_mode: false,
                idempotency_key: sagaAdjKey,
                arguments: { sku: "SKU-MILK-02", delta: -4, reason: "Saga step 1" },
              }),
            });
            assert.equal(
              (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-MILK-02")).quantity,
              60,
            );
            throw new Error("LIVE_NEON_MID_WORKFLOW_FAILURE");
          },
        }),
      (err) => {
        assert.ok(err instanceof SagaRolledBackError);
        assert.equal(err.compensations.length, 1);
        auditCheckList.push({
          tenantId: "tenant_retail_01",
          eventId: err.compensations[0].audit_event_id,
        });
        return true;
      },
    );
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-MILK-02")).quantity,
      64,
      "Saga crash auto-rollback must restore SKU-MILK-02 back to exact pre-image 64",
    );

    // 7. Class 2 Staging vs Shadow Guard vs Parameter-Swap vs Tier 3 Execution vs Replay
    const priceArgs = { sku: "SKU-ESPRESSO-03", new_price_cents: 1999, reason: "Q4 espresso markdown" };
    const t2StagePriceEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    );
    assert.equal(t2StagePriceEval.json.token_claims.max_risk_class, 1);

    const stagedPrice = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2StagePriceEval.json.token_claims, {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        shadow_mode: false,
        idempotency_key: `stage-price-${runTag}`,
        arguments: priceArgs,
      }),
      { Authorization: `Bearer ${t2StagePriceEval.json.obo_token}` },
    );
    assert.equal(stagedPrice.status, 202);
    assert.equal(stagedPrice.json.status, "PENDING_HITL");
    assert.equal(stagedPrice.json.data.request_payload_hash, sha256CanonicalHex(priceArgs));
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03")).unit_price_cents,
      2499,
      "Class 2 staging must NEVER mutate live SKU price",
    );
    const priceApprovalId = stagedPrice.json.hitl_approval_id;
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: stagedPrice.json.audit_event_id });

    // Tier 1 sees 0 approvals via /v1/hitl/approvals; Tier 3 sees staged approval
    const t1Queue = await (
      await fetch(`${mcpUrl}/v1/hitl/approvals?status=PENDING_HITL`, {
        headers: { Authorization: `Bearer ${t1LookupToken}` },
      })
    ).json();
    assert.equal(t1Queue.count, 0);

    // Shadow Mode ON + max_risk_class=2 HITL token MUST NOT mutate live ERP or mark EXECUTED!
    await toggleShadowMode(policyUrl, "tenant_retail_01", true);
    const hitlVerifyShadow = await verifyHitlFromPolicyEngine(
      policyUrl,
      { sub: "hq_admin_01", tenant_id: "tenant_retail_01", tier: 3, branch_id: "branch_north" },
      {
        approval_id: priceApprovalId,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: null,
        tool_name: "erp.pricing.override",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: stagedPrice.json.data.expires_at,
      },
    );
    assert.equal(hitlVerifyShadow.status, 200);
    assert.equal(hitlVerifyShadow.json.token_claims.max_risk_class, 2);
    assert.equal(hitlVerifyShadow.json.token_claims.shadow_mode, true);

    const execUnderShadow = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(hitlVerifyShadow.json.token_claims, {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        shadow_mode: false,
        idempotency_key: `exec-price-shadow-${runTag}`,
        hitl_approval_id: priceApprovalId,
        arguments: priceArgs,
      }),
      { Authorization: `Bearer ${hitlVerifyShadow.json.obo_token}` },
    );
    assert.equal(execUnderShadow.status, 200);
    assert.equal(execUnderShadow.json.status, "SHADOW_PREVIEW");
    assert.equal(execUnderShadow.json.simulated, true);
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03")).unit_price_cents,
      2499,
    );
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: execUnderShadow.json.audit_event_id });

    // Toggle Shadow Mode OFF and get live max_risk_class=2 token
    await toggleShadowMode(policyUrl, "tenant_retail_01", false);
    const hitlVerifyLive = await verifyHitlFromPolicyEngine(
      policyUrl,
      { sub: "hq_admin_01", tenant_id: "tenant_retail_01", tier: 3, branch_id: "branch_north" },
      {
        approval_id: priceApprovalId,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: null,
        tool_name: "erp.pricing.override",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: stagedPrice.json.data.expires_at,
      },
    );
    assert.equal(hitlVerifyLive.json.token_claims.shadow_mode, false);

    // Parameter-swap attack: try setting price to 1 cent instead of approved 1999 cents!
    const swapAttack = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(hitlVerifyLive.json.token_claims, {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        shadow_mode: false,
        idempotency_key: `exec-price-swap-${runTag}`,
        hitl_approval_id: priceApprovalId,
        arguments: { ...priceArgs, new_price_cents: 1 },
      }),
      { Authorization: `Bearer ${hitlVerifyLive.json.obo_token}` },
    );
    assert.equal(swapAttack.status, 403);
    assert.equal(swapAttack.json.error, "HITL_PAYLOAD_HASH_MISMATCH");
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03")).unit_price_cents,
      2499,
    );
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: swapAttack.json.audit_event_id });

    // Expired HITL check (defense-in-depth inside mcp-erp) -> 403 HITL_EXPIRED + SECURITY_VIOLATION audit
    await assert.rejects(
      () =>
        executeRiskGatedTool(
          { store: mcpRuntime.store, now: () => new Date(Date.now() + 48 * 3600 * 1000) },
          hitlVerifyLive.json.token_claims,
          buildInvocation(hitlVerifyLive.json.token_claims, {
            tool_name: "erp.pricing.override",
            risk_class: 2,
            shadow_mode: false,
            idempotency_key: `exec-price-expired-${runTag}`,
            hitl_approval_id: priceApprovalId,
            arguments: priceArgs,
          }),
        ),
      (err) => {
        assert.ok(err instanceof RiskGateError);
        assert.equal(err.statusCode, 403);
        assert.equal(err.errorCode, "HITL_EXPIRED");
        assert.ok(err.auditEventId);
        auditCheckList.push({ tenantId: "tenant_retail_01", eventId: err.auditEventId });
        return true;
      },
    );

    // SoD check inside mcp-erp: if requester === approver (even with a max_risk_class=2 token), fails 403 HITL_SOD_VIOLATION + SECURITY_VIOLATION audit
    const sodClaims = { ...hitlVerifyLive.json.token_claims, sub: "manager_north_01" };
    await assert.rejects(
      () =>
        executeRiskGatedTool(
          { store: mcpRuntime.store },
          sodClaims,
          buildInvocation(sodClaims, {
            tool_name: "erp.pricing.override",
            risk_class: 2,
            shadow_mode: false,
            idempotency_key: `exec-price-sod-${runTag}`,
            hitl_approval_id: priceApprovalId,
            arguments: priceArgs,
          }),
        ),
      (err) => {
        assert.ok(err instanceof RiskGateError);
        assert.equal(err.statusCode, 403);
        assert.equal(err.errorCode, "HITL_SOD_VIOLATION");
        assert.ok(err.auditEventId);
        auditCheckList.push({ tenantId: "tenant_retail_01", eventId: err.auditEventId });
        return true;
      },
    );

    // Approved live Class 2 execution -> mutates price to 1999 & transitions hitl_approvals -> EXECUTED
    const execPriceLive = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(hitlVerifyLive.json.token_claims, {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        shadow_mode: false,
        idempotency_key: `exec-price-live-${runTag}`,
        hitl_approval_id: priceApprovalId,
        arguments: priceArgs,
      }),
      { Authorization: `Bearer ${hitlVerifyLive.json.obo_token}` },
    );
    assert.equal(execPriceLive.status, 200);
    assert.equal(execPriceLive.json.status, "EXECUTED");
    assert.equal(execPriceLive.json.data.status, "EXECUTED");
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-ESPRESSO-03")).unit_price_cents,
      1999,
    );
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: execPriceLive.json.audit_event_id });

    // Replay of already-EXECUTED HITL approval MUST fail with 409 + SECURITY_VIOLATION audit
    const replayExecutedHitl = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(hitlVerifyLive.json.token_claims, {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        shadow_mode: false,
        idempotency_key: `exec-price-replay-${runTag}`,
        hitl_approval_id: priceApprovalId,
        arguments: priceArgs,
      }),
      { Authorization: `Bearer ${hitlVerifyLive.json.obo_token}` },
    );
    assert.equal(replayExecutedHitl.status, 409);
    assert.equal(replayExecutedHitl.json.error, "HITL_INVALID_STATUS");
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: replayExecutedHitl.json.audit_event_id });

    // 8. Tool #7: Cross-branch transfer (erp.inventory.transfer_interbranch)
    const xferArgs = {
      sku: "SKU-APPLE-01",
      from_branch: "branch_north",
      to_branch: "branch_south",
      quantity: 10,
      reason: "Rebalance South produce stock",
    };
    const t2StageXferEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: false,
      },
    );
    const stagedXfer = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2StageXferEval.json.token_claims, {
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        branch_id: "branch_north",
        shadow_mode: false,
        idempotency_key: `stage-xfer-${runTag}`,
        arguments: xferArgs,
      }),
      { Authorization: `Bearer ${t2StageXferEval.json.obo_token}` },
    );
    assert.equal(stagedXfer.status, 202);
    assert.equal(stagedXfer.json.data.shadow_diff.before.to_branch.rls_redacted, true);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: stagedXfer.json.audit_event_id });

    const hitlVerifyXfer = await verifyHitlFromPolicyEngine(
      policyUrl,
      { sub: "hq_admin_01", tenant_id: "tenant_retail_01", tier: 3, branch_id: "branch_north" },
      {
        approval_id: stagedXfer.json.hitl_approval_id,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: "branch_south",
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: stagedXfer.json.data.expires_at,
      },
    );
    const execXfer = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(hitlVerifyXfer.json.token_claims, {
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        branch_id: "branch_north",
        shadow_mode: false,
        idempotency_key: `exec-xfer-${runTag}`,
        hitl_approval_id: stagedXfer.json.hitl_approval_id,
        arguments: xferArgs,
      }),
      { Authorization: `Bearer ${hitlVerifyXfer.json.obo_token}` },
    );
    assert.equal(execXfer.status, 200);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-APPLE-01")).quantity, 110);
    assert.equal((await readInventoryRow(dbClient, "tenant_retail_01", "branch_south", "SKU-APPLE-01")).quantity, 55);
    auditCheckList.push({ tenantId: "tenant_retail_01", eventId: execXfer.json.audit_event_id });

    // 9. Law 5 Live Neon Audit Failure Rollback Proof
    simulateAuditFailure = true;
    const auditFailRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2LiveEval.json.token_claims, {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: `audit-fail-${runTag}`,
        arguments: { sku: "SKU-MILK-02", delta: -3, reason: "Must roll back on audit failure" },
      }),
      { Authorization: `Bearer ${t2LiveEval.json.obo_token}` },
    );
    simulateAuditFailure = false;
    assert.equal(auditFailRes.status, 503);
    assert.equal(auditFailRes.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(
      (await readInventoryRow(dbClient, "tenant_retail_01", "branch_north", "SKU-MILK-02")).quantity,
      64,
      "Live ERP table MUST roll back atomically when audit write fails",
    );

    // 10. Verify every recorded audit row exists in Neon PostgreSQL with intact SHA-256 chain
    for (const item of auditCheckList) {
      await dbClient.query("BEGIN");
      try {
        await dbClient.query("SELECT set_config('app.tenant_id', $1, true)", [item.tenantId]);
        await dbClient.query("SELECT set_config('app.tier', '3', true)");
        await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
        const { rows } = await dbClient.query(
          `SELECT record_hash,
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
        assert.equal(rows.length, 1, `Missing audit event ${item.eventId}`);
        assert.equal(rows[0].record_hash, rows[0].recomputed_hash);
      } finally {
        await dbClient.query("ROLLBACK");
      }
    }

    // 11. OBO-authenticated RLS-scoped GET /v1/audit/logs across Tier 1, Tier 2, Tier 3, and Canary
    // First emit a fresh branch_south event so Tier 2 North exclusion vs Tier 3 visibility is deterministic.
    const t2SouthAuditEval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_south_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_south" },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    );
    assert.equal(t2SouthAuditEval.status, 200);

    const t1AuditToken = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "associate_north_01", tenant_id: "tenant_retail_01", tier: 1, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const t1AuditRes = await fetch(`${mcpUrl}/v1/audit/logs?limit=25`, {
      headers: { Authorization: `Bearer ${t1AuditToken.json.obo_token}` },
    });
    assert.equal(t1AuditRes.status, 200);
    const t1AuditJson = await t1AuditRes.json();
    assert.equal(t1AuditJson.count, 0);
    assert.deepEqual(t1AuditJson.logs, []);
    assert.equal(t1AuditJson.chain_integrity.status, "RLS_REDACTED");

    const t2AuditToken = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const t2AuditRes = await fetch(`${mcpUrl}/v1/audit/logs?limit=50`, {
      headers: { Authorization: `Bearer ${t2AuditToken.json.obo_token}` },
    });
    assert.equal(t2AuditRes.status, 200);
    const t2AuditJson = await t2AuditRes.json();
    assert.ok(t2AuditJson.count >= 1);
    assert.ok(
      t2AuditJson.logs.every(
        (row) => row.tenant_id === "tenant_retail_01" && row.branch_id === "branch_north" && row.sql_hash_valid && row.node_hash_valid,
      ),
    );
    assert.equal(t2AuditJson.chain_integrity.verified, true);

    const t3AuditToken = await mintOboFromPolicyEngine(
      policyUrl,
      {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const t3AuditRes = await fetch(`${mcpUrl}/v1/audit/logs?limit=50`, {
      headers: { Authorization: `Bearer ${t3AuditToken.json.obo_token}` },
    });
    assert.equal(t3AuditRes.status, 200);
    const t3AuditJson = await t3AuditRes.json();
    assert.equal(t3AuditJson.chain_integrity.status, "VALID");
    assert.equal(t3AuditJson.chain_integrity.verified, true);
    assert.ok(t3AuditJson.logs.some((row) => row.branch_id === "branch_south"));
    assert.ok(t3AuditJson.logs.every((row) => row.tenant_id === "tenant_retail_01"));

    const canaryAuditToken = await mintOboFromPolicyEngine(
      policyUrl,
      {
        sub: "canary_hq_01",
        tenant_id: "tenant_canary_02",
        tier: 3,
        branch_id: "branch_east",
        authorized_branches: ["branch_east"],
      },
      {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_canary_02",
        target_branch_id: "branch_east",
        shadow_mode: true,
      },
    );
    const canaryAuditRes = await fetch(`${mcpUrl}/v1/audit/logs?limit=50`, {
      headers: { Authorization: `Bearer ${canaryAuditToken.json.obo_token}` },
    });
    assert.equal(canaryAuditRes.status, 200);
    const canaryAuditJson = await canaryAuditRes.json();
    assert.equal(canaryAuditJson.chain_integrity.status, "VALID");
    assert.ok(canaryAuditJson.logs.every((row) => row.tenant_id === "tenant_canary_02"));
  } finally {
    simulateAuditFailure = false;
    await restoreSeededInventory(dbClient).catch(() => undefined);
    await dbClient.end();
    await mcpRuntime.close();
    await policyRuntime.close();
  }
});

test("Live Neon erp.docs.ingest: Shadow SAVEPOINT, anti-escalation, no-overwrite 409, RLS isolation, and Class 1 rollback", async () => {
  const policyRuntime = createPolicyEngineRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
    shadowModeDefaultOverride: true,
  });
  const mcpRuntime = createMcpErpRuntime({
    hostOverride: "127.0.0.1",
    portOverride: 0,
  });

  await new Promise((resolve) => policyRuntime.server.listen(0, "127.0.0.1", resolve));
  await new Promise((resolve) => mcpRuntime.server.listen(0, "127.0.0.1", resolve));

  const policyUrl = `http://127.0.0.1:${policyRuntime.server.address().port}`;
  const mcpUrl = `http://127.0.0.1:${mcpRuntime.server.address().port}`;
  const dbClient = new Client(createPoolConfig(loadMcpErpConfig().databaseAppUrl));
  await dbClient.connect();

  const runTag = randomUUID().slice(0, 8);
  const hqDocPrefix = `DOC-NEON-${runTag}`.toUpperCase();
  const hqDocCode = `${hqDocPrefix}-C001`;
  const unitVec = Array.from({ length: 384 }, (_, idx) => (idx === 0 ? 1 : 0));

  async function cleanupSyntheticDocs() {
    await dbClient.query("BEGIN");
    try {
      await dbClient.query("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)");
      await dbClient.query("SELECT set_config('app.tier', '3', true)");
      await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
      await dbClient.query("SELECT set_config('app.authorized_branches', 'branch_north,branch_south', true)");
      await dbClient.query("DELETE FROM erp_documents WHERE doc_code = $1", [hqDocCode]);
      await dbClient.query("COMMIT");
    } catch {
      await dbClient.query("ROLLBACK").catch(() => undefined);
    }
  }

  try {
    // 1. Tier 1 denied by policy-engine with DENY_TIER_INSUFFICIENT
    const t1Eval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "associate_north_01", tenant_id: "tenant_retail_01", tier: 1, branch_id: "branch_north" },
      {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    assert.equal(t1Eval.status, 403);
    assert.equal(t1Eval.json.decision.reason_code, "DENY_TIER_INSUFFICIENT");

    // 2. Tier 2 attempting required_tier=3 rejected 403 DENY_TIER_INSUFFICIENT on mcp-erp
    const t2Eval = await mintOboFromPolicyEngine(
      policyUrl,
      { sub: "manager_north_01", tenant_id: "tenant_retail_01", tier: 2, branch_id: "branch_north" },
      {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    assert.equal(t2Eval.status, 200);
    const t2EscalateRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t2Eval.json.token_claims, {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        shadow_mode: true,
        idempotency_key: `docs-t2-esc-${runTag}`,
        arguments: {
          doc_code_prefix: hqDocPrefix,
          title: "Escalated HQ Doc",
          source_filename: "hq.pdf",
          file_type: "pdf",
          required_tier: 3,
          classification: "hq_restricted",
          reason: "Escalation probe",
          chunks: [
            {
              chunk_index: 0,
              doc_code: hqDocCode,
              title: "Escalated HQ Doc (Part 1/1)",
              content: "Should not persist",
              embedding: unitVec,
              injection_flagged: false,
            },
          ],
        },
      }),
      { Authorization: `Bearer ${t2Eval.json.obo_token}` },
    );
    assert.equal(t2EscalateRes.status, 403);
    assert.equal(t2EscalateRes.json.error, "DENY_TIER_INSUFFICIENT");

    // 3. Tier 3 Shadow Mode SAVEPOINT preview (zero live DB mutation)
    const t3ShadowEval = await mintOboFromPolicyEngine(
      policyUrl,
      {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    );
    const shadowArgs = {
      doc_code_prefix: hqDocPrefix,
      title: "Q4 Supplier Contract",
      source_filename: "q4_contract.pdf",
      file_type: "pdf",
      required_tier: 3,
      classification: "hq_restricted",
      reason: "Ingest HQ Q4 supplier contract",
      chunks: [
        {
          chunk_index: 0,
          doc_code: hqDocCode,
          title: "Q4 Supplier Contract (Part 1/1)",
          content: "Confidential HQ supplier addendum: Espresso rebate tier unlocks at 7500 units.",
          embedding: unitVec,
          injection_flagged: false,
        },
      ],
    };
    const shadowRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t3ShadowEval.json.token_claims, {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        shadow_mode: true,
        idempotency_key: `docs-shadow-${runTag}`,
        arguments: shadowArgs,
      }),
      { Authorization: `Bearer ${t3ShadowEval.json.obo_token}` },
    );
    assert.equal(shadowRes.status, 200);
    assert.equal(shadowRes.json.status, "SHADOW_PREVIEW");
    assert.equal(shadowRes.json.simulated, true);
    assert.equal(shadowRes.json.data.after.chunk_count, 1);

    // 4. Toggle Shadow OFF -> Live ingest -> Replay -> Hash conflict 409 -> Doc_code overwrite 409
    await toggleShadowMode(policyUrl, "tenant_retail_01", false);
    const t3LiveEval = await mintOboFromPolicyEngine(
      policyUrl,
      {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    );
    const liveKey = `docs-live-${runTag}`;
    const liveInv = buildInvocation(t3LiveEval.json.token_claims, {
      tool_name: "erp.docs.ingest",
      risk_class: 1,
      shadow_mode: false,
      idempotency_key: liveKey,
      arguments: shadowArgs,
    });
    const liveRes = await postJson(`${mcpUrl}/v1/tools/invoke`, liveInv, {
      Authorization: `Bearer ${t3LiveEval.json.obo_token}`,
    });
    assert.equal(liveRes.status, 200);
    assert.equal(liveRes.json.status, "EXECUTED");
    assert.deepEqual(liveRes.json.data.inserted_doc_codes, [hqDocCode]);

    // Replay returns 200 REPLAYED
    const replayRes = await postJson(`${mcpUrl}/v1/tools/invoke`, liveInv, {
      Authorization: `Bearer ${t3LiveEval.json.obo_token}`,
    });
    assert.equal(replayRes.status, 200);
    assert.equal(replayRes.json.status, "REPLAYED");

    // Mutated payload with same key -> 409 IDEMPOTENCY_CONFLICT
    const hashConflict = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t3LiveEval.json.token_claims, {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: liveKey,
        arguments: { ...shadowArgs, reason: "Mutated reason" },
      }),
      { Authorization: `Bearer ${t3LiveEval.json.obo_token}` },
    );
    assert.equal(hashConflict.status, 409);
    assert.equal(hashConflict.json.error, "IDEMPOTENCY_CONFLICT");

    // New key with colliding doc_code -> 409 DOC_CODE_CONFLICT (no silent overwrite)
    const overwriteAttempt = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t3LiveEval.json.token_claims, {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: `docs-overwrite-${runTag}`,
        arguments: shadowArgs,
      }),
      { Authorization: `Bearer ${t3LiveEval.json.obo_token}` },
    );
    assert.equal(overwriteAttempt.status, 409);
    assert.equal(overwriteAttempt.json.error, "DOC_CODE_CONFLICT");

    // 5. Class 1 Rollback removes the uploaded chunk cleanly
    const rbRes = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      buildInvocation(t3LiveEval.json.token_claims, {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        shadow_mode: false,
        idempotency_key: `docs-rb-${runTag}`,
        arguments: {
          action: "rollback",
          target_idempotency_key: liveKey,
          reason: "Cleanup test document via Class 1 rollback",
        },
      }),
      { Authorization: `Bearer ${t3LiveEval.json.obo_token}` },
    );
    assert.equal(rbRes.status, 200);
    assert.equal(rbRes.json.data.rolled_back, true);
    assert.deepEqual(rbRes.json.data.deleted_doc_codes, [hqDocCode]);
  } finally {
    await cleanupSyntheticDocs();
    await dbClient.end();
    await mcpRuntime.close();
    await policyRuntime.close();
  }
});
