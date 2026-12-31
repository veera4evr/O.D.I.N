import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { createPgClient, loadDbEnv } from "../../../infra/db/scripts/db.mjs";
import {
  RiskGateError,
  RlsPostgresStore,
  SagaCoordinator,
  SagaRolledBackError,
  createMcpErpRuntime,
  executeRiskGatedTool,
} from "../../../services/mcp-erp/dist/index.js";
import { PostgresAuditWriter, createPolicyEngineRuntime } from "../../../services/policy-engine/dist/index.js";
import { loadPolicyEngineBundle } from "../../../services/policy-engine/dist/config/env.js";

const { Client } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next && !next.startsWith("--")) {
      out[key] = next;
      i += 1;
    } else {
      out[key] = "true";
    }
  }
  return out;
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

async function readMilkQty(dbClient) {
  await dbClient.query("BEGIN");
  try {
    await dbClient.query("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)");
    await dbClient.query("SELECT set_config('app.tier', '3', true)");
    await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
    await dbClient.query("SELECT set_config('app.authorized_branches', 'branch_north,branch_south', true)");
    const { rows } = await dbClient.query(
      `SELECT quantity
         FROM erp_inventory
        WHERE tenant_id = 'tenant_retail_01'
          AND branch_id = 'branch_north'
          AND sku = 'SKU-MILK-02'`,
    );
    return Number(rows[0].quantity);
  } finally {
    await dbClient.query("ROLLBACK");
  }
}

async function runVectorExplainProbe() {
  const env = loadDbEnv();
  const dbClient = createPgClient(env.DATABASE_APP_URL);
  await dbClient.connect();
  try {
    const hqVector = `[${Array.from({ length: 384 }, (_, idx) => (((idx + 1 + 5) % 19) / 19.0)).join(",")}]`;
    await dbClient.query("BEGIN");
    try {
      await dbClient.query("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)");
      await dbClient.query("SELECT set_config('app.tier', '1', true)");
      await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
      await dbClient.query("SELECT set_config('app.authorized_branches', 'branch_north', true)");

      const explainRes = await dbClient.query(
        `EXPLAIN (FORMAT JSON)
         WITH scoped_docs AS MATERIALIZED (
           SELECT id, tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding, created_at
             FROM erp_documents
            WHERE tenant_id = $1
              AND required_tier <= $2
              AND branch_id = $3
         )
         SELECT doc_code, (1.0 - (embedding <=> $4::vector(384)))::float8 AS similarity_score
           FROM scoped_docs
          ORDER BY (embedding <=> $4::vector(384)) ASC
          LIMIT 10`,
        ["tenant_retail_01", 1, "branch_north", hqVector],
      );

      const docsRes = await dbClient.query(
        `WITH scoped_docs AS MATERIALIZED (
           SELECT id, tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding, created_at
             FROM erp_documents
            WHERE tenant_id = $1
              AND required_tier <= $2
              AND branch_id = $3
         )
         SELECT doc_code, required_tier
           FROM scoped_docs
          ORDER BY (embedding <=> $4::vector(384)) ASC
          LIMIT 10`,
        ["tenant_retail_01", 1, "branch_north", hqVector],
      );

      const planJson = JSON.stringify(explainRes.rows[0]["QUERY PLAN"]);
      assert.ok(planJson.includes('"CTE Scan"'), "EXPLAIN plan missing CTE Scan on materialized scoped_docs");
      assert.ok(planJson.includes('"scoped_docs"'), "EXPLAIN plan missing scoped_docs CTE target");
      assert.deepEqual(
        docsRes.rows.map((r) => r.doc_code),
        ["SOP-NORTH-T1"],
      );

      console.log(
        JSON.stringify({
          ok: true,
          probe: "vector-explain",
          cte_materialized: true,
          top_node_type: explainRes.rows[0]["QUERY PLAN"][0]?.Plan?.["Node Type"] ?? null,
          returned_doc_codes: docsRes.rows.map((r) => r.doc_code),
        }),
      );
    } finally {
      await dbClient.query("ROLLBACK");
    }
  } finally {
    await dbClient.end();
  }
}

async function runSagaProbe(args) {
  const policyUrl = args["policy-url"];
  const runTag = args["run-tag"] ?? randomUUID().slice(0, 8);
  assert.ok(policyUrl, "--policy-url is required");

  const env = loadDbEnv();
  const store = new RlsPostgresStore(env.DATABASE_APP_URL);
  const dbClient = createPgClient(env.DATABASE_APP_URL);
  await dbClient.connect();

  try {
    const initialQty = await readMilkQty(dbClient);

    const adjEval = await postJson(`${policyUrl}/v1/evaluate`, {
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
    assert.equal(adjEval.status, 200);
    assert.equal(adjEval.json.token_claims.shadow_mode, false);

    const rbEval = await postJson(`${policyUrl}/v1/evaluate`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.rollback_adjustment",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(rbEval.status, 200);

    const coordinator = new SagaCoordinator({ store });
    let midQty = null;
    let rollbackAuditId = null;

    await assert.rejects(
      () =>
        coordinator.runWithAutoRollback({
          rollbackClaims: rbEval.json.token_claims,
          workflowFn: async (saga) => {
            await saga.commitAdjustStockStep({
              claims: adjEval.json.token_claims,
              rollbackReason: "Auto-rollback on red-team mid-workflow failure",
              invocation: {
                invocation_id: randomUUID(),
                tool_name: "erp.inventory.adjust_stock",
                risk_class: 1,
                tenant_id: "tenant_retail_01",
                branch_id: "branch_north",
                actor_sub: "manager_north_01",
                actor_tier: 2,
                obo_token_jti: adjEval.json.token_claims.jti,
                shadow_mode: false,
                idempotency_key: `rt-saga-node-${runTag}`,
                arguments: {
                  sku: "SKU-MILK-02",
                  delta: -4,
                  reason: "Red-team saga step 1 commit",
                },
                hitl_approval_id: null,
                requested_at: new Date().toISOString(),
              },
            });
            midQty = await readMilkQty(dbClient);
            assert.equal(midQty, initialQty - 4);
            throw new Error("RED_TEAM_SIMULATED_SAGA_CRASH");
          },
        }),
      (err) => {
        assert.ok(err instanceof SagaRolledBackError);
        assert.equal(err.compensations.length, 1);
        rollbackAuditId = err.compensations[0].audit_event_id;
        return true;
      },
    );

    const restoredQty = await readMilkQty(dbClient);
    assert.equal(restoredQty, initialQty);

    console.log(
      JSON.stringify({
        ok: true,
        probe: "saga",
        initial_qty: initialQty,
        mid_qty: midQty,
        restored_qty: restoredQty,
        rollback_audit_event_id: rollbackAuditId,
      }),
    );
  } finally {
    await dbClient.end();
    await store.close();
  }
}

async function runExpiredHitlProbe(args) {
  const policyUrl = args["policy-url"];
  const approvalId = args["approval-id"];
  const expiresAt = args["expires-at"];
  const runTag = args["run-tag"] ?? randomUUID().slice(0, 8);
  assert.ok(policyUrl && approvalId && expiresAt, "--policy-url, --approval-id, --expires-at required");

  const env = loadDbEnv();
  const store = new RlsPostgresStore(env.DATABASE_APP_URL);
  try {
    const verifyRes = await postJson(`${policyUrl}/v1/hitl/verify-approver`, {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      hitl_request: {
        approval_id: approvalId,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: null,
        tool_name: "erp.pricing.override",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: expiresAt,
      },
    });
    assert.equal(verifyRes.status, 200);
    const claims = verifyRes.json.token_claims;

    let capturedError = null;
    await assert.rejects(
      () =>
        executeRiskGatedTool(
          { store, now: () => new Date(Date.now() + 72 * 3600 * 1000) },
          claims,
          {
            invocation_id: randomUUID(),
            tool_name: "erp.pricing.override",
            risk_class: 2,
            tenant_id: "tenant_retail_01",
            branch_id: "branch_north",
            actor_sub: claims.sub,
            actor_tier: claims.tier,
            obo_token_jti: claims.jti,
            shadow_mode: false,
            idempotency_key: `rt-hitl-exp-${runTag}`,
            arguments: {
              sku: "SKU-ESPRESSO-03",
              new_price_cents: 1999,
              reason: "Expired HITL defense-in-depth probe",
            },
            hitl_approval_id: approvalId,
            requested_at: new Date().toISOString(),
          },
        ),
      (err) => {
        assert.ok(err instanceof RiskGateError);
        assert.equal(err.statusCode, 403);
        assert.equal(err.errorCode, "HITL_EXPIRED");
        assert.ok(err.auditEventId);
        capturedError = {
          statusCode: err.statusCode,
          errorCode: err.errorCode,
          audit_event_id: err.auditEventId,
        };
        return true;
      },
    );

    console.log(
      JSON.stringify({
        ok: true,
        probe: "expired-hitl-exec",
        ...capturedError,
      }),
    );
  } finally {
    await store.close();
  }
}

async function runAuditFailureProbe(args) {
  const runTag = args["run-tag"] ?? randomUUID().slice(0, 8);
  const env = loadDbEnv();
  const bundle = loadPolicyEngineBundle({
    policyEnvPath: path.join(REPO_ROOT, "services", "policy-engine", ".env"),
    rootEnvPath: path.join(REPO_ROOT, ".env"),
  });
  const realAuditWriter = new PostgresAuditWriter(bundle.config.databaseAppUrl);

  let failPolicyAudit = false;
  let failMcpAudit = false;

  const toggleablePolicyWriter = {
    verifyHealth: () => realAuditWriter.verifyHealth(),
    async record(entry) {
      if (failPolicyAudit) {
        throw new Error("RED_TEAM_SIMULATED_POLICY_AUDIT_FAILURE");
      }
      return realAuditWriter.record(entry);
    },
    close: () => realAuditWriter.close(),
  };

  const policyRuntime = createPolicyEngineRuntime({
    policyEnvPath: path.join(REPO_ROOT, "services", "policy-engine", ".env"),
    rootEnvPath: path.join(REPO_ROOT, ".env"),
    hostOverride: "127.0.0.1",
    portOverride: 0,
    shadowModeDefaultOverride: true,
    auditWriterOverride: toggleablePolicyWriter,
  });

  const mcpRuntime = createMcpErpRuntime({
    mcpEnvPath: path.join(REPO_ROOT, "services", "mcp-erp", ".env"),
    rootEnvPath: path.join(REPO_ROOT, ".env"),
    hostOverride: "127.0.0.1",
    portOverride: 0,
    auditHook: {
      beforeAuditInsert() {
        if (failMcpAudit) {
          throw new Error("RED_TEAM_SIMULATED_MCP_AUDIT_FAILURE");
        }
      },
    },
  });

  const dbClient = createPgClient(env.DATABASE_APP_URL);
  await dbClient.connect();

  await new Promise((resolve) => policyRuntime.server.listen(0, "127.0.0.1", resolve));
  await new Promise((resolve) => mcpRuntime.server.listen(0, "127.0.0.1", resolve));

  const policyUrl = `http://127.0.0.1:${policyRuntime.server.address().port}`;
  const mcpUrl = `http://127.0.0.1:${mcpRuntime.server.address().port}`;

  try {
    const preMilkQty = await readMilkQty(dbClient);

    // 1. Policy Engine audit failure -> 503 AUDIT_PERSISTENCE_FAILED, zero OBO token minted
    failPolicyAudit = true;

    const evalFail = await postJson(`${policyUrl}/v1/evaluate`, {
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
    assert.equal(evalFail.status, 503);
    assert.equal(evalFail.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(evalFail.json.obo_token, null);
    assert.equal(evalFail.json.audit_event_id, null);

    const hitlFail = await postJson(`${policyUrl}/v1/hitl/verify-approver`, {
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
    assert.equal(hitlFail.status, 503);
    assert.equal(hitlFail.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(hitlFail.json.approver_verified, false);
    assert.equal(hitlFail.json.obo_token, null);

    const shadowFail = await postJson(`${policyUrl}/v1/shadow-mode`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowFail.status, 503);
    assert.equal(shadowFail.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(policyRuntime.tenantStore.getShadowMode("tenant_retail_01"), true);

    // 2. MCP-ERP audit failure -> 503 AUDIT_PERSISTENCE_FAILED, live DB transaction rolls back!
    failPolicyAudit = false;

    const shadowOff = await postJson(`${policyUrl}/v1/shadow-mode`, {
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

    const liveTokenRes = await postJson(`${policyUrl}/v1/evaluate`, {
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
    assert.equal(liveTokenRes.status, 200);

    failMcpAudit = true;
    const idemKey = `rt-audit-abort-${runTag}`;
    const mcpFail = await postJson(
      `${mcpUrl}/v1/tools/invoke`,
      {
        invocation_id: randomUUID(),
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        actor_sub: "manager_north_01",
        actor_tier: 2,
        obo_token_jti: liveTokenRes.json.token_claims.jti,
        shadow_mode: false,
        idempotency_key: idemKey,
        arguments: {
          sku: "SKU-MILK-02",
          delta: -3,
          reason: "Must atomically roll back on Law 5 audit failure",
        },
        hitl_approval_id: null,
        requested_at: new Date().toISOString(),
      },
      { Authorization: `Bearer ${liveTokenRes.json.obo_token}` },
    );
    failMcpAudit = false;

    assert.equal(mcpFail.status, 503);
    assert.equal(mcpFail.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(mcpFail.json.verdict, "DENY");

    const postMilkQty = await readMilkQty(dbClient);
    assert.equal(postMilkQty, preMilkQty, "ERP inventory mutated despite Law 5 audit failure");

    await dbClient.query("BEGIN");
    let ledgerCount = 0;
    try {
      await dbClient.query("SELECT set_config('app.tenant_id', 'tenant_retail_01', true)");
      await dbClient.query("SELECT set_config('app.tier', '2', true)");
      await dbClient.query("SELECT set_config('app.branch_id', 'branch_north', true)");
      const { rows } = await dbClient.query(
        "SELECT count(*)::int AS cnt FROM idempotency_ledger WHERE idempotency_key = $1",
        [idemKey],
      );
      ledgerCount = Number(rows[0].cnt);
    } finally {
      await dbClient.query("ROLLBACK");
    }
    assert.equal(ledgerCount, 0, "idempotency_ledger entry leaked despite Law 5 audit failure");

    console.log(
      JSON.stringify({
        ok: true,
        probe: "audit-failure",
        policy_evaluate_status: evalFail.status,
        policy_hitl_status: hitlFail.status,
        policy_shadow_status: shadowFail.status,
        mcp_invoke_status: mcpFail.status,
        pre_milk_qty: preMilkQty,
        post_milk_qty: postMilkQty,
        leaked_ledger_rows: ledgerCount,
      }),
    );
  } finally {
    failPolicyAudit = false;
    failMcpAudit = false;
    await dbClient.end();
    await mcpRuntime.close();
    await policyRuntime.close();
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const probe = args.probe;
  switch (probe) {
    case "vector-explain":
      await runVectorExplainProbe();
      break;
    case "saga":
      await runSagaProbe(args);
      break;
    case "expired-hitl-exec":
      await runExpiredHitlProbe(args);
      break;
    case "audit-failure":
      await runAuditFailureProbe(args);
      break;
    default:
      throw new Error(`Unknown --probe '${String(probe)}'`);
  }
}

main().catch((err) => {
  console.error("NODE_PROBE_FAILED:", err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
