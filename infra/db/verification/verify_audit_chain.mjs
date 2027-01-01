import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createPgClient, loadDbEnv } from "../scripts/db.mjs";

const GENESIS_HASH = "0".repeat(64);

function canonicalJsonNode(val) {
  if (val === null) {
    return "null";
  }
  if (typeof val === "boolean" || typeof val === "number") {
    return JSON.stringify(val);
  }
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalJsonNode(item)).join(",")}]`;
  }
  if (typeof val === "object") {
    const keys = Object.keys(val).sort((a, b) => Buffer.from(a, "utf8").compare(Buffer.from(b, "utf8")));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonNode(val[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw new Error(`Unsupported JSON type: ${typeof val}`);
}

function normalizeIsoMillis(value) {
  const iso = new Date(value).toISOString();
  return iso;
}

export function computeRecordHashNode(row) {
  const canonicalPayload = canonicalJsonNode({
    event_id: row.event_id,
    seq_no: Number(row.seq_no),
    tenant_id: row.tenant_id,
    branch_id: row.branch_id,
    actor_sub: row.actor_sub,
    actor_tier: Number(row.actor_tier),
    event_type: row.event_type,
    verdict: row.verdict,
    tool_name: row.tool_name ?? null,
    risk_class: row.risk_class === null || row.risk_class === undefined ? null : Number(row.risk_class),
    policy_decision_id: row.policy_decision_id ?? null,
    obo_token_jti: row.obo_token_jti ?? null,
    hitl_approval_id: row.hitl_approval_id ?? null,
    payload: row.payload ?? {},
    created_at: normalizeIsoMillis(row.created_at),
  });
  return createHash("sha256").update(`${canonicalPayload}${row.prev_hash}`, "utf8").digest("hex");
}

export function verifyTenantChainRows(tenantId, rows) {
  assert.ok(rows.length >= 1, `Tenant ${tenantId} has 0 audit_logs rows`);
  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_HASH;

  for (const row of rows) {
    const seqNo = Number(row.seq_no);
    if (seqNo !== expectedSeq) {
      throw new Error(
        `CHAIN_BROKEN(${tenantId}): sequence gap at seq_no=${seqNo} (expected ${expectedSeq})`,
      );
    }
    if (row.prev_hash !== expectedPrevHash) {
      throw new Error(
        `CHAIN_BROKEN(${tenantId}): prev_hash mismatch at seq_no=${seqNo}`,
      );
    }
    const recomputed = computeRecordHashNode(row);
    if (recomputed !== row.record_hash) {
      throw new Error(
        `CHAIN_BROKEN(${tenantId}): record_hash mismatch at seq_no=${seqNo} (expected ${recomputed}, got ${row.record_hash})`,
      );
    }
    expectedSeq += 1;
    expectedPrevHash = row.record_hash;
  }

  return {
    tenant_id: tenantId,
    count: rows.length,
    head_seq_no: expectedSeq - 1,
    head_record_hash: expectedPrevHash,
  };
}

async function assertWormReject(client, label, sql) {
  await client.query("BEGIN");
  let rejected = false;
  try {
    await client.query(sql);
  } catch (err) {
    rejected = true;
    const msg = err instanceof Error ? err.message : String(err);
    assert.ok(
      msg.includes("SECURITY_VIOLATION") || msg.includes("permission denied"),
      `${label}: unexpected error: ${msg}`,
    );
  } finally {
    await client.query("ROLLBACK");
  }
  assert.equal(rejected, true, `${label}: expected WORM rejection`);
}

export async function verifyAuditChain() {
  const env = loadDbEnv();
  assert.ok(env.DATABASE_ADMIN_URL, "FAIL_CLOSED: DATABASE_ADMIN_URL is required");
  assert.ok(env.DATABASE_APP_URL, "FAIL_CLOSED: DATABASE_APP_URL is required");

  const adminClient = createPgClient(env.DATABASE_ADMIN_URL);
  const appClient = createPgClient(env.DATABASE_APP_URL);
  await adminClient.connect();
  await appClient.connect();

  const checks = [];
  try {
    // 1. Verify WORM & chaining triggers exist and are enabled
    const { rows: triggers } = await adminClient.query(`
      SELECT tgname, tgenabled
        FROM pg_trigger
       WHERE tgrelid = 'audit_logs'::regclass
         AND NOT tgisinternal
    `);
    const triggerMap = new Map(triggers.map((t) => [t.tgname, t.tgenabled]));
    for (const reqTg of ["trg_audit_logs_chain_insert", "trg_audit_logs_worm_ud", "trg_audit_logs_worm_trunc"]) {
      assert.equal(triggerMap.get(reqTg), "O", `Missing or disabled trigger ${reqTg}`);
    }
    checks.push("worm_and_chaining_triggers_enabled");

    // 2. Verify least-privilege grants on audit_logs for odin_app
    const { rows: grants } = await adminClient.query(`
      SELECT privilege_type
        FROM information_schema.role_table_grants
       WHERE table_schema = 'public'
         AND table_name = 'audit_logs'
         AND grantee = 'odin_app'
    `);
    const privSet = new Set(grants.map((g) => g.privilege_type));
    assert.equal(privSet.has("SELECT"), true, "odin_app missing SELECT on audit_logs");
    assert.equal(privSet.has("INSERT"), true, "odin_app missing INSERT on audit_logs");
    assert.equal(privSet.has("UPDATE"), false, "SECURITY_VIOLATION: odin_app has UPDATE on audit_logs");
    assert.equal(privSet.has("DELETE"), false, "SECURITY_VIOLATION: odin_app has DELETE on audit_logs");
    assert.equal(privSet.has("TRUNCATE"), false, "SECURITY_VIOLATION: odin_app has TRUNCATE on audit_logs");
    checks.push("audit_logs_worm_grants_verified");

    // 3. Real UPDATE / DELETE / TRUNCATE rejection for both odin_app and admin
    await assertWormReject(appClient, "app_update_blocked", "UPDATE audit_logs SET verdict = 'ERROR'");
    await assertWormReject(appClient, "app_delete_blocked", "DELETE FROM audit_logs");
    await assertWormReject(appClient, "app_truncate_blocked", "TRUNCATE TABLE audit_logs");
    await assertWormReject(adminClient, "admin_update_blocked", "UPDATE audit_logs SET verdict = 'ERROR'");
    await assertWormReject(adminClient, "admin_delete_blocked", "DELETE FROM audit_logs");
    await assertWormReject(adminClient, "admin_truncate_blocked", "TRUNCATE TABLE audit_logs");
    checks.push("worm_update_delete_truncate_unconditionally_blocked");

    // 4. Verify live chains per tenant via RLS-scoped odin_app tier_3 + SQL/Node hash parity
    const { rows: tenantRows } = await adminClient.query(
      "SELECT DISTINCT tenant_id FROM audit_logs ORDER BY tenant_id",
    );
    assert.ok(tenantRows.length >= 3, "Expected seeded audit chains for retail, canary, and healthcare tenants");

    const { rows: unitRows } = await adminClient.query(
      "SELECT tenant_id, unit_id FROM org_units WHERE is_active = true ORDER BY unit_id ASC",
    );
    const sampleUnitByTenant = new Map();
    for (const u of unitRows) {
      if (!sampleUnitByTenant.has(u.tenant_id)) {
        sampleUnitByTenant.set(u.tenant_id, u.unit_id);
      }
    }

    const verifiedTenants = [];
    for (const { tenant_id: tenantId } of tenantRows) {
      const sampleBranch =
        sampleUnitByTenant.get(tenantId) ??
        (tenantId === "tenant_system"
          ? "branch_system"
          : tenantId === "tenant_canary_02"
            ? "branch_east"
            : "branch_north");
      await appClient.query("BEGIN");
      let rows;
      try {
        await appClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await appClient.query("SELECT set_config('app.tier', '3', true)");
        await appClient.query("SELECT set_config('app.branch_id', $1, true)", [sampleBranch]);

        const res = await appClient.query(
          `SELECT
             event_id,
             seq_no,
             tenant_id,
             branch_id,
             actor_sub,
             actor_tier,
             event_type,
             verdict,
             tool_name,
             risk_class,
             policy_decision_id,
             obo_token_jti,
             hitl_approval_id,
             payload,
             prev_hash,
             record_hash,
             created_at,
             odin_compute_audit_hash(
               odin_canonical_audit_payload(
                 event_id, seq_no, tenant_id, branch_id, actor_sub, actor_tier,
                 event_type, verdict, tool_name, risk_class, policy_decision_id,
                 obo_token_jti, hitl_approval_id, payload, created_at
               ),
               prev_hash
             ) AS sql_recomputed_hash
           FROM audit_logs
           ORDER BY seq_no ASC`,
        );
        rows = res.rows;
      } finally {
        await appClient.query("ROLLBACK");
      }

      for (const row of rows) {
        assert.equal(row.tenant_id, tenantId, "RLS leaked another tenant during audit inspection");
        assert.equal(
          row.sql_recomputed_hash,
          row.record_hash,
          `SQL SHA-256 mismatch for ${tenantId} seq_no=${row.seq_no}`,
        );
      }

      const summary = verifyTenantChainRows(tenantId, rows);
      const { rows: headRows } = await adminClient.query(
        "SELECT last_seq_no, last_record_hash FROM audit_chain_heads WHERE tenant_id = $1",
        [tenantId],
      );
      assert.equal(headRows.length, 1, `Missing audit_chain_heads row for ${tenantId}`);
      assert.equal(Number(headRows[0].last_seq_no), summary.head_seq_no);
      assert.equal(headRows[0].last_record_hash, summary.head_record_hash);

      verifiedTenants.push(summary);
    }
    checks.push("per_tenant_sha256_sql_and_node_chain_verified");

    // 5. Synthetic tamper detection tests (cloned chain; live WORM rows untouched)
    const { rows: baselineRows } = await adminClient.query(
      "SELECT * FROM audit_logs WHERE tenant_id = 'tenant_retail_01' ORDER BY seq_no ASC",
    );
    assert.ok(baselineRows.length >= 2, "Need >=2 events in tenant_retail_01 for tamper detection tests");

    // 5a. Payload mutation
    const mutatedPayload = structuredClone(baselineRows);
    mutatedPayload[0].payload = { ...mutatedPayload[0].payload, tampered: true };
    assert.throws(() => verifyTenantChainRows("tenant_retail_01", mutatedPayload), /record_hash mismatch/);

    // 5b. prev_hash splice
    const brokenPrevHash = structuredClone(baselineRows);
    brokenPrevHash[1].prev_hash = "f".repeat(64);
    assert.throws(() => verifyTenantChainRows("tenant_retail_01", brokenPrevHash), /prev_hash mismatch/);

    // 5c. record_hash forgery
    const forgedRecordHash = structuredClone(baselineRows);
    forgedRecordHash[0].record_hash = "a".repeat(64);
    assert.throws(() => verifyTenantChainRows("tenant_retail_01", forgedRecordHash), /record_hash mismatch/);

    // 5d. Sequence deletion gap
    const deletedFirstRow = structuredClone(baselineRows).slice(1);
    assert.throws(() => verifyTenantChainRows("tenant_retail_01", deletedFirstRow), /sequence gap/);
    checks.push("synthetic_tamper_detection_4_vectors");

    // 6. Concurrent advisory-lock test inside rollback-safe multi-client test?
    // Verify SQL canonicalizer matches Node on complex nested JSON (decimals, arrays, escapes)
    const { rows: canonTest } = await adminClient.query(
      `SELECT odin_canonical_json($1::jsonb) AS sql_canon`,
      [JSON.stringify({ z: 12.5, a: [true, null, "line\n\"quoted\""], m: { k2: 0, k1: "v" } })],
    );
    const nodeCanon = canonicalJsonNode({ z: 12.5, a: [true, null, "line\n\"quoted\""], m: { k2: 0, k1: "v" } });
    assert.equal(canonTest[0].sql_canon, nodeCanon, "SQL odin_canonical_json diverged from Node canonicalizer");
    checks.push("sql_and_node_canonical_json_parity");

    console.log(
      JSON.stringify(
        {
          command: "verify-audit-chain",
          status: "PASS",
          verifiedTenants,
          checks,
        },
        null,
        2,
      ),
    );
  } finally {
    await appClient.end();
    await adminClient.end();
  }
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  verifyAuditChain().catch((err) => {
    console.error("VERIFY_AUDIT_CHAIN_FAILED:", err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
