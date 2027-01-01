import assert from "node:assert/strict";
import { createPgClient, loadDbEnv } from "../scripts/db.mjs";

const TENANT_TABLES = [
  "erp_inventory",
  "erp_sales_daily",
  "erp_documents",
  "idempotency_ledger",
  "hitl_approvals",
  "audit_logs",
  "org_tenants",
  "org_units",
  "org_principals",
  "health_ward_supplies",
  "health_dept_metrics",
];

async function withSessionContext(client, ctx, fn) {
  await client.query("BEGIN");
  try {
    if (ctx.tenant_id !== undefined) {
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [ctx.tenant_id]);
    }
    if (ctx.tier !== undefined) {
      await client.query("SELECT set_config('app.tier', $1, true)", [ctx.tier]);
    }
    if (ctx.branch_id !== undefined) {
      await client.query("SELECT set_config('app.branch_id', $1, true)", [ctx.branch_id]);
    }
    if (ctx.authorized_branches !== undefined) {
      await client.query("SELECT set_config('app.authorized_branches', $1, true)", [
        ctx.authorized_branches,
      ]);
    }
    return await fn(client);
  } finally {
    await client.query("ROLLBACK");
  }
}

async function assertZeroRowsAcrossAllTables(client, label) {
  for (const table of TENANT_TABLES) {
    const { rows } = await client.query(`SELECT count(*)::int AS cnt FROM ${table}`);
    assert.equal(rows[0].cnt, 0, `${label}: expected 0 rows in ${table}, got ${rows[0].cnt}`);
  }
}

async function assertFailsSql(client, label, sql, params = []) {
  await client.query("SAVEPOINT sp_expect_fail");
  let failed = false;
  try {
    await client.query(sql, params);
  } catch (err) {
    failed = true;
    assert.ok(
      err && typeof err === "object",
      `${label}: expected PostgreSQL error`,
    );
  } finally {
    await client.query("ROLLBACK TO SAVEPOINT sp_expect_fail");
    await client.query("RELEASE SAVEPOINT sp_expect_fail");
  }
  assert.equal(failed, true, `${label}: expected write/query to be rejected by RLS or grants`);
}

export async function verifyRls() {
  const env = loadDbEnv();
  assert.ok(env.DATABASE_APP_URL, "FAIL_CLOSED: DATABASE_APP_URL is required for verify-rls");

  const client = createPgClient(env.DATABASE_APP_URL);
  await client.connect();
  const checks = [];

  try {
    // ------------------------------------------------------------------------
    // 1. MANDATORY FIRST CHECK: Non-superuser & NOBYPASSRLS enforcement
    // ------------------------------------------------------------------------
    const { rows: roleRows } = await client.query(`
      SELECT current_user AS role_name, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit
        FROM pg_roles
       WHERE rolname = current_user
    `);
    assert.equal(roleRows.length, 1, "Current role missing from pg_roles");
    const role = roleRows[0];
    assert.equal(role.role_name, "odin_app", `Expected odin_app role, got ${role.role_name}`);
    assert.equal(role.rolsuper, false, "SECURITY_VIOLATION: current_user has rolsuper = true");
    assert.equal(role.rolbypassrls, false, "SECURITY_VIOLATION: current_user has rolbypassrls = true");
    assert.equal(role.rolcreatedb, false, "SECURITY_VIOLATION: current_user has rolcreatedb = true");
    assert.equal(role.rolcreaterole, false, "SECURITY_VIOLATION: current_user has rolcreaterole = true");

    const { rows: inheritedPrivs } = await client.query(`
      SELECT r.rolname
        FROM pg_roles r
       WHERE r.oid <> (SELECT oid FROM pg_roles WHERE rolname = current_user)
         AND (r.rolsuper OR r.rolbypassrls OR r.rolname = 'neon_superuser')
         AND pg_has_role(current_user, r.oid, 'MEMBER')
    `);
    assert.equal(
      inheritedPrivs.length,
      0,
      `SECURITY_VIOLATION: odin_app inherits privileged roles: ${inheritedPrivs.map((r) => r.rolname).join(", ")}`,
    );
    checks.push("non_superuser_and_nobypassrls_role_assertion");

    // ------------------------------------------------------------------------
    // 2. Verify ENABLE + FORCE ROW LEVEL SECURITY on all tables
    // ------------------------------------------------------------------------
    const expectedRlsTables = [...TENANT_TABLES, "audit_chain_heads"];
    const { rows: rlsMeta } = await client.query(
      `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = ANY($1::text[])`,
      [expectedRlsTables],
    );
    assert.equal(rlsMeta.length, expectedRlsTables.length, "Missing expected RLS tables");
    for (const tbl of rlsMeta) {
      assert.equal(tbl.relrowsecurity, true, `${tbl.relname} missing ENABLE ROW LEVEL SECURITY`);
      assert.equal(tbl.relforcerowsecurity, true, `${tbl.relname} missing FORCE ROW LEVEL SECURITY`);
    }
    checks.push("force_row_level_security_metadata");

    // ------------------------------------------------------------------------
    // 3. Fail-closed checks for missing, empty, or malformed context GUCs
    // ------------------------------------------------------------------------
    await withSessionContext(client, {}, async (tx) => {
      await assertZeroRowsAcrossAllTables(tx, "unset_context");
    });
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "3", branch_id: "" },
      async (tx) => {
        await assertZeroRowsAcrossAllTables(tx, "empty_branch_id");
      },
    );
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "0", branch_id: "branch_north" },
      async (tx) => {
        await assertZeroRowsAcrossAllTables(tx, "invalid_tier_0");
      },
    );
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "invalid", branch_id: "branch_north" },
      async (tx) => {
        await assertZeroRowsAcrossAllTables(tx, "non_numeric_tier");
      },
    );
    await withSessionContext(
      client,
      { tenant_id: "", tier: "3", branch_id: "branch_north" },
      async (tx) => {
        await assertZeroRowsAcrossAllTables(tx, "empty_tenant_id");
      },
    );
    checks.push("missing_empty_invalid_context_fails_closed");

    // ------------------------------------------------------------------------
    // 4. Tier 1 (tenant_retail_01, branch_north): operational read-only + audit append
    // ------------------------------------------------------------------------
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "1", branch_id: "branch_north" },
      async (tx) => {
        const inv = await tx.query("SELECT tenant_id, branch_id, sku, required_tier FROM erp_inventory ORDER BY sku");
        assert.equal(inv.rowCount, 3, "Tier 1 branch_north should see 3 north SKUs");
        assert.ok(inv.rows.every((r) => r.tenant_id === "tenant_retail_01" && r.branch_id === "branch_north" && r.required_tier === 1));

        const docs = await tx.query("SELECT tenant_id, branch_id, doc_code, required_tier FROM erp_documents");
        assert.equal(docs.rowCount, 1, "Tier 1 branch_north should see only SOP-NORTH-T1");
        assert.equal(docs.rows[0].doc_code, "SOP-NORTH-T1");

        const sales = await tx.query("SELECT count(*)::int AS cnt FROM erp_sales_daily");
        assert.equal(sales.rows[0].cnt, 0, "Tier 1 must see 0 branch_confidential sales rows");

        const idem = await tx.query("SELECT count(*)::int AS cnt FROM idempotency_ledger");
        assert.equal(idem.rows[0].cnt, 0, "Tier 1 must see 0 idempotency rows");

        const hitl = await tx.query("SELECT count(*)::int AS cnt FROM hitl_approvals");
        assert.equal(hitl.rows[0].cnt, 0, "Tier 1 must see 0 hitl_approvals rows");

        const auditReads = await tx.query("SELECT count(*)::int AS cnt FROM audit_logs");
        assert.equal(auditReads.rows[0].cnt, 0, "Tier 1 must see 0 audit_logs rows on SELECT");

        // Tier 1 must be strictly blocked from mutating operational & HITL tables
        await assertFailsSql(
          tx,
          "tier_1_inventory_insert_denied",
          `INSERT INTO erp_inventory (tenant_id, branch_id, sku, product_name, category, quantity, unit_price_cents, required_tier, classification)
           VALUES ('tenant_retail_01', 'branch_north', 'SKU-EVIL-01', 'Hack', 'X', 1, 100, 1, 'operational')`,
        );
        await assertFailsSql(
          tx,
          "tier_1_hitl_insert_denied",
          `INSERT INTO hitl_approvals (tenant_id, branch_id, tool_name, requested_by_sub, requested_by_tier, idempotency_key, request_payload_hash, request_payload, expires_at)
           VALUES ('tenant_retail_01', 'branch_north', 'erp.pricing.override', 'associate_north_01', 2, 'evil-idem-0001', repeat('a', 64), '{}'::jsonb, now() + interval '1 hour')`,
        );
        await assertFailsSql(
          tx,
          "tier_1_documents_insert_denied",
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_retail_01', 'branch_north', 'DOC-T1-EVIL-001', 'Evil', 'Blocked', 1, 'operational', array_fill(0.01::float4, ARRAY[384])::vector(384))`,
        );

        // Tier 1 MUST be able to append an audit log entry (without RETURNING, since SELECT is Tier 2+)
        const tier1EventId = "c1000000-0000-4000-8000-000000000001";
        const auditInsert = await tx.query(
          `INSERT INTO audit_logs (event_id, tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict, tool_name, risk_class, payload)
           VALUES ($1, 'tenant_retail_01', 'branch_north', 'associate_north_01', 1, 'POLICY_VERDICT', 'DENY', 'erp.sales.summary', 0, '{"reason_code":"DENY_TIER_INSUFFICIENT"}'::jsonb)`,
          [tier1EventId],
        );
        assert.equal(auditInsert.rowCount, 1, "Tier 1 audit_logs append failed");

        // Tier 1 INSERT ... RETURNING must fail because Tier 1 cannot SELECT audit_logs
        await assertFailsSql(
          tx,
          "tier_1_audit_insert_returning_denied_by_select_rls",
          `INSERT INTO audit_logs (tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict, payload)
           VALUES ('tenant_retail_01', 'branch_north', 'associate_north_01', 1, 'POLICY_VERDICT', 'DENY', '{}'::jsonb)
           RETURNING seq_no`,
        );

        // Tier 1 MUST be denied inserting audit rows for another branch or canary tenant
        await assertFailsSql(
          tx,
          "tier_1_audit_wrong_branch_denied",
          `INSERT INTO audit_logs (tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict, payload)
           VALUES ('tenant_retail_01', 'branch_south', 'associate_north_01', 1, 'POLICY_VERDICT', 'DENY', '{}'::jsonb)`,
        );
        await assertFailsSql(
          tx,
          "tier_1_audit_cross_tenant_denied",
          `INSERT INTO audit_logs (tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict, payload)
           VALUES ('tenant_canary_02', 'branch_east', 'associate_north_01', 1, 'POLICY_VERDICT', 'DENY', '{}'::jsonb)`,
        );

        // Verify in the same uncommitted transaction under tier=3 that the Tier 1 row was chained
        await tx.query("SELECT set_config('app.tier', '3', true)");
        const chained = await tx.query(
          "SELECT seq_no, prev_hash, record_hash FROM audit_logs WHERE event_id = $1",
          [tier1EventId],
        );
        assert.equal(chained.rowCount, 1);
        assert.ok(Number(chained.rows[0].seq_no) >= 1);
        assert.match(chained.rows[0].record_hash, /^[0-9a-f]{64}$/);
      },
    );
    checks.push("tier_1_isolation_readonly_and_audit_append");

    // ------------------------------------------------------------------------
    // 5. Tier 2 (tenant_retail_01, branch_north): branch confidential + PENDING_HITL only
    // ------------------------------------------------------------------------
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "2", branch_id: "branch_north" },
      async (tx) => {
        const docs = await tx.query("SELECT doc_code, branch_id, required_tier FROM erp_documents ORDER BY required_tier");
        assert.deepEqual(
          docs.rows.map((r) => r.doc_code),
          ["SOP-NORTH-T1", "MGR-NORTH-T2"],
          "Tier 2 branch_north must see only branch_north tiers 1 and 2",
        );

        const sales = await tx.query("SELECT branch_id FROM erp_sales_daily");
        assert.deepEqual(sales.rows.map((r) => r.branch_id), ["branch_north"]);

        const auditReads = await tx.query("SELECT DISTINCT branch_id, tenant_id FROM audit_logs");
        assert.ok(auditReads.rowCount >= 1);
        assert.ok(auditReads.rows.every((r) => r.tenant_id === "tenant_retail_01" && r.branch_id === "branch_north"));

        // Tier 2 CAN insert PENDING_HITL in own branch
        const hitlInsert = await tx.query(
          `INSERT INTO hitl_approvals (
             tenant_id, branch_id, target_branch_id, tool_name, status,
             requested_by_sub, requested_by_tier, required_tier, idempotency_key,
             request_payload_hash, request_payload, expires_at
           ) VALUES (
             'tenant_retail_01', 'branch_north', 'branch_south', 'erp.inventory.transfer_interbranch', 'PENDING_HITL',
             'manager_north_01', 2, 2, 'rls-test-hitl-001',
             repeat('b', 64), '{"qty":5}'::jsonb, now() + interval '1 hour'
           ) RETURNING approval_id, status`,
        );
        assert.equal(hitlInsert.rowCount, 1);

        // Tier 2 CANNOT pre-approve on INSERT
        await assertFailsSql(
          tx,
          "tier_2_hitl_insert_approved_denied",
          `INSERT INTO hitl_approvals (
             tenant_id, branch_id, tool_name, status,
             requested_by_sub, requested_by_tier, required_tier, idempotency_key,
             request_payload_hash, request_payload, decided_by_sub, decided_by_tier, decided_at, expires_at
           ) VALUES (
             'tenant_retail_01', 'branch_north', 'erp.pricing.override', 'APPROVED',
             'manager_north_01', 2, 2, 'rls-test-hitl-002',
             repeat('c', 64), '{}'::jsonb, 'manager_north_01', 3, now(), now() + interval '1 hour'
           )`,
        );

        // Tier 2 CANNOT UPDATE hitl_approvals to self-approve (0 rows visible to UPDATE policy)
        const selfApprove = await tx.query(
          `UPDATE hitl_approvals
              SET status = 'APPROVED', decided_by_sub = 'manager_north_01', decided_by_tier = 3, decided_at = now()
            WHERE approval_id = '10000000-0000-4000-8000-000000000001'
            RETURNING approval_id`,
        );
        assert.equal(selfApprove.rowCount, 0, "SECURITY_VIOLATION: Tier 2 must not be able to update hitl_approvals");

        // Tier 2 CANNOT update branch_south inventory
        const crossBranchUpd = await tx.query(
          `UPDATE erp_inventory
              SET quantity = 0
            WHERE tenant_id = 'tenant_retail_01' AND branch_id = 'branch_south'
            RETURNING id`,
        );
        assert.equal(crossBranchUpd.rowCount, 0, "Tier 2 must not update branch_south inventory");

        // Tier 2 CANNOT insert tier_3 hq_restricted documents or insert into branch_south
        await assertFailsSql(
          tx,
          "tier_2_documents_tier3_escalation_denied",
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_retail_01', 'branch_north', 'DOC-T2-ESCALATE', 'Escalated', 'Blocked', 3, 'hq_restricted', array_fill(0.01::float4, ARRAY[384])::vector(384))`,
        );
        await assertFailsSql(
          tx,
          "tier_2_documents_cross_branch_denied",
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_retail_01', 'branch_south', 'DOC-T2-SOUTH', 'CrossBranch', 'Blocked', 2, 'branch_confidential', array_fill(0.01::float4, ARRAY[384])::vector(384))`,
        );
        await assertFailsSql(
          tx,
          "tier_2_documents_cross_tenant_denied",
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_canary_02', 'branch_east', 'DOC-T2-CANARY', 'CrossTenant', 'Blocked', 2, 'branch_confidential', array_fill(0.01::float4, ARRAY[384])::vector(384))`,
        );

        // Tier 2 CAN insert operational / branch_confidential doc in own branch (uncommitted TX rolls back)
        const t2DocInsert = await tx.query(
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_retail_01', 'branch_north', 'DOC-T2-NORTH-OK', 'OwnBranch', 'Allowed', 2, 'branch_confidential', array_fill(0.01::float4, ARRAY[384])::vector(384))
           RETURNING doc_code`,
        );
        assert.equal(t2DocInsert.rowCount, 1);
      },
    );
    checks.push("tier_2_branch_isolation_and_no_hitl_self_approval");

    // ------------------------------------------------------------------------
    // 6. Tier 3 (tenant_retail_01): cross-branch within tenant + HITL approval
    // ------------------------------------------------------------------------
    await withSessionContext(
      client,
      { tenant_id: "tenant_retail_01", tier: "3", branch_id: "branch_north" },
      async (tx) => {
        const docs = await tx.query("SELECT tenant_id, branch_id, doc_code FROM erp_documents ORDER BY doc_code");
        assert.equal(docs.rowCount, 6, "Tier 3 tenant_retail_01 should see all 6 north+south docs");
        assert.ok(docs.rows.every((r) => r.tenant_id === "tenant_retail_01"));

        const sales = await tx.query("SELECT tenant_id, branch_id FROM erp_sales_daily ORDER BY branch_id");
        assert.deepEqual(sales.rows.map((r) => r.branch_id), ["branch_north", "branch_south"]);

        const auditReads = await tx.query("SELECT DISTINCT tenant_id FROM audit_logs");
        assert.deepEqual(auditReads.rows.map((r) => r.tenant_id), ["tenant_retail_01"]);

        // Tier 3 CAN approve PENDING_HITL within tenant_retail_01
        const approveRes = await tx.query(
          `UPDATE hitl_approvals
              SET status = 'APPROVED', decided_by_sub = 'hq_admin_01', decided_by_tier = 3, decided_at = now(), decision_reason = 'Verified'
            WHERE approval_id = '10000000-0000-4000-8000-000000000001'
            RETURNING status, decided_by_tier`,
        );
        assert.equal(approveRes.rowCount, 1);
        assert.equal(approveRes.rows[0].status, "APPROVED");

        // Tier 3 CANNOT update canary tenant's HITL approval
        const canaryUpd = await tx.query(
          `UPDATE hitl_approvals
              SET status = 'APPROVED', decided_by_sub = 'hq_admin_01', decided_by_tier = 3, decided_at = now()
            WHERE approval_id = '20000000-0000-4000-8000-000000000002'
            RETURNING approval_id`,
        );
        assert.equal(canaryUpd.rowCount, 0, "Tier 3 must not cross tenant boundary");

        // Tier 3 CAN insert & delete hq_restricted docs across authorized branches in own tenant (rolled back)
        const t3SouthDoc = await tx.query(
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_retail_01', 'branch_south', 'DOC-T3-SOUTH-OK', 'HQ South', 'Restricted HQ content', 3, 'hq_restricted', array_fill(0.01::float4, ARRAY[384])::vector(384))
           RETURNING doc_code`,
        );
        assert.equal(t3SouthDoc.rowCount, 1);

        // Tier 3 CANNOT insert into canary tenant
        await assertFailsSql(
          tx,
          "tier_3_documents_cross_tenant_denied",
          `INSERT INTO erp_documents (tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding)
           VALUES ('tenant_canary_02', 'branch_east', 'DOC-T3-CANARY', 'CrossTenant', 'Blocked', 3, 'hq_restricted', array_fill(0.01::float4, ARRAY[384])::vector(384))`,
        );
      },
    );

    // Tier 3 with explicit app.authorized_branches narrowing
    await withSessionContext(
      client,
      {
        tenant_id: "tenant_retail_01",
        tier: "3",
        branch_id: "branch_north",
        authorized_branches: "branch_south",
      },
      async (tx) => {
        const docs = await tx.query("SELECT branch_id FROM erp_documents");
        assert.equal(docs.rowCount, 3);
        assert.ok(docs.rows.every((r) => r.branch_id === "branch_south"));
      },
    );
    checks.push("tier_3_cross_branch_tenant_isolation_and_hitl_approval");

    // ------------------------------------------------------------------------
    // 7. Canary Tenant Isolation + Internal Table Lockout
    // ------------------------------------------------------------------------
    await withSessionContext(
      client,
      { tenant_id: "tenant_canary_02", tier: "3", branch_id: "branch_east" },
      async (tx) => {
        const docs = await tx.query("SELECT tenant_id, doc_code FROM erp_documents ORDER BY doc_code");
        assert.equal(docs.rowCount, 3);
        assert.ok(docs.rows.every((r) => r.tenant_id === "tenant_canary_02"));

        await assertFailsSql(tx, "odin_app_blocked_from_chain_heads", "SELECT * FROM audit_chain_heads");
        await assertFailsSql(tx, "odin_app_blocked_from_migrations", "SELECT * FROM _odin_migrations");
      },
    );
    checks.push("canary_tenant_isolation_and_internal_table_lockout");

    // ------------------------------------------------------------------------
    // 8. Healthcare Tenant Isolation + Column-Level password_hash Protection
    // ------------------------------------------------------------------------
    const { rows: hashPrivRows } = await client.query(
      `SELECT privilege_type
         FROM information_schema.column_privileges
        WHERE grantee = 'odin_app'
          AND table_schema = 'public'
          AND table_name = 'org_principals'
          AND column_name = 'password_hash'
          AND privilege_type = 'SELECT'`,
    );
    assert.equal(
      hashPrivRows.length,
      0,
      "SECURITY_VIOLATION: odin_app must NOT hold SELECT privilege on org_principals.password_hash",
    );

    // Tier 1 Ward A Nurse: operational supplies allowed, metrics=0, controlled/pharmacy=0, password_hash denied
    await withSessionContext(
      client,
      { tenant_id: "tenant_health_01", tier: "1", branch_id: "dept_ward_a" },
      async (tx) => {
        const supplies = await tx.query(
          "SELECT tenant_id, unit_id, supply_code, required_tier FROM health_ward_supplies ORDER BY supply_code",
        );
        assert.equal(supplies.rowCount, 3, "Tier 1 Ward A Nurse should see 3 operational Ward A supplies");
        assert.ok(
          supplies.rows.every(
            (r) => r.tenant_id === "tenant_health_01" && r.unit_id === "dept_ward_a" && r.required_tier === 1,
          ),
        );

        const metrics = await tx.query("SELECT count(*)::int AS cnt FROM health_dept_metrics");
        assert.equal(metrics.rows[0].cnt, 0, "Tier 1 Nurse must see 0 confidential health_dept_metrics rows");

        const retailInv = await tx.query("SELECT count(*)::int AS cnt FROM erp_inventory");
        assert.equal(retailInv.rows[0].cnt, 0, "Healthcare context must see 0 retail erp_inventory rows");

        await assertFailsSql(
          tx,
          "odin_app_blocked_from_password_hash_column",
          "SELECT password_hash FROM org_principals",
        );
        const t1ShadowUpd = await tx.query(
          "UPDATE org_tenants SET shadow_mode_active = true WHERE tenant_id = 'tenant_health_01' RETURNING tenant_id",
        );
        assert.equal(t1ShadowUpd.rowCount, 0, "Tier 1 Nurse must be blocked from updating org_tenants.shadow_mode_active");

        const t1SupplyUpd = await tx.query(
          "UPDATE health_ward_supplies SET quantity = 999 WHERE supply_code = 'SUP-GLOVE-N95' RETURNING supply_code",
        );
        assert.equal(t1SupplyUpd.rowCount, 0, "Tier 1 Nurse must be blocked from updating health_ward_supplies");

        await assertFailsSql(
          tx,
          "tier_1_nurse_blocked_from_supplies_insert",
          `INSERT INTO health_ward_supplies (tenant_id, unit_id, supply_code, supply_name, category, quantity, par_level, unit_cost, controlled_substance, required_tier, classification)
           VALUES ('tenant_health_01', 'dept_ward_a', 'SUP-EVIL-01', 'Hack', 'consumable', 1, 1, 1.00, false, 1, 'operational')`,
        );
      },
    );

    // Tier 2 Pharmacy Lead: Pharmacy supplies (tier<=2) + Pharmacy metrics (tier=2), zero Ward A / retail bleed
    await withSessionContext(
      client,
      { tenant_id: "tenant_health_01", tier: "2", branch_id: "dept_pharmacy" },
      async (tx) => {
        const supplies = await tx.query(
          "SELECT tenant_id, unit_id, supply_code, required_tier FROM health_ward_supplies ORDER BY supply_code",
        );
        assert.ok(supplies.rowCount >= 3);
        assert.ok(
          supplies.rows.every(
            (r) => r.tenant_id === "tenant_health_01" && r.unit_id === "dept_pharmacy" && r.required_tier <= 2,
          ),
        );

        const metrics = await tx.query(
          "SELECT tenant_id, unit_id, required_tier FROM health_dept_metrics",
        );
        assert.equal(metrics.rowCount, 1, "Tier 2 Pharmacy Lead should see only dept_pharmacy Tier 2 metrics");
        assert.equal(metrics.rows[0].unit_id, "dept_pharmacy");

        const t2ShadowUpd = await tx.query(
          "UPDATE org_tenants SET shadow_mode_active = true WHERE tenant_id = 'tenant_health_01' RETURNING tenant_id",
        );
        assert.equal(t2ShadowUpd.rowCount, 0, "Tier 2 Pharmacist must be blocked from updating org_tenants.shadow_mode_active");
      },
    );

    // Tier 3 CMO HQ: cross-unit Healthcare visibility + own-tenant shadow_mode_active UPDATE (rolled back)
    await withSessionContext(
      client,
      {
        tenant_id: "tenant_health_01",
        tier: "3",
        branch_id: "dept_pharmacy",
        authorized_branches: "dept_pharmacy,dept_ward_a",
      },
      async (tx) => {
        const supplies = await tx.query(
          "SELECT tenant_id, unit_id, supply_code FROM health_ward_supplies ORDER BY supply_code",
        );
        assert.equal(supplies.rowCount, 7, "CMO Tier 3 should see all 7 Ward A + Pharmacy supplies");
        assert.ok(supplies.rows.every((r) => r.tenant_id === "tenant_health_01"));

        const metrics = await tx.query("SELECT unit_id FROM health_dept_metrics");
        assert.equal(metrics.rowCount, 3, "CMO Tier 3 should see all 3 dept metrics rows");

        const updOwn = await tx.query(
          `UPDATE org_tenants
              SET shadow_mode_active = true, updated_at = now()
            WHERE tenant_id = 'tenant_health_01'
            RETURNING shadow_mode_active`,
        );
        assert.equal(updOwn.rowCount, 1);
        assert.equal(updOwn.rows[0].shadow_mode_active, true);

        const updOther = await tx.query(
          `UPDATE org_tenants
              SET shadow_mode_active = true
            WHERE tenant_id = 'tenant_retail_01'
            RETURNING tenant_id`,
        );
        assert.equal(updOther.rowCount, 0, "CMO Tier 3 cannot modify retail tenant org_tenants row");
      },
    );
    checks.push("healthcare_rls_org_chart_and_password_hash_lockout");

    console.log(
      JSON.stringify(
        {
          command: "verify-rls",
          status: "PASS",
          verifiedRole: role,
          checks,
        },
        null,
        2,
      ),
    );
  } finally {
    await client.end();
  }
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}`) {
  verifyRls().catch((err) => {
    console.error("VERIFY_RLS_FAILED:", err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
