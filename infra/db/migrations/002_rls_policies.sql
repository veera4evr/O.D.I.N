-- ============================================================================
-- Migration 002: Fail-Closed Session Context Helpers & FORCE ROW LEVEL SECURITY
-- ============================================================================

CREATE OR REPLACE FUNCTION odin_ctx_tenant_id()
RETURNS TEXT
LANGUAGE SQL
STABLE
AS $$
  SELECT NULLIF(btrim(current_setting('app.tenant_id', true)), '');
$$;

CREATE OR REPLACE FUNCTION odin_ctx_branch_id()
RETURNS TEXT
LANGUAGE SQL
STABLE
AS $$
  SELECT NULLIF(btrim(current_setting('app.branch_id', true)), '');
$$;

CREATE OR REPLACE FUNCTION odin_ctx_tier()
RETURNS SMALLINT
LANGUAGE SQL
STABLE
AS $$
  SELECT CASE
    WHEN NULLIF(btrim(current_setting('app.tier', true)), '') IN ('1', '2', '3')
      THEN btrim(current_setting('app.tier', true))::smallint
    ELSE NULL
  END;
$$;

CREATE OR REPLACE FUNCTION odin_ctx_authorized_branches()
RETURNS TEXT[]
LANGUAGE SQL
STABLE
AS $$
  SELECT CASE
    WHEN NULLIF(btrim(current_setting('app.authorized_branches', true)), '') IS NULL THEN NULL
    ELSE string_to_array(btrim(current_setting('app.authorized_branches', true)), ',')
  END;
$$;

CREATE OR REPLACE FUNCTION odin_has_valid_context()
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
  SELECT odin_ctx_tenant_id() IS NOT NULL
    AND odin_ctx_tier() IS NOT NULL
    AND odin_ctx_branch_id() IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION odin_branch_readable(row_branch_id TEXT)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
  SELECT odin_has_valid_context()
    AND (
      (odin_ctx_tier() IN (1, 2) AND row_branch_id = odin_ctx_branch_id())
      OR (
        odin_ctx_tier() = 3
        AND (
          odin_ctx_authorized_branches() IS NULL
          OR row_branch_id = ANY(odin_ctx_authorized_branches())
        )
      )
    );
$$;

-- Enable & FORCE RLS on all tenant-scoped tables and internal chain heads
ALTER TABLE erp_inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE erp_inventory FORCE ROW LEVEL SECURITY;

ALTER TABLE erp_sales_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE erp_sales_daily FORCE ROW LEVEL SECURITY;

ALTER TABLE erp_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE erp_documents FORCE ROW LEVEL SECURITY;

ALTER TABLE idempotency_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_ledger FORCE ROW LEVEL SECURITY;

ALTER TABLE hitl_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approvals FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain_heads FORCE ROW LEVEL SECURITY;

-- ----------------------------------------------------------------------------
-- 1. erp_inventory: tier_1 read-only operational; tier_2/3 read+write in scope
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_erp_inventory_select ON erp_inventory;
CREATE POLICY p_erp_inventory_select ON erp_inventory
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_erp_inventory_insert ON erp_inventory;
CREATE POLICY p_erp_inventory_insert ON erp_inventory
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_erp_inventory_update ON erp_inventory;
CREATE POLICY p_erp_inventory_update ON erp_inventory
  FOR UPDATE
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  )
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

-- ----------------------------------------------------------------------------
-- 2. erp_sales_daily: read-only confidential KPIs (tier >= 2, branch scoped)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_erp_sales_daily_select ON erp_sales_daily;
CREATE POLICY p_erp_sales_daily_select ON erp_sales_daily
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

-- ----------------------------------------------------------------------------
-- 3. erp_documents: pre-filtered SOP/policy/memo reads across 3 tiers
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_erp_documents_select ON erp_documents;
CREATE POLICY p_erp_documents_select ON erp_documents
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

-- ----------------------------------------------------------------------------
-- 4. idempotency_ledger: strictly tier >= 2 (tier_1 blocked from reads & writes)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_idempotency_ledger_select ON idempotency_ledger;
CREATE POLICY p_idempotency_ledger_select ON idempotency_ledger
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_idempotency_ledger_insert ON idempotency_ledger;
CREATE POLICY p_idempotency_ledger_insert ON idempotency_ledger
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_idempotency_ledger_update ON idempotency_ledger;
CREATE POLICY p_idempotency_ledger_update ON idempotency_ledger
  FOR UPDATE
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  )
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

-- ----------------------------------------------------------------------------
-- 5. hitl_approvals:
--    - tier_1: blocked from reads & writes (0 rows)
--    - tier_2: SELECT own branch; INSERT ONLY status='PENDING_HITL' in own branch
--    - tier_3: SELECT tenant-wide; UPDATE decisions (APPROVED/REJECTED/EXECUTED/EXPIRED)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_hitl_approvals_select ON hitl_approvals;
CREATE POLICY p_hitl_approvals_select ON hitl_approvals
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_hitl_approvals_insert ON hitl_approvals;
CREATE POLICY p_hitl_approvals_insert ON hitl_approvals
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND odin_ctx_tier() IN (2, 3)
    AND status = 'PENDING_HITL'
    AND decided_by_sub IS NULL
    AND decided_by_tier IS NULL
    AND decided_at IS NULL
    AND requested_by_tier = odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

DROP POLICY IF EXISTS p_hitl_approvals_update ON hitl_approvals;
CREATE POLICY p_hitl_approvals_update ON hitl_approvals
  FOR UPDATE
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() = 3
    AND tenant_id = odin_ctx_tenant_id()
    AND odin_branch_readable(branch_id)
  )
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() = 3
    AND tenant_id = odin_ctx_tenant_id()
    AND status IN ('APPROVED', 'REJECTED', 'EXECUTED', 'EXPIRED')
    AND odin_branch_readable(branch_id)
  );

-- ----------------------------------------------------------------------------
-- 6. audit_logs:
--    - INSERT: tiers 1..3 scoped strictly to app.tenant_id (with branch consistency)
--    - SELECT: tier_3 tenant-wide, tier_2 own branch, tier_1 strictly 0 rows
--    - UPDATE/DELETE: no permissive policies (blocked by RLS + WORM triggers + REVOKE)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS p_audit_logs_select ON audit_logs;
CREATE POLICY p_audit_logs_select ON audit_logs
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND (
      (odin_ctx_tier() = 3 AND odin_branch_readable(branch_id))
      OR (odin_ctx_tier() = 2 AND branch_id = odin_ctx_branch_id())
    )
  );

DROP POLICY IF EXISTS p_audit_logs_insert ON audit_logs;
CREATE POLICY p_audit_logs_insert ON audit_logs
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND (
      (odin_ctx_tier() = 3 AND odin_branch_readable(branch_id))
      OR (odin_ctx_tier() IN (1, 2) AND branch_id = odin_ctx_branch_id())
    )
  );
