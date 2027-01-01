-- ============================================================================
-- Migration 006: Dynamic PostgreSQL Org-Chart, Least-Privilege IdP Lookup,
--                and Multi-Sector Healthcare ERP Domain Tables
-- Additive-only migration (preserves 001-005 SHA-256 checksums untouched).
-- ============================================================================

-- 1. Broaden tool_name & audit event_type CHECK constraints from Migration 001
--    to support Healthcare adapter tools (`health.*`) and OIDC `AUTH_EVENT` logs.
DO $$
DECLARE
  rec RECORD;
BEGIN
  FOR rec IN
    SELECT con.conname, cls.relname
      FROM pg_constraint con
      JOIN pg_class cls ON cls.oid = con.conrelid
      JOIN pg_namespace nsp ON nsp.oid = cls.relnamespace
     WHERE nsp.nspname = 'public'
       AND con.contype = 'c'
       AND cls.relname IN ('idempotency_ledger', 'hitl_approvals', 'audit_logs')
       AND (
         pg_get_constraintdef(con.oid) LIKE '%tool_name%'
         OR (cls.relname = 'audit_logs' AND pg_get_constraintdef(con.oid) LIKE '%event_type%')
       )
  LOOP
    EXECUTE format('ALTER TABLE %I DROP CONSTRAINT IF EXISTS %I', rec.relname, rec.conname);
  END LOOP;
END;
$$;

ALTER TABLE idempotency_ledger
  ADD CONSTRAINT chk_idempotency_tool_name
  CHECK (tool_name ~ '^(erp|health)\.[a-z0-9_]+\.[a-z0-9_]+$');

ALTER TABLE hitl_approvals
  ADD CONSTRAINT chk_hitl_tool_name
  CHECK (tool_name ~ '^(erp|health)\.[a-z0-9_]+\.[a-z0-9_]+$');

ALTER TABLE audit_logs
  ADD CONSTRAINT chk_audit_tool_name
  CHECK (tool_name IS NULL OR tool_name ~ '^(erp|health)\.[a-z0-9_]+\.[a-z0-9_]+$');

ALTER TABLE audit_logs
  ADD CONSTRAINT chk_audit_event_type
  CHECK (
    event_type IN (
      'POLICY_VERDICT',
      'RETRIEVAL_QUERY',
      'TOOL_EXECUTION',
      'SHADOW_PREVIEW',
      'CLASS1_ROLLBACK',
      'HITL_SUBMITTED',
      'HITL_DECISION',
      'SECURITY_VIOLATION',
      'AUTH_EVENT'
    )
  );

-- 2. Dynamic Org-Chart & Tenant Registry Tables
CREATE TABLE IF NOT EXISTS org_tenants (
  tenant_id           TEXT PRIMARY KEY CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  display_name        TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 2 AND 128),
  sector              TEXT NOT NULL CHECK (sector IN ('retail', 'healthcare')),
  shadow_mode_default BOOLEAN NOT NULL DEFAULT false,
  shadow_mode_active  BOOLEAN NOT NULL DEFAULT false,
  is_active           BOOLEAN NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS org_units (
  tenant_id      TEXT NOT NULL REFERENCES org_tenants(tenant_id),
  unit_id        TEXT NOT NULL CHECK (unit_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  display_name   TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 2 AND 128),
  parent_unit_id TEXT NULL,
  is_active      BOOLEAN NOT NULL DEFAULT true,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, unit_id),
  FOREIGN KEY (tenant_id, parent_unit_id) REFERENCES org_units(tenant_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_org_units_tenant_active
  ON org_units (tenant_id, is_active);

CREATE TABLE IF NOT EXISTS org_principals (
  principal_sub    TEXT PRIMARY KEY CHECK (principal_sub ~ '^[a-zA-Z0-9._:@-]{3,128}$'),
  tenant_id        TEXT NOT NULL,
  email            TEXT NOT NULL UNIQUE CHECK (char_length(email) BETWEEN 5 AND 254),
  display_name     TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 2 AND 128),
  role_title       TEXT NOT NULL CHECK (char_length(role_title) BETWEEN 2 AND 128),
  tier             SMALLINT NOT NULL CHECK (tier IN (1, 2, 3)),
  primary_unit_id  TEXT NOT NULL,
  authorized_units TEXT[] NOT NULL CHECK (
    cardinality(authorized_units) >= 1
    AND primary_unit_id = ANY (authorized_units)
    AND (tier = 3 OR cardinality(authorized_units) = 1)
  ),
  password_hash    TEXT NOT NULL CHECK (password_hash ~ '^scrypt\$[0-9]+\$[0-9]+\$[0-9]+\$[0-9a-f]+\$[0-9a-f]+$'),
  is_active        BOOLEAN NOT NULL DEFAULT true,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, primary_unit_id) REFERENCES org_units(tenant_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_org_principals_tenant_tier
  ON org_principals (tenant_id, tier, is_active);

-- 3. Healthcare Sector ERP Domain Tables
CREATE TABLE IF NOT EXISTS health_ward_supplies (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  unit_id              TEXT NOT NULL CHECK (unit_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  supply_code          TEXT NOT NULL CHECK (char_length(supply_code) BETWEEN 3 AND 64),
  supply_name          TEXT NOT NULL CHECK (char_length(supply_name) BETWEEN 2 AND 160),
  category             TEXT NOT NULL CHECK (category IN ('medication', 'consumable', 'diagnostic')),
  quantity             INTEGER NOT NULL CHECK (quantity >= 0),
  par_level            INTEGER NOT NULL CHECK (par_level >= 0),
  unit_cost            NUMERIC(12, 2) NOT NULL CHECK (unit_cost >= 0),
  controlled_substance BOOLEAN NOT NULL DEFAULT false,
  required_tier        SMALLINT NOT NULL CHECK (required_tier IN (1, 2, 3)),
  classification       TEXT NOT NULL CHECK (classification IN ('operational', 'branch_confidential', 'hq_restricted')),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, unit_id, supply_code),
  FOREIGN KEY (tenant_id, unit_id) REFERENCES org_units(tenant_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_health_ward_supplies_scope
  ON health_ward_supplies (tenant_id, unit_id, required_tier);

CREATE TABLE IF NOT EXISTS health_dept_metrics (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  unit_id              TEXT NOT NULL CHECK (unit_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  metric_date          DATE NOT NULL,
  patient_encounters   INTEGER NOT NULL CHECK (patient_encounters >= 0),
  formulary_spend      NUMERIC(14, 2) NOT NULL CHECK (formulary_spend >= 0),
  billing_variance     NUMERIC(14, 2) NOT NULL,
  compliance_incidents INTEGER NOT NULL CHECK (compliance_incidents >= 0),
  required_tier        SMALLINT NOT NULL DEFAULT 2 CHECK (required_tier IN (2, 3)),
  classification       TEXT NOT NULL DEFAULT 'branch_confidential'
                         CHECK (classification IN ('branch_confidential', 'hq_restricted')),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, unit_id, metric_date),
  FOREIGN KEY (tenant_id, unit_id) REFERENCES org_units(tenant_id, unit_id)
);

CREATE INDEX IF NOT EXISTS idx_health_dept_metrics_scope
  ON health_dept_metrics (tenant_id, unit_id, required_tier, metric_date DESC);

-- 4. Enable & FORCE Row-Level Security across all new tables
ALTER TABLE org_tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_tenants FORCE ROW LEVEL SECURITY;

ALTER TABLE org_units ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_units FORCE ROW LEVEL SECURITY;

ALTER TABLE org_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_principals FORCE ROW LEVEL SECURITY;

ALTER TABLE health_ward_supplies ENABLE ROW LEVEL SECURITY;
ALTER TABLE health_ward_supplies FORCE ROW LEVEL SECURITY;

ALTER TABLE health_dept_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE health_dept_metrics FORCE ROW LEVEL SECURITY;

-- org_tenants policies: tenant-scoped reads; Tier 3 only may persist shadow_mode_active
DROP POLICY IF EXISTS p_org_tenants_select ON org_tenants;
CREATE POLICY p_org_tenants_select ON org_tenants
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
  );

DROP POLICY IF EXISTS p_org_tenants_update ON org_tenants;
CREATE POLICY p_org_tenants_update ON org_tenants
  FOR UPDATE
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND odin_ctx_tier() = 3
  )
  WITH CHECK (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND odin_ctx_tier() = 3
  );

-- org_units policies: strictly scoped to authenticated tenant
DROP POLICY IF EXISTS p_org_units_select ON org_units;
CREATE POLICY p_org_units_select ON org_units
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
  );

-- org_principals policies: tenant + unit scope (Tier 3 tenant-wide across authorized units)
DROP POLICY IF EXISTS p_org_principals_select ON org_principals;
CREATE POLICY p_org_principals_select ON org_principals
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND (
      odin_ctx_tier() = 3
      OR odin_branch_readable(primary_unit_id)
    )
  );

-- health_ward_supplies policies: tenant + tier + unit RLS (mutations restricted to Tier >= 2)
DROP POLICY IF EXISTS p_health_ward_supplies_select ON health_ward_supplies;
CREATE POLICY p_health_ward_supplies_select ON health_ward_supplies
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(unit_id)
  );

DROP POLICY IF EXISTS p_health_ward_supplies_insert ON health_ward_supplies;
CREATE POLICY p_health_ward_supplies_insert ON health_ward_supplies
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() IN (2, 3)
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(unit_id)
  );

DROP POLICY IF EXISTS p_health_ward_supplies_update ON health_ward_supplies;
CREATE POLICY p_health_ward_supplies_update ON health_ward_supplies
  FOR UPDATE
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() IN (2, 3)
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(unit_id)
  )
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() IN (2, 3)
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(unit_id)
  );

-- health_dept_metrics policies: read-only confidential metrics restricted to Tier >= 2
DROP POLICY IF EXISTS p_health_dept_metrics_select ON health_dept_metrics;
CREATE POLICY p_health_dept_metrics_select ON health_dept_metrics
  FOR SELECT
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(unit_id)
  );

-- 5. Least-Privilege Grants for `odin_app`
REVOKE ALL ON TABLE org_tenants FROM PUBLIC;
REVOKE ALL ON TABLE org_units FROM PUBLIC;
REVOKE ALL ON TABLE org_principals FROM PUBLIC;
REVOKE ALL ON TABLE health_ward_supplies FROM PUBLIC;
REVOKE ALL ON TABLE health_dept_metrics FROM PUBLIC;

REVOKE ALL ON TABLE org_tenants FROM odin_app;
REVOKE ALL ON TABLE org_units FROM odin_app;
REVOKE ALL ON TABLE org_principals FROM odin_app;
REVOKE ALL ON TABLE health_ward_supplies FROM odin_app;
REVOKE ALL ON TABLE health_dept_metrics FROM odin_app;

GRANT SELECT ON TABLE org_tenants TO odin_app;
GRANT UPDATE (shadow_mode_active, updated_at) ON TABLE org_tenants TO odin_app;

GRANT SELECT ON TABLE org_units TO odin_app;

GRANT SELECT (
  principal_sub,
  tenant_id,
  email,
  display_name,
  role_title,
  tier,
  primary_unit_id,
  authorized_units,
  is_active,
  created_at,
  updated_at
) ON TABLE org_principals TO odin_app;
REVOKE SELECT (password_hash) ON TABLE org_principals FROM odin_app, PUBLIC;

GRANT SELECT, INSERT, UPDATE ON TABLE health_ward_supplies TO odin_app;
GRANT SELECT ON TABLE health_dept_metrics TO odin_app;

-- 6. Hardened SECURITY DEFINER Single-Principal OIDC IdP Lookup Helper
--    Locked search_path, PUBLIC revoked, odin_app EXECUTE only, active check enforced.
CREATE OR REPLACE FUNCTION odin_idp_lookup_principal(p_identifier TEXT)
RETURNS TABLE (
  principal_sub       TEXT,
  tenant_id           TEXT,
  email               TEXT,
  display_name        TEXT,
  role_title          TEXT,
  tier                SMALLINT,
  primary_unit_id     TEXT,
  authorized_units    TEXT[],
  password_hash       TEXT,
  sector              TEXT,
  tenant_display_name TEXT,
  shadow_mode_default BOOLEAN,
  shadow_mode_active  BOOLEAN
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    p.principal_sub,
    p.tenant_id,
    p.email,
    p.display_name,
    p.role_title,
    p.tier,
    p.primary_unit_id,
    p.authorized_units,
    p.password_hash,
    t.sector,
    t.display_name AS tenant_display_name,
    t.shadow_mode_default,
    t.shadow_mode_active
  FROM public.org_principals p
  JOIN public.org_tenants t
    ON t.tenant_id = p.tenant_id
  JOIN public.org_units u
    ON u.tenant_id = p.tenant_id
   AND u.unit_id = p.primary_unit_id
  WHERE (
      lower(p.email) = lower(btrim(p_identifier))
      OR p.principal_sub = btrim(p_identifier)
    )
    AND p.is_active = true
    AND t.is_active = true
    AND u.is_active = true
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION odin_idp_lookup_principal(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION odin_idp_lookup_principal(TEXT) TO odin_app;
