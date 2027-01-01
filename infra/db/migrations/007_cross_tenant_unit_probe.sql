-- ============================================================================
-- Migration 007: Zero-Leakage Boolean Foreign Org-Unit Check Helper
-- Preserves 001-006 checksums untouched. Enables deterministic DENY_CROSS_TENANT
-- attribution in policy-engine without exposing foreign tenant IDs or rows.
-- ============================================================================

CREATE OR REPLACE FUNCTION odin_is_foreign_org_unit(
  p_caller_tenant_id TEXT,
  p_unit_id TEXT
)
RETURNS BOOLEAN
LANGUAGE SQL
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public.org_units u
      JOIN public.org_tenants t ON t.tenant_id = u.tenant_id
     WHERE u.unit_id = btrim(p_unit_id)
       AND u.tenant_id <> btrim(p_caller_tenant_id)
       AND u.is_active = true
       AND t.is_active = true
  );
$$;

REVOKE ALL ON FUNCTION odin_is_foreign_org_unit(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION odin_is_foreign_org_unit(TEXT, TEXT) TO odin_app;
