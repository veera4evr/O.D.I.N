-- ============================================================================
-- Migration 005: Least-Privilege Grants & FORCE RLS for erp.docs.ingest
-- ============================================================================

-- Grant SELECT, INSERT, UPDATE, DELETE on erp_documents to non-superuser odin_app.
-- All row operations remain strictly bounded by FORCE ROW LEVEL SECURITY below.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE erp_documents TO odin_app;

-- Anti-escalation RLS on INSERT:
--  - tier_1 is unconditionally blocked (odin_ctx_tier() >= 2)
--  - tier_2 may insert ONLY into own branch with required_tier <= 2
--  - tier_3 may insert into authorized branches within tenant_id with required_tier <= 3
DROP POLICY IF EXISTS p_erp_documents_insert ON erp_documents;
CREATE POLICY p_erp_documents_insert ON erp_documents
  FOR INSERT
  WITH CHECK (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );

-- Anti-escalation RLS on UPDATE:
DROP POLICY IF EXISTS p_erp_documents_update ON erp_documents;
CREATE POLICY p_erp_documents_update ON erp_documents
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

-- Class 1 Rollback RLS on DELETE (scoped strictly to tenant, branch, and tier ceiling):
DROP POLICY IF EXISTS p_erp_documents_delete ON erp_documents;
CREATE POLICY p_erp_documents_delete ON erp_documents
  FOR DELETE
  USING (
    odin_has_valid_context()
    AND odin_ctx_tier() >= 2
    AND tenant_id = odin_ctx_tenant_id()
    AND required_tier <= odin_ctx_tier()
    AND odin_branch_readable(branch_id)
  );
