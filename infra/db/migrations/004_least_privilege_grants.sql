-- ============================================================================
-- Migration 004: Least-Privilege Grants for odin_app
-- ============================================================================

REVOKE ALL ON TABLE _odin_migrations FROM PUBLIC;
REVOKE ALL ON TABLE audit_chain_heads FROM PUBLIC;
REVOKE ALL ON TABLE audit_logs FROM PUBLIC;
REVOKE ALL ON TABLE erp_inventory FROM PUBLIC;
REVOKE ALL ON TABLE erp_sales_daily FROM PUBLIC;
REVOKE ALL ON TABLE erp_documents FROM PUBLIC;
REVOKE ALL ON TABLE idempotency_ledger FROM PUBLIC;
REVOKE ALL ON TABLE hitl_approvals FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO odin_app;

-- Operational & retrieval tables
GRANT SELECT, INSERT, UPDATE ON TABLE erp_inventory TO odin_app;
GRANT SELECT ON TABLE erp_sales_daily TO odin_app;
GRANT SELECT ON TABLE erp_documents TO odin_app;
GRANT SELECT, INSERT, UPDATE ON TABLE idempotency_ledger TO odin_app;
GRANT SELECT, INSERT, UPDATE ON TABLE hitl_approvals TO odin_app;

-- Append-only audit_logs: SELECT + INSERT only (no UPDATE/DELETE/TRUNCATE)
GRANT SELECT, INSERT ON TABLE audit_logs TO odin_app;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM odin_app, PUBLIC;
REVOKE ALL ON TABLE audit_chain_heads FROM odin_app, PUBLIC;
REVOKE ALL ON TABLE _odin_migrations FROM odin_app, PUBLIC;
