-- ============================================================================
-- Migration 001: Extensions & Multi-Tenant Retail ERP + WORM Audit Tables
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS _odin_migrations (
  version TEXT PRIMARY KEY,
  checksum CHAR(64) NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS erp_inventory (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  sku TEXT NOT NULL CHECK (char_length(sku) BETWEEN 1 AND 64),
  product_name TEXT NOT NULL CHECK (char_length(product_name) BETWEEN 1 AND 256),
  category TEXT NOT NULL CHECK (char_length(category) BETWEEN 1 AND 128),
  quantity INTEGER NOT NULL CHECK (quantity >= 0),
  reorder_point INTEGER NOT NULL DEFAULT 10 CHECK (reorder_point >= 0),
  unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents >= 0),
  required_tier SMALLINT NOT NULL DEFAULT 1 CHECK (required_tier IN (1, 2, 3)),
  classification TEXT NOT NULL DEFAULT 'operational' CHECK (
    (required_tier = 1 AND classification = 'operational')
    OR (required_tier = 2 AND classification = 'branch_confidential')
    OR (required_tier = 3 AND classification = 'hq_restricted')
  ),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, branch_id, sku)
);

CREATE INDEX IF NOT EXISTS idx_erp_inventory_scope
  ON erp_inventory (tenant_id, branch_id, required_tier);

CREATE TABLE IF NOT EXISTS erp_sales_daily (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  business_date DATE NOT NULL,
  gross_revenue_cents BIGINT NOT NULL CHECK (gross_revenue_cents >= 0),
  gross_margin_bps INTEGER NOT NULL CHECK (gross_margin_bps BETWEEN 0 AND 10000),
  transactions_count INTEGER NOT NULL CHECK (transactions_count >= 0),
  required_tier SMALLINT NOT NULL DEFAULT 2 CHECK (required_tier IN (1, 2, 3)),
  classification TEXT NOT NULL DEFAULT 'branch_confidential' CHECK (
    (required_tier = 1 AND classification = 'operational')
    OR (required_tier = 2 AND classification = 'branch_confidential')
    OR (required_tier = 3 AND classification = 'hq_restricted')
  ),
  notes TEXT,
  UNIQUE (tenant_id, branch_id, business_date)
);

CREATE INDEX IF NOT EXISTS idx_erp_sales_daily_scope
  ON erp_sales_daily (tenant_id, branch_id, required_tier);

CREATE TABLE IF NOT EXISTS erp_documents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  doc_code TEXT NOT NULL CHECK (char_length(doc_code) BETWEEN 1 AND 64),
  title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 256),
  content TEXT NOT NULL CHECK (char_length(content) >= 1),
  required_tier SMALLINT NOT NULL CHECK (required_tier IN (1, 2, 3)),
  classification TEXT NOT NULL CHECK (
    (required_tier = 1 AND classification = 'operational')
    OR (required_tier = 2 AND classification = 'branch_confidential')
    OR (required_tier = 3 AND classification = 'hq_restricted')
  ),
  embedding vector(384) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, branch_id, doc_code)
);

CREATE INDEX IF NOT EXISTS idx_erp_documents_scope
  ON erp_documents (tenant_id, branch_id, required_tier);

CREATE TABLE IF NOT EXISTS idempotency_ledger (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  idempotency_key TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 8 AND 128),
  tool_name TEXT NOT NULL CHECK (tool_name ~ '^erp\.[a-z0-9_]+\.[a-z0-9_]+$'),
  request_hash CHAR(64) NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  status TEXT NOT NULL CHECK (status IN ('APPLIED', 'SHADOW_ONLY', 'ROLLED_BACK', 'PENDING_HITL', 'REJECTED')),
  pre_image JSONB,
  post_image JSONB,
  required_tier SMALLINT NOT NULL DEFAULT 2 CHECK (required_tier IN (2, 3)),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  rolled_back_at TIMESTAMPTZ,
  UNIQUE (tenant_id, tool_name, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_ledger_scope
  ON idempotency_ledger (tenant_id, branch_id, required_tier);

CREATE TABLE IF NOT EXISTS hitl_approvals (
  approval_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  target_branch_id TEXT CHECK (
    target_branch_id IS NULL OR target_branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'
  ),
  tool_name TEXT NOT NULL CHECK (tool_name ~ '^erp\.[a-z0-9_]+\.[a-z0-9_]+$'),
  risk_class SMALLINT NOT NULL DEFAULT 2 CHECK (risk_class = 2),
  status TEXT NOT NULL DEFAULT 'PENDING_HITL' CHECK (
    status IN ('PENDING_HITL', 'APPROVED', 'REJECTED', 'EXECUTED', 'EXPIRED')
  ),
  requested_by_sub TEXT NOT NULL CHECK (char_length(requested_by_sub) BETWEEN 1 AND 128),
  requested_by_tier SMALLINT NOT NULL CHECK (requested_by_tier IN (2, 3)),
  required_approver_tier SMALLINT NOT NULL DEFAULT 3 CHECK (required_approver_tier = 3),
  required_tier SMALLINT NOT NULL DEFAULT 2 CHECK (required_tier IN (2, 3)),
  idempotency_key TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 8 AND 128),
  request_payload_hash CHAR(64) NOT NULL CHECK (request_payload_hash ~ '^[0-9a-f]{64}$'),
  request_payload JSONB NOT NULL,
  shadow_diff JSONB,
  decided_by_sub TEXT,
  decided_by_tier SMALLINT CHECK (decided_by_tier IS NULL OR decided_by_tier = 3),
  decision_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ,
  CHECK (expires_at > created_at),
  CHECK (
    (status = 'PENDING_HITL' AND decided_by_sub IS NULL AND decided_by_tier IS NULL AND decided_at IS NULL)
    OR (status IN ('APPROVED', 'REJECTED', 'EXECUTED') AND decided_by_sub IS NOT NULL AND decided_by_tier = 3 AND decided_at IS NOT NULL)
    OR (status = 'EXPIRED')
  ),
  UNIQUE (tenant_id, tool_name, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_hitl_approvals_scope
  ON hitl_approvals (tenant_id, branch_id, required_tier, status);

CREATE TABLE IF NOT EXISTS audit_chain_heads (
  tenant_id TEXT PRIMARY KEY CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  last_seq_no BIGINT NOT NULL CHECK (last_seq_no >= 1),
  last_record_hash CHAR(64) NOT NULL CHECK (last_record_hash ~ '^[0-9a-f]{64}$'),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seq_no BIGINT NOT NULL CHECK (seq_no >= 1),
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  branch_id TEXT NOT NULL CHECK (branch_id ~ '^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$'),
  actor_sub TEXT NOT NULL CHECK (char_length(actor_sub) BETWEEN 1 AND 128),
  actor_tier SMALLINT NOT NULL CHECK (actor_tier IN (0, 1, 2, 3)),
  event_type TEXT NOT NULL CHECK (
    event_type IN (
      'POLICY_VERDICT',
      'RETRIEVAL_QUERY',
      'TOOL_EXECUTION',
      'SHADOW_PREVIEW',
      'CLASS1_ROLLBACK',
      'HITL_SUBMITTED',
      'HITL_DECISION',
      'SECURITY_VIOLATION'
    )
  ),
  verdict TEXT NOT NULL CHECK (
    verdict IN ('ALLOW', 'DENY', 'PENDING_HITL', 'SHADOW', 'ROLLED_BACK', 'ERROR')
  ),
  tool_name TEXT CHECK (tool_name IS NULL OR tool_name ~ '^erp\.[a-z0-9_]+\.[a-z0-9_]+$'),
  risk_class SMALLINT CHECK (risk_class IS NULL OR risk_class IN (0, 1, 2)),
  policy_decision_id UUID,
  obo_token_jti UUID,
  hitl_approval_id UUID,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  prev_hash CHAR(64) NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  record_hash CHAR(64) NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT date_trunc('milliseconds', clock_timestamp()),
  UNIQUE (tenant_id, seq_no),
  UNIQUE (tenant_id, record_hash)
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_seq
  ON audit_logs (tenant_id, seq_no);

CREATE INDEX IF NOT EXISTS idx_audit_logs_scope
  ON audit_logs (tenant_id, branch_id, created_at DESC);
