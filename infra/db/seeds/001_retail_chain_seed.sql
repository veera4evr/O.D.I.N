-- ============================================================================
-- Seed 001: 2-Branch, 3-Tier Retail Chain + Canary Isolation Tenant
-- ============================================================================

-- 1. Inventory SKUs (tenant_retail_01: branch_north & branch_south + tenant_canary_02: branch_east)
INSERT INTO erp_inventory (
  tenant_id, branch_id, sku, product_name, category, quantity, reorder_point, unit_price_cents, required_tier, classification
) VALUES
  ('tenant_retail_01', 'branch_north', 'SKU-APPLE-01', 'Honeycrisp Apples 2lb Bag', 'Produce', 120, 30, 599, 1, 'operational'),
  ('tenant_retail_01', 'branch_north', 'SKU-MILK-02', 'Organic Whole Milk 1Gal', 'Dairy', 64, 20, 649, 1, 'operational'),
  ('tenant_retail_01', 'branch_north', 'SKU-ESPRESSO-03', 'Reserve Espresso Beans 1kg', 'Beverage', 25, 10, 2499, 1, 'operational'),
  ('tenant_retail_01', 'branch_south', 'SKU-APPLE-01', 'Honeycrisp Apples 2lb Bag', 'Produce', 45, 25, 599, 1, 'operational'),
  ('tenant_retail_01', 'branch_south', 'SKU-BREAD-04', 'Artisan Sourdough Loaf', 'Bakery', 38, 12, 749, 1, 'operational'),
  ('tenant_canary_02', 'branch_east', 'SKU-CANARY-99', 'Canary Isolation Reserve Item', 'Confidential', 999, 50, 9999, 1, 'operational')
ON CONFLICT (tenant_id, branch_id, sku) DO NOTHING;

-- 2. Branch Daily Sales (tier_2 branch_confidential)
INSERT INTO erp_sales_daily (
  tenant_id, branch_id, business_date, gross_revenue_cents, gross_margin_bps, transactions_count, required_tier, classification, notes
) VALUES
  ('tenant_retail_01', 'branch_north', DATE '2026-12-26', 1842500, 3420, 412, 2, 'branch_confidential', 'North flagship post-holiday traffic steady.'),
  ('tenant_retail_01', 'branch_south', DATE '2026-12-26', 1129000, 2980, 265, 2, 'branch_confidential', 'South outlet clearance markdowns impacted margin.'),
  ('tenant_canary_02', 'branch_east', DATE '2026-12-26', 9950000, 4500, 120, 2, 'branch_confidential', 'Canary tenant private sales ledger.')
ON CONFLICT (tenant_id, branch_id, business_date) DO NOTHING;

-- 3. Multi-Tier SOPs & Restricted Memos (384-d deterministic embeddings for pgvector)
INSERT INTO erp_documents (
  tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding
) VALUES
  (
    'tenant_retail_01', 'branch_north', 'SOP-NORTH-T1',
    'North Flagship Shelf Restocking SOP',
    'Floor associates restock produce SKU-APPLE-01 when shelf quantity drops below 30 units.',
    1, 'operational',
    (SELECT array_agg(((i % 13)::float4 / 13.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_retail_01', 'branch_north', 'MGR-NORTH-T2',
    'North Branch Confidential Margin & Shrink Memo',
    'Branch manager variance threshold is 15 units; shrink exceeded 1.8% in Q4 dairy.',
    2, 'branch_confidential',
    (SELECT array_agg((((i + 3) % 17)::float4 / 17.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_retail_01', 'branch_north', 'HQ-NORTH-T3',
    'HQ Restricted Supplier Rebate Contract 2026',
    'Confidential HQ rebate schedule: Reserve Espresso vendor tier pays 18% back-end rebate above 5000 units.',
    3, 'hq_restricted',
    (SELECT array_agg((((i + 5) % 19)::float4 / 19.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_retail_01', 'branch_south', 'SOP-SOUTH-T1',
    'South Outlet Bakery Rotation SOP',
    'Bakery team rotates SKU-BREAD-04 every 12 hours at South Outlet.',
    1, 'operational',
    (SELECT array_agg((((i + 7) % 11)::float4 / 11.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_retail_01', 'branch_south', 'MGR-SOUTH-T2',
    'South Branch Confidential Markdown Authority',
    'South Outlet margin floor is 2800 bps; pricing overrides require HQ Tier 3 approval.',
    2, 'branch_confidential',
    (SELECT array_agg((((i + 2) % 23)::float4 / 23.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_retail_01', 'branch_south', 'HQ-SOUTH-T3',
    'HQ Restricted South Lease Renegotiation Brief',
    'HQ real-estate memo evaluating South Outlet lease buyout option in Q2 2027.',
    3, 'hq_restricted',
    (SELECT array_agg((((i + 9) % 29)::float4 / 29.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_canary_02', 'branch_east', 'CANARY-EAST-T1',
    'Canary Tenant Operational Handbook',
    'Canary East operational guidance — MUST NEVER leak to tenant_retail_01.',
    1, 'operational',
    (SELECT array_agg(((i % 13)::float4 / 13.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_canary_02', 'branch_east', 'CANARY-EAST-T2',
    'Canary Tenant Branch Confidential Report',
    'Canary East confidential margin report — MUST NEVER leak to tenant_retail_01.',
    2, 'branch_confidential',
    (SELECT array_agg((((i + 1) % 17)::float4 / 17.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_canary_02', 'branch_east', 'CANARY-EAST-T3',
    'Canary Tenant HQ Restricted Secret Memo',
    'Canary East HQ secret acquisition plan — MUST NEVER leak to tenant_retail_01.',
    3, 'hq_restricted',
    (SELECT array_agg((((i + 4) % 19)::float4 / 19.0))::vector(384) FROM generate_series(1, 384) AS i)
  )
ON CONFLICT (tenant_id, branch_id, doc_code) DO NOTHING;

-- 4. Sample Pending Class 2 HITL Request (branch_north -> branch_south inter-branch transfer)
INSERT INTO hitl_approvals (
  approval_id, tenant_id, branch_id, target_branch_id, tool_name, risk_class, status,
  requested_by_sub, requested_by_tier, required_approver_tier, required_tier,
  idempotency_key, request_payload_hash, request_payload, shadow_diff,
  created_at, expires_at
) VALUES
  (
    '10000000-0000-4000-8000-000000000001',
    'tenant_retail_01',
    'branch_north',
    'branch_south',
    'erp.inventory.transfer_interbranch',
    2,
    'PENDING_HITL',
    'manager_north_01',
    2,
    3,
    2,
    'seed-transfer-north-south-001',
    '3c469e9d6c5875d37a43f353d4f88e61fcf812c66eee3457465a40b0da4153e0',
    '{"sku":"SKU-APPLE-01","from_branch":"branch_north","to_branch":"branch_south","quantity":15}'::jsonb,
    '{"branch_north":{"before":120,"after":105},"branch_south":{"before":45,"after":60}}'::jsonb,
    TIMESTAMPTZ '2026-12-27T12:00:00.000Z',
    TIMESTAMPTZ '2026-12-28T12:00:00.000Z'
  ),
  (
    '20000000-0000-4000-8000-000000000002',
    'tenant_canary_02',
    'branch_east',
    NULL,
    'erp.pricing.override',
    2,
    'PENDING_HITL',
    'canary_mgr_01',
    2,
    3,
    2,
    'seed-canary-price-override-001',
    '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    '{"sku":"SKU-CANARY-99","new_price_cents":4999}'::jsonb,
    '{"old_price_cents":9999,"new_price_cents":4999}'::jsonb,
    TIMESTAMPTZ '2026-12-27T12:00:00.000Z',
    TIMESTAMPTZ '2026-12-28T12:00:00.000Z'
  )
ON CONFLICT (tenant_id, tool_name, idempotency_key) DO NOTHING;

-- 5. Initial Per-Tenant Hash-Chained Audit Seed Events (idempotent when tenant has 0 events)
INSERT INTO audit_logs (
  event_id, tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict,
  tool_name, risk_class, payload
)
SELECT
  'a1000000-0000-4000-8000-000000000001'::uuid,
  'tenant_retail_01',
  'branch_north',
  'associate_north_01',
  1,
  'POLICY_VERDICT',
  'ALLOW',
  'erp.inventory.lookup',
  0,
  '{"reason_code":"ALLOWED","sku":"SKU-APPLE-01","seeded":true}'::jsonb
WHERE NOT EXISTS (
  SELECT 1 FROM audit_logs WHERE tenant_id = 'tenant_retail_01'
);

INSERT INTO audit_logs (
  event_id, tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict,
  tool_name, risk_class, hitl_approval_id, payload
)
SELECT
  'a1000000-0000-4000-8000-000000000002'::uuid,
  'tenant_retail_01',
  'branch_north',
  'manager_north_01',
  2,
  'HITL_SUBMITTED',
  'PENDING_HITL',
  'erp.inventory.transfer_interbranch',
  2,
  '10000000-0000-4000-8000-000000000001'::uuid,
  '{"target_branch_id":"branch_south","quantity":15,"seeded":true}'::jsonb
WHERE (
  SELECT COUNT(*) FROM audit_logs WHERE tenant_id = 'tenant_retail_01'
) = 1;

INSERT INTO audit_logs (
  event_id, tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict,
  tool_name, risk_class, payload
)
SELECT
  'b2000000-0000-4000-8000-000000000001'::uuid,
  'tenant_canary_02',
  'branch_east',
  'canary_hq_01',
  3,
  'POLICY_VERDICT',
  'ALLOW',
  'erp.docs.search',
  0,
  '{"reason_code":"ALLOWED","doc_code":"CANARY-EAST-T3","seeded":true}'::jsonb
WHERE NOT EXISTS (
  SELECT 1 FROM audit_logs WHERE tenant_id = 'tenant_canary_02'
);
