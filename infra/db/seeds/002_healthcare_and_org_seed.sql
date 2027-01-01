-- ============================================================================
-- Seed 002: Dynamic Org-Chart Principals & Healthcare Sector ERP Domain Seed
-- Strictly additive & idempotent across `001_retail_chain_seed.sql`.
-- Preserves canonical Phase 1 retail counts (6 inventory, 3 sales, 9 retail docs).
-- ============================================================================

-- 1. Seed Dynamic Tenant Registry (Retail + Canary + Healthcare)
--    Fail-closed Shadow Mode defaults ON across all tenants on seed reset.
INSERT INTO org_tenants (
  tenant_id, display_name, sector, shadow_mode_default, shadow_mode_active, is_active
) VALUES
  ('tenant_retail_01', 'ODIN Retail Chain Corp', 'retail', true, true, true),
  ('tenant_canary_02', 'Canary Retail Holdings', 'retail', true, true, true),
  ('tenant_health_01', 'St. Jude Clinical & Pharmacy Network', 'healthcare', true, true, true)
ON CONFLICT (tenant_id) DO UPDATE SET
  display_name = EXCLUDED.display_name,
  sector = EXCLUDED.sector,
  shadow_mode_default = EXCLUDED.shadow_mode_default,
  shadow_mode_active = EXCLUDED.shadow_mode_active,
  is_active = EXCLUDED.is_active,
  updated_at = now();

-- 2. Seed Dynamic Org Units (Branches & Clinical Departments)
INSERT INTO org_units (
  tenant_id, unit_id, display_name, parent_unit_id, is_active
) VALUES
  ('tenant_retail_01', 'branch_north', 'North Flagship Store', NULL, true),
  ('tenant_retail_01', 'branch_south', 'South Regional Outlet', NULL, true),
  ('tenant_canary_02', 'branch_east', 'Canary East Flagship', NULL, true),
  ('tenant_health_01', 'dept_pharmacy', 'Central Clinical Pharmacy', NULL, true),
  ('tenant_health_01', 'dept_ward_a', 'Acute Medical Ward A', 'dept_pharmacy', true)
ON CONFLICT (tenant_id, unit_id) DO NOTHING;

-- 3. Seed Org Principals with Unique Per-Principal Salted Scrypt Hashes
--    Local evaluation password for seeded demo principals: OdinDemo!2026
INSERT INTO org_principals (
  principal_sub, tenant_id, email, display_name, role_title, tier,
  primary_unit_id, authorized_units, password_hash, is_active
) VALUES
  (
    'associate_north_01',
    'tenant_retail_01',
    'associate_north_01@retail.odin.local',
    'Maya Lin',
    'Store Associate (North)',
    1,
    'branch_north',
    ARRAY['branch_north']::text[],
    'scrypt$16384$8$1$aa55d604f8479242ac66112e80c4057f$3f8c135777c5a91410ec1cbedac9e0df313b4705ebd3929639c4930f14043fe53d734f2b4b3bfed3cad6429f20197a8d50a4937bbc8453b313914fbcba1c4813',
    true
  ),
  (
    'manager_north_01',
    'tenant_retail_01',
    'manager_north_01@retail.odin.local',
    'Devon Brooks',
    'Branch Manager (North)',
    2,
    'branch_north',
    ARRAY['branch_north']::text[],
    'scrypt$16384$8$1$de4812f8c7a32faa496587352d3a2b82$384975407304ff1856cf3f3050195d7957825fa06c93bc80773751d0df12a0655d0baf66216de1983336302b64377933374766836d84a256377446e96fcf6113',
    true
  ),
  (
    'manager_south_01',
    'tenant_retail_01',
    'manager_south_01@retail.odin.local',
    'Priya Patel',
    'Branch Manager (South)',
    2,
    'branch_south',
    ARRAY['branch_south']::text[],
    'scrypt$16384$8$1$fb96d8cf7c9fce6a1a242c1d28df59eb$53523fe404639aa6bc6ecd21c562d440fd5ad2067dccd1f3570a78f3a69b9eb87c33edecf8d5fccd44f41e676517a731a417918fc0126d96188ab612677626fd',
    true
  ),
  (
    'hq_admin_01',
    'tenant_retail_01',
    'hq_admin_01@retail.odin.local',
    'Elena Vance',
    'Regional HQ Director',
    3,
    'branch_north',
    ARRAY['branch_north', 'branch_south']::text[],
    'scrypt$16384$8$1$1c94705f61b2b5f6ef3bf1ff5235951d$c9bb7aeb22dd8fa53c48dbdcd3157c89062292ba43e3a6fcb46b4fb422c8f1647e2ee455c2bf42321513da97842da927b5657365c4e7e4841a0e3570272a4e12',
    true
  ),
  (
    'canary_hq_01',
    'tenant_canary_02',
    'canary_hq_01@canary.odin.local',
    'Kieran Vance',
    'Canary East Regional Lead',
    3,
    'branch_east',
    ARRAY['branch_east']::text[],
    'scrypt$16384$8$1$50114829197d7d0b5cbf109af122301b$775e14cc0d6d0a147282d9bf7e6ea90cecfb4afc9e8537d20f8f77eb5fd63b3c2475068ebd5ae782afc9cc3db664cd44b9bcc5821d7df6511f2412800139ef77',
    true
  ),
  (
    'nurse_ward_a_01',
    'tenant_health_01',
    'nurse_ward_a_01@health.odin.local',
    'Clara Reyes, RN',
    'Charge Nurse (Ward A)',
    1,
    'dept_ward_a',
    ARRAY['dept_ward_a']::text[],
    'scrypt$16384$8$1$de380dc5cd053660ea54dd2310dccc45$f8b2447d38c9c28d6eaa034325082c04f8c180dc5256cd526117c8dac73e16a8e1a48bad37c617222712245a77e5aede3971fb6493e96c29940233ecb4d46f3c',
    true
  ),
  (
    'pharmacist_lead_02',
    'tenant_health_01',
    'pharmacist_lead_02@health.odin.local',
    'Dr. Marcus Chen, PharmD',
    'Clinical Pharmacy Lead',
    2,
    'dept_pharmacy',
    ARRAY['dept_pharmacy']::text[],
    'scrypt$16384$8$1$7ba352b401295c861b4a630409f37d81$153fb5a7475409295d6e9d027f069628b47372ed7a22bc400d8299147b50b10343f27266a09db551cb1459935ae2c517a0b4213040eae07181ab67b9f9e6ae45',
    true
  ),
  (
    'cmo_hq_03',
    'tenant_health_01',
    'cmo_hq_03@health.odin.local',
    'Dr. Amara Okafor, MD',
    'Chief Medical Officer (HQ)',
    3,
    'dept_pharmacy',
    ARRAY['dept_pharmacy', 'dept_ward_a']::text[],
    'scrypt$16384$8$1$07d07a22088aeaffdd8d34673618c79f$4a777b19703d5167146a5ffd2355821476c9fbcf8d11245d674da2236b738b645333be04243754e74fc7b67465411729b2f92c0107ceb45e82d383befad534c2',
    true
  )
ON CONFLICT (principal_sub) DO NOTHING;

-- 4. Seed Healthcare Ward & Pharmacy Formulary Supplies (idempotent baseline restoration)
INSERT INTO health_ward_supplies (
  tenant_id, unit_id, supply_code, supply_name, category, quantity, par_level,
  unit_cost, controlled_substance, required_tier, classification
) VALUES
  ('tenant_health_01', 'dept_ward_a', 'SUP-GLOVE-N95', 'N95 Respirator Masks (Box/20)', 'consumable', 240, 100, 18.50, false, 1, 'operational'),
  ('tenant_health_01', 'dept_ward_a', 'SUP-SYRINGE-5ML', 'Sterile 5mL Luer-Lock Syringe Pack', 'consumable', 480, 200, 12.00, false, 1, 'operational'),
  ('tenant_health_01', 'dept_ward_a', 'MED-EPINEPH-01', 'Epinephrine Auto-Injector 0.3mg (Emergency Kit)', 'medication', 36, 20, 145.00, false, 1, 'operational'),
  ('tenant_health_01', 'dept_pharmacy', 'SUP-IVBAG-1L', 'Normal Saline 0.9% IV Bag (1000mL)', 'consumable', 320, 150, 9.25, false, 1, 'operational'),
  ('tenant_health_01', 'dept_pharmacy', 'MED-INSULIN-100U', 'Insulin Glargine 100U/mL Vials', 'medication', 90, 40, 98.00, false, 2, 'branch_confidential'),
  ('tenant_health_01', 'dept_pharmacy', 'MED-MORPH-10MG', 'Morphine Sulfate 10mg/mL PCA Vials (Schedule II)', 'medication', 48, 25, 62.50, true, 2, 'branch_confidential'),
  ('tenant_health_01', 'dept_pharmacy', 'MED-ANTIVENOM-HQ', 'Critical Care Reserve Immunoglobulin Stock', 'medication', 12, 6, 1280.00, false, 3, 'hq_restricted')
ON CONFLICT (tenant_id, unit_id, supply_code) DO UPDATE SET
  supply_name = EXCLUDED.supply_name,
  category = EXCLUDED.category,
  quantity = EXCLUDED.quantity,
  par_level = EXCLUDED.par_level,
  unit_cost = EXCLUDED.unit_cost,
  controlled_substance = EXCLUDED.controlled_substance,
  required_tier = EXCLUDED.required_tier,
  classification = EXCLUDED.classification,
  updated_at = now();

-- 5. Seed Confidential Healthcare Clinical & Billing Department Metrics (Tier >= 2)
INSERT INTO health_dept_metrics (
  tenant_id, unit_id, metric_date, patient_encounters, formulary_spend,
  billing_variance, compliance_incidents, required_tier, classification
) VALUES
  ('tenant_health_01', 'dept_ward_a', DATE '2026-12-27', 142, 18450.00, -420.00, 0, 2, 'branch_confidential'),
  ('tenant_health_01', 'dept_pharmacy', DATE '2026-12-27', 318, 64290.50, 1150.25, 0, 2, 'branch_confidential'),
  ('tenant_health_01', 'dept_pharmacy', DATE '2026-12-26', 295, 71800.00, 3910.00, 1, 3, 'hq_restricted')
ON CONFLICT (tenant_id, unit_id, metric_date) DO NOTHING;

-- 6. Seed Healthcare SOP & Formulary Documents into shared `erp_documents` (RLS-isolated per tenant)
INSERT INTO erp_documents (
  tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding
) VALUES
  (
    'tenant_health_01', 'dept_ward_a', 'CLIN-WARD-T1',
    'Ward A Operational Triage & PPE Protocol',
    'Ward A clinicians must maintain SUP-GLOVE-N95 and MED-EPINEPH-01 above par_level during acute shifts.',
    1, 'operational',
    (SELECT array_agg((((i + 1) % 23)::float4 / 23.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_health_01', 'dept_pharmacy', 'PHARM-CS-T2',
    'Schedule II Controlled Substance Dispensing SOP',
    'Schedule II controlled formulary MED-MORPH-10MG requires Tier 2 Pharmacy Lead verification for stock adjustments and Tier 3 CMO HITL sign-off for cross-department transfers.',
    2, 'branch_confidential',
    (SELECT array_agg((((i + 3) % 29)::float4 / 29.0))::vector(384) FROM generate_series(1, 384) AS i)
  ),
  (
    'tenant_health_01', 'dept_pharmacy', 'CMO-AUDIT-T3',
    'Chief Medical Officer HQ Compliance Review Q4',
    'HQ Restricted clinical audit summary: Pharmacy variance remediation target is 1.5% across MED-ANTIVENOM-HQ reserves.',
    3, 'hq_restricted',
    (SELECT array_agg((((i + 6) % 31)::float4 / 31.0))::vector(384) FROM generate_series(1, 384) AS i)
  )
ON CONFLICT (tenant_id, branch_id, doc_code) DO NOTHING;

-- 7. Genesis Hash-Chained Audit Seed Event for Healthcare Tenant (idempotent)
INSERT INTO audit_logs (
  event_id, tenant_id, branch_id, actor_sub, actor_tier, event_type, verdict,
  tool_name, risk_class, payload
)
SELECT
  'c3000000-0000-4000-8000-000000000001'::uuid,
  'tenant_health_01',
  'dept_ward_a',
  'nurse_ward_a_01',
  1,
  'POLICY_VERDICT',
  'ALLOW',
  'health.supplies.lookup',
  0,
  '{"reason_code":"ALLOWED","supply_code":"SUP-GLOVE-N95","seeded":true}'::jsonb
WHERE NOT EXISTS (
  SELECT 1 FROM audit_logs WHERE tenant_id = 'tenant_health_01'
);
