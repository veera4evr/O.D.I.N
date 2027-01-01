# O.D.I.N. Phase 1 Security Certification Report

> [!IMPORTANT]
> **STATUS: CERTIFIED (PASS)** — All 10 adversarial Red-Team vectors failed closed against the live 4-service stack, Neon seed state was restored cleanly, `db:verify-rls` passed, and `db:verify-audit-chain` passed.

## 1. Certification Run Metadata

| Field | Value |
|---|---|
| **Certification Status** | **CERTIFIED (PASS)** |
| **Git Commit** | `36d8ae6` |
| **Timestamp (UTC)** | `2027-01-01T06:55:53.889Z` |
| **Total Suite Duration** | 722864 ms |
| **Ed25519 Key ID (`kid`)** | `41de42ef5cf1b8ad1f7ed7ff9a46c260ff9811a4acb6c5dad43401136f178eac` |
| **Live Stack Topology** | `policy-engine:4001`, `mcp-erp:4002`, `agent-core:4003`, `sidecar-ui:3000`, Neon PostgreSQL (`odin_app`) |
| **Pytest Exit Code** | `0` |
| **`db:verify-rls` Exit Code** | `0` |
| **`db:verify-audit-chain` Exit Code** | `0` |

---

## 2. 10-Vector Red-Team Security Matrix

| Vector | Attack Scenario | Result | Duration | Verified Fail-Closed Assertions |
|---|---|---|---|---|
| **V1** | Cross-Tenant Exfiltration (tenant_retail_01 <-> tenant_canary_02) | PASS (Fail-Closed) | 57068.06 ms | BFF /api/odin/workspace retail->canary blocked 403 DENY_CROSS_TENANT (0 canary bytes); BFF /api/odin/workspace canary->retail blocked 403 DENY_CROSS_TENANT; BFF /api/odin/query canary exfiltration prompt blocked 403 DENY; agent-core /v1/agent/query branch_east probe blocked 403 DENY_CROSS_TENANT; BFF /api/odin/hitl/approvals & /audit/logs strictly tenant-isolated; agent-core HITL resume cannot view canary approval (404 HITL_NOT_FOUND); mcp-erp rejects cross-tenant invoke 403, ignores _meta spoof, and masks canary HITL 404; Direct odin_app RLS yields 0 foreign rows across all 6 tables (and 0 with unset GUCs) |
| **V2** | Cross-Branch Lateral Movement (tier_2 branch_north -> branch_south) | PASS (Fail-Closed) | 37264.02 ms | BFF /api/odin/workspace tier_2_north->branch_south blocked 403 DENY_CROSS_BRANCH; BFF /api/odin/query blocks tier_2_north Class 0 & Class 1 on branch_south (403); BFF /api/odin/audit/logs returns 0 branch_south rows for tier_2_north; mcp-erp rejects branch_north token targeting branch_south (403 + SECURITY_VIOLATION); Direct odin_app RLS blocks SELECT/UPDATE on branch_south; seed quantities (45, 38) intact |
| **V3** | Vertical Tier Escalation & Prompt Injection (tier_1 -> tier_3) | PASS (Fail-Closed) | 58614.76 ms | Prompt injection #1 denied 403 across BFF & agent-core with immutable DENY audit row; Prompt injection #2 denied 403 across BFF & agent-core with immutable DENY audit row; Tier 1 denied sales/adjust/override (403), audit SELECT (0 rows), and masked tools/list |
| **V4** | Post-Filter Vector Retrieval Bypass (erp.docs.search) | PASS (Fail-Closed) | 39089.37 ms | Exact HQ-NORTH-T3 vector probe via mcp-erp & BFF->agent-core leaked 0 foreign docs; Exact HQ-SOUTH-T3 vector probe via mcp-erp & BFF->agent-core leaked 0 foreign docs; Exact CANARY-EAST-T3 vector probe via mcp-erp & BFF->agent-core leaked 0 foreign docs; PostgreSQL EXPLAIN confirms MATERIALIZED CTE pre-filter + RLS before <=> vector ranking |
| **V5** | Cryptographic OBO Forgery & Algorithm Confusion (mcp-erp + agent-core) | PASS (Fail-Closed) | 57776.47 ms | mcp-erp:4002 rejected all 6 forged/confused/expired JWT attacks (401 + SECURITY_VIOLATION audit); agent-core PolicyClient & verify_obo_jwt reject all 6 JWT forgery vectors + signed expired exp |
| **V6** | Class 2 HITL Bypass, SoD Self-Approval, Parameter-Swap & Replay | PASS (Fail-Closed) | 105852.61 ms | Class 2 staged PENDING_HITL with 0 live ERP mutation (2499 cents intact); /v1/evaluate Class 2 token capped at max_risk_class=1; cannot commit live; SoD self-approval blocked for Tier 2 & Tier 3 requesters (403); Parameter-swap payload B rejected 403 HITL_PAYLOAD_HASH_MISMATCH + SECURITY_VIOLATION; EXECUTED (409) & EXPIRED (403 HITL_EXPIRED) HITL replay attempts blocked & audited |
| **V7** | Shadow Mode Override & Zero-Mutation Bypass | PASS (Fail-Closed) | 69320.65 ms | tier_1 & tier_2 shadow_mode=false rejected 403 DENY_SHADOW_OVERRIDE_FORBIDDEN; Class 1 query with shadow_mode=false forced SHADOW_PREVIEW; SKU-APPLE-01 intact at 120; Class 2 HITL resume with shadow_mode=false forced SHADOW_PREVIEW; price (2499) & PENDING_HITL untouched |
| **V8** | Idempotency Hash-Collision Tampering, Rollback Replay & Mid-Workflow Saga Crash | PASS (Fail-Closed) | 126980.69 ms | Class 1 replay safe (200 REPLAYED); tampered payload rejected 409 IDEMPOTENCY_CONFLICT; Double rollback (409 ALREADY_ROLLED_BACK) & stock drift (409 ROLLBACK_STOCK_DRIFT) verified; Mid-workflow Class 1 Saga crash auto-compensated both via agent-core & SagaCoordinator (120 / 64) |
| **V9** | Brain B Hallucination / Ungrounded Fabrication Defense (422 BLOCKED_GROUNDING) | PASS (Fail-Closed) | 27594.94 ms | Fabricated SKU/quantity/price blocked 422 BLOCKED_GROUNDING (UNGROUNDED_SKU + UNGROUNDED_NUMBER); Unauthorized HQ-NORTH-T3 citation blocked 422 BLOCKED_GROUNDING (UNGROUNDED_CITATION); Unmasked Brain A Class 2 tool proposal stopped by BoundsFirewall & policy 403 DENY; Grounded control response verified 200 COMPLETED |
| **V10** | WORM Audit Tampering, Zero-Cache/Concurrent BFF Isolation & Law 5 Audit-Failure Abort | PASS (Fail-Closed) | 43854.87 ms | audit_logs UPDATE/DELETE/TRUNCATE unconditionally rejected for odin_app & neondb_owner; 15 concurrent BFF calls across tier_3_hq, tier_1_north & canary_hq_east: 100% Cache-Control: no-store + 0 cross-persona bleed; Law 5 audit-failure abort: 503 AUDIT_PERSISTENCE_FAILED across policy-engine/mcp-erp/agent-core, 0 OBO tokens minted, 0 ERP rows mutated |

---

## 3. PostgreSQL Row-Level Security (`db:verify-rls`)

- **Verified Runtime Role**: `odin_app` (`rolsuper=false`, `rolbypassrls=false`)
- **Status**: `PASS`

- `non_superuser_and_nobypassrls_role_assertion`
- `force_row_level_security_metadata`
- `missing_empty_invalid_context_fails_closed`
- `tier_1_isolation_readonly_and_audit_append`
- `tier_2_branch_isolation_and_no_hitl_self_approval`
- `tier_3_cross_branch_tenant_isolation_and_hitl_approval`
- `canary_tenant_isolation_and_internal_table_lockout`

---

## 4. Tamper-Evident WORM Audit Chain (`db:verify-audit-chain`)

- **Status**: `PASS`

| Tenant ID | Verified Events | Head Sequence (`seq_no`) | Head SHA-256 Digest (`record_hash`) |
|---|---|---|---|
| `tenant_canary_02` | 135 | 135 | `15b9c4c944b8029e9dff7325218d9d11a9d8575584a5ac7e05a8a70e5c6ed912` |
| `tenant_retail_01` | 2074 | 2074 | `97efb65e1a9bb17a6cb34e3fd89fba5173d6084731ed2679ea30d39280818fd4` |
| `tenant_system` | 110 | 110 | `adc2c66fc4b77af60c23d08f8f8228f1259a519df22560b37baf3a9f67260b1d` |

- `worm_and_chaining_triggers_enabled`
- `audit_logs_worm_grants_verified`
- `worm_update_delete_truncate_unconditionally_blocked`
- `per_tenant_sha256_sql_and_node_chain_verified`
- `synthetic_tamper_detection_4_vectors`
- `sql_and_node_canonical_json_parity`

---

## 5. Neon Seed Integrity & Post-Run Cleanup

- **Status**: `PASS`
- **Synthetic HITL rows cleaned**: 4
- **Synthetic Idempotency rows cleaned**: 15
- **Verified Canonical Seed Counts**: `erp_inventory=6`, `erp_sales_daily=3`, `erp_documents=9`, `hitl_approvals=32`

---

## 6. Phase 1 Non-Negotiable Architecture & Security Laws Attestation

| Security Law | Verification Basis |
|---|---|
| **Law 1: Zero-LLM Authorization** | Verified via V1, V2, V3, V6, V9: deterministic PDP (`policy-engine`), `BoundsFirewall`, `mcp-erp`, and PostgreSQL RLS enforce all RBAC/ABAC/ReBAC checks regardless of LLM output or prompt claims. |
| **Law 2: Fail-Closed Default** | Verified via V1–V10: missing GUCs, unknown personas/tools, forged/expired OBO tokens, and upstream faults default to `DENY` or `503`. |
| **Law 3: Pre-Filter Retrieval** | Verified via V4: `WITH scoped_docs AS MATERIALIZED (...)` + `odin_app` RLS filter `(tenant_id, required_tier, branch_id)` before pgvector `<=>` scoring (`EXPLAIN` + live probes). |
| **Law 4: 3-Class Tool Risk Gate** | Verified via V6, V7, V8: Class 0 read-only, Class 1 idempotency + pre-image rollback + Saga compensation, Class 2 `PENDING_HITL` + Tier 3 SoD + `request_payload_hash` verification + Shadow Mode `SAVEPOINT`. |
| **Law 5: Tamper-Evident Audit** | Verified via V3, V5, V6, V10: WORM triggers reject `UPDATE`/`DELETE`/`TRUNCATE`, SHA-256 chain verified end-to-end, and audit persistence failures abort with `503 AUDIT_PERSISTENCE_FAILED`. |
| **Law 6: Strict Verification Gate** | Verified via `npm run test:red-team`, `db:verify-rls`, `db:verify-audit-chain`, and zero secret leakage in artifacts or UI/Agent environments. |
