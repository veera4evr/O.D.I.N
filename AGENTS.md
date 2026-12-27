# AGENTS.md — O.D.I.N. Non-Negotiable Architecture & Security Laws

O.D.I.N. (Operational Data & Integration Network) is an attachable, fail-closed, multi-tenant agentic ERP overlay. Every human contributor and coding agent operating in this repository MUST enforce these invariants without exception.

---

## 1. Non-Negotiable Security Laws

### Law 1: Zero-LLM Authorization
- **LLMs NEVER decide, infer, grant, elevate, or cache access control.**
- All RBAC, ABAC, and ReBAC checks MUST run in deterministic code (`services/policy-engine`) and deterministic PostgreSQL Row-Level Security (`infra/db`) **before** context retrieval and **again** inside `services/mcp-erp` prior to tool execution.
- Prompts, system context, LLM classifications, and model-proposed tool parameters are strictly **untrusted input**.

### Law 2: Fail-Closed Default
- Any missing, expired, malformed, unverified, replayed, or scope-mismatched capability/OBO token defaults to **DENY**.
- Any policy engine error, timeout, schema validation failure, unrecognized tool, or untagged resource (missing `tenant_id`, `tier`, or `branch_id`) defaults to **DENY**.
- Exception handlers, fallback branches, and default settings MUST NEVER degrade to `ALLOW`.

### Law 3: Pre-Filter Retrieval
- Vector, full-text, and relational queries MUST filter by `(tenant_id, tier, branch_id)` **BEFORE** similarity search or ranking. Post-filtering is strictly forbidden.
- Retrieval DB connections MUST set PostgreSQL RLS session parameters (`app.tenant_id`, `app.tier`, `app.branch_id`) before executing any query and run under a non-superuser role subject to `FORCE ROW LEVEL SECURITY`.
- Out-of-scope tenant records, unauthorized branches, and higher-tier documents MUST NEVER enter the LLM context window (`services/agent-core`).

### Law 4: 3-Class Tool Risk Gate
Every MCP tool in `services/mcp-erp` MUST declare an immutable risk class in `packages/contracts` and pass deterministic gating before execution:
- **Class 0 — Read**: Read-only, side-effect-free queries. Requires a valid OBO capability token, deterministic `ALLOW` verdict, and strict `(tenant_id, tier, branch_id)` scope.
- **Class 1 — Reversible Write**: Bounded, branch-scoped mutations. MUST require a caller-supplied `idempotency_key`, persist a deterministic pre-image/compensating `rollback` handle, and support Shadow Mode dry-run diffing prior to live commit.
- **Class 2 — High-Impact Write**: Irreversible, financial, cross-branch, bulk, or privilege-impacting mutations. MUST pause execution in `PENDING_HITL` state, persist a tamper-evident approval challenge, and wait for explicit out-of-band Human-in-the-Loop (HITL) approval from an authorized `tier_3` principal (verified deterministically by `services/policy-engine`) before `services/mcp-erp` commits.

### Law 5: Tamper-Evident Audit
- Every inbound request, policy verdict (`ALLOW`/`DENY`), retrieval scope, Shadow Mode preview, tool execution, Class 1 rollback, and Class 2 HITL approval/rejection MUST append an immutable row to the PostgreSQL audit table (`infra/db`).
- Each audit row MUST record `prev_hash` and `record_hash = SHA-256(canonical_payload || prev_hash)`, protected against `UPDATE` and `DELETE` via PostgreSQL triggers and least-privilege grants.
- Audit write failure MUST fail closed: if the audit entry cannot be committed, the guarded operation MUST abort.

### Law 6: Strict Workflow & Verification Gate
- **Plan First**: Before coding any phase or modifying multiple files, present a concise step-by-step plan (affected file paths + verification commands) and wait for explicit user confirmation.
- **No Unverified Completion**: Never claim a milestone or fix is complete until type-checking, linting, unit/integration tests, RLS/hash-chain verification, and relevant Red-Team tests are run and observed passing.
- **Zero-Secret Leakage**: Never hardcode, echo, log, commit, or embed API keys, private keys, tokens, or DB credentials in source files, tests, or terminal output.

---

## 2. Authority Tiers & Data Classification Mapping

Phase 1+ enforces ascending numeric authority tiers so deterministic SQL and RLS policies evaluate cleanly via `user_tier >= required_tier`:

| Tier Label | Numeric Level (`tier`) | Role Persona | Data Classification Ceiling | Tool Risk & Operational Authority | Branch Scope |
|---|---|---|---|---|---|
| `tier_1` | `1` | Store Associate / Floor Staff | `operational` | **Class 0** read-only ceiling | Single assigned `branch_id` |
| `tier_2` | `2` | Branch Manager | `branch_confidential` (and `operational`) | Up to **Class 1** reversible writes; may **submit** Class 2 requests (paused for HITL) | Single assigned `branch_id` |
| `tier_3` | `3` | Regional / HQ Admin | `hq_restricted` (and all lower tiers) | Cross-branch visibility, **Shadow-to-Live** control, and **Class 2 HITL approver** authority | Authorized branches within `tenant_id` |

- Any user principal, request, document, or ERP record lacking a valid `tier` (`1`, `2`, `3`) or `branch_id` fails closed (`DENY`).

---

## 3. Cryptographic OBO Capability Tokens (EdDSA / Ed25519 Only)

- All On-Behalf-Of (OBO) capability tokens MUST be **asymmetric EdDSA (`Ed25519`) signed JWTs**.
- Symmetric signing algorithms (e.g., `HS256`) and `alg: none` are strictly **forbidden** and MUST be rejected on verification.
- **Strict Key Separation**:
  - `services/policy-engine` is the **sole** service permitted to access the Ed25519 private signing key (`ODIN_OBO_PRIVATE_KEY_PEM`).
  - `services/mcp-erp` and `services/agent-core` MUST receive **only** the Ed25519 public key (`ODIN_OBO_PUBLIC_KEY_PEM`) and MUST deterministically verify `alg === "EdDSA"`, `iss`, `aud`, `exp`, `jti`, `tenant_id`, `tier`, `branch_id`, `allowed_tools`, `max_risk_class`, and `shadow_mode`.

---

## 4. Service Trust Boundaries & Dual-Brain Isolation

| Component | Stack | Trust Role & Mandatory Boundary |
|---|---|---|
| `apps/sidecar-ui` | Next.js / TypeScript / Tailwind CSS | Attachable ERP overlay UI, Shadow diff viewer, HITL queue, and audit inspector. Never holds DB admin creds or enforces sole authorization. |
| `services/policy-engine` | Node / TypeScript | Deterministic RBAC/ABAC/ReBAC evaluator, Ed25519 OBO token issuer, and policy verdict audit writer. |
| `services/agent-core` | Python / FastAPI | **Untrusted Reasoning Plane**. Isolates the **Planner Brain** (proposes typed intents from pre-filtered context only) from the **Grounding Verifier** (validates every claim/citation against retrieved DB rows and tool outputs). |
| `services/mcp-erp` | Node / TypeScript | Sandboxed Retail ERP MCP gateway. Verifies Ed25519 OBO tokens, enforces the 3-Class Risk Gate, idempotency keys, pre-image rollback, Shadow Mode diffs, and HITL pause/resume. |
| `infra/db` | PostgreSQL | Authoritative multi-tenant store enforcing `FORCE ROW LEVEL SECURITY` on `(tenant_id, tier, branch_id)` and append-only SHA-256 hash-chained audit logs. |
| `packages/contracts` | JSON Schema | Single source of truth for OBO token claims, policy verdicts, tool risk manifests, HITL envelopes, and audit events across TS and Python. |
| `tests/red-team` | Cross-service | Adversarial security suite proving prompt injection, cross-tenant/branch/tier leaks, HITL bypass, token tampering, replay, and audit tampering all fail closed. |

### Dual-Brain & Shadow Mode Rules
1. **Planner Brain (`services/agent-core/app/planner`)**: Receives only user prompt + pre-filtered sanitized context. Outputs structured action/tool intents conforming to `packages/contracts`. Never queries unfiltered DB tables or invokes ERP mutations directly.
2. **Grounding Verifier (`services/agent-core/app/verifier`)**: Deterministically and semantically checks that all SKUs, quantities, prices, and policy references in the generated response match pre-filtered DB rows or MCP tool responses. Unverified facts MUST be blocked or flagged.
3. **Shadow Mode (`services/mcp-erp/src/shadow`)**: When `shadow_mode=true` (or policy requires preview), mutations run against an isolated shadow state/transaction and emit the exact state diff (`before` / `after`) without mutating live ERP records. Promotion from Shadow to Live requires explicit `tier_3` authorization.

---

## 5. Monorepo Tooling & Windows / PowerShell Compatibility

- **Package & Environment Management (Phase 1+)**:
  - Node/TypeScript packages standardize on **native npm workspaces** (`package.json` at repo root). Do not require `pnpm` or `yarn`.
  - Python services standardize on **Python `venv` + `pyproject.toml`**. Do not require `uv` or `poetry`.
- **PostgreSQL Execution Without `psql` / `docker` on `PATH`**:
  - `infra/db` migrations, seed loading, RLS isolation checks, and audit hash-chain verification MUST run through a lightweight cross-platform Node or Python runner script using `DATABASE_URL`. Never depend on `psql` or `docker` binaries being present on `PATH`.
- **Windows / PowerShell Compatibility**:
  - All Phase 1+ build, lint, test, migration, and verification scripts MUST execute cleanly on Windows (PowerShell 5.1+ and CMD) with zero Unix-only shell dependencies (`bash`, `sh`, `grep`, `awk`, `sed`, `chmod`, POSIX `&&` chaining in PowerShell 5.1, or Makefile-only commands).
  - Write orchestration scripts in portable Node (`.mjs`/`.ts`) or Python (`.py`) using `path.join` / `pathlib.Path`.
  - In Windows PowerShell environments where `.ps1` script execution is restricted, invoke npm/npx via `cmd /c npm ...` and `cmd /c npx ...`.
