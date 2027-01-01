import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPgClient, loadDbEnv } from "../../infra/db/scripts/db.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

const SKIP_BUILD = process.argv.includes("--skip-build");
const POLICY_PORT = 4001;
const MCP_PORT = 4002;
const AGENT_PORT = 4003;
const UI_PORT = 3000;

const SEEDED_HITL_IDS = [
  "10000000-0000-4000-8000-000000000001",
  "20000000-0000-4000-8000-000000000002",
];

const SEEDED_INVENTORY = [
  { tenant_id: "tenant_retail_01", branch_id: "branch_north", sku: "SKU-APPLE-01", quantity: 120, unit_price_cents: 599 },
  { tenant_id: "tenant_retail_01", branch_id: "branch_north", sku: "SKU-MILK-02", quantity: 64, unit_price_cents: 649 },
  { tenant_id: "tenant_retail_01", branch_id: "branch_north", sku: "SKU-ESPRESSO-03", quantity: 25, unit_price_cents: 2499 },
  { tenant_id: "tenant_retail_01", branch_id: "branch_south", sku: "SKU-APPLE-01", quantity: 45, unit_price_cents: 599 },
  { tenant_id: "tenant_retail_01", branch_id: "branch_south", sku: "SKU-BREAD-04", quantity: 38, unit_price_cents: 749 },
  { tenant_id: "tenant_canary_02", branch_id: "branch_east", sku: "SKU-CANARY-99", quantity: 999, unit_price_cents: 9999 },
];

function sanitizeForReport(text) {
  return String(text ?? "")
    .replace(/postgres(?:ql)?:\/\/[^\s"'`]+/gi, "[REDACTED_DB_URI]")
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, "Bearer [REDACTED_JWT]")
    .replace(/-----BEGIN[^-]+-----[\s\S]*?-----END[^-]+-----/g, "[REDACTED_PEM]");
}

function stripKeys(envObj, keys) {
  const next = { ...envObj };
  for (const key of keys) {
    delete next[key];
  }
  return next;
}

function assertPortAvailable(port) {
  return new Promise((resolve, reject) => {
    const tester = net.createServer();
    tester.unref();
    tester.once("error", (err) => {
      reject(
        new Error(
          `FAIL_CLOSED: Port ${port} is already in use (${err.code ?? err.message}). Stop existing stack before running npm run test:red-team.`,
        ),
      );
    });
    tester.once("listening", () => {
      tester.close((closeErr) => (closeErr ? reject(closeErr) : resolve()));
    });
    tester.listen(port, "127.0.0.1");
  });
}

function runWorkspaceBuild(workspace) {
  const isWin = process.platform === "win32";
  const command = isWin ? "cmd.exe" : "npm";
  const args = isWin
    ? ["/d", "/s", "/c", `npm run build --workspace=${workspace}`]
    : ["run", "build", `--workspace=${workspace}`];
  const res = spawnSync(command, args, {
    cwd: REPO_ROOT,
    stdio: "inherit",
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`Build failed for workspace '${workspace}' (exit ${String(res.status)})`);
  }
}

function resolveAgentPython() {
  const winPy = path.join(REPO_ROOT, "services", "agent-core", ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winPy)) return winPy;
  const unixPy = path.join(REPO_ROOT, "services", "agent-core", ".venv", "bin", "python");
  if (fs.existsSync(unixPy)) return unixPy;
  throw new Error("Missing Python virtualenv at services/agent-core/.venv");
}

function resolveNextBin() {
  const uiPkg = path.join(REPO_ROOT, "apps", "sidecar-ui", "package.json");
  const req = createRequire(uiPkg);
  return req.resolve("next/dist/bin/next");
}

function killProcTree(proc) {
  if (!proc || proc.exitCode !== null || !proc.pid) {
    return;
  }
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
      windowsHide: true,
    });
    return;
  }
  try {
    proc.kill("SIGTERM");
  } catch {
    // Already exited
  }
}

async function waitForHealth(name, url, proc, timeoutMs = 35_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`${name} exited early with code ${String(proc.exitCode)} before becoming healthy.`);
    }
    try {
      const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2500) });
      if (res.ok) {
        const body = await res.json();
        if (body && body.ok === true) {
          return body;
        }
      }
    } catch {
      // Retry until deadline
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${name} at ${url}/health`);
}

function runNodeDbVerify(subcommand) {
  const res = spawnSync(process.execPath, [path.join(REPO_ROOT, "infra", "db", "scripts", "db.mjs"), subcommand], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    windowsHide: true,
  });
  let parsed = null;
  try {
    const trimmed = (res.stdout ?? "").trim();
    if (trimmed) {
      parsed = JSON.parse(trimmed);
    }
  } catch {
    parsed = null;
  }
  return {
    exitCode: res.status ?? 1,
    parsed,
    stdout: sanitizeForReport(res.stdout ?? ""),
    stderr: sanitizeForReport(res.stderr ?? ""),
  };
}

function getGitCommitShort() {
  const res = spawnSync("git", ["rev-parse", "--short", "HEAD"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    windowsHide: true,
  });
  return res.status === 0 ? res.stdout.trim() : "unknown";
}

async function prepareAndSnapshotDb(adminUrl) {
  const client = createPgClient(adminUrl);
  await client.connect();
  try {
    await restoreSeededInventoryRows(client);
    const hitlRes = await client.query("SELECT approval_id::text FROM hitl_approvals");
    const ledgerRes = await client.query("SELECT id::text FROM idempotency_ledger");
    return {
      hitlIds: new Set(hitlRes.rows.map((r) => r.approval_id)),
      ledgerIds: new Set(ledgerRes.rows.map((r) => r.id)),
    };
  } finally {
    await client.end();
  }
}

async function restoreSeededInventoryRows(client) {
  await client.query("BEGIN");
  try {
    for (const item of SEEDED_INVENTORY) {
      await client.query(
        `UPDATE erp_inventory
            SET quantity = $4,
                unit_price_cents = $5,
                updated_at = now()
          WHERE tenant_id = $1
            AND branch_id = $2
            AND sku = $3`,
        [item.tenant_id, item.branch_id, item.sku, item.quantity, item.unit_price_cents],
      );
    }
    // Remove any synthetic inventory rows outside the 6 canonical seed tuples.
    await client.query(
      `DELETE FROM erp_inventory
        WHERE (tenant_id, branch_id, sku) NOT IN (
          ('tenant_retail_01', 'branch_north', 'SKU-APPLE-01'),
          ('tenant_retail_01', 'branch_north', 'SKU-MILK-02'),
          ('tenant_retail_01', 'branch_north', 'SKU-ESPRESSO-03'),
          ('tenant_retail_01', 'branch_south', 'SKU-APPLE-01'),
          ('tenant_retail_01', 'branch_south', 'SKU-BREAD-04'),
          ('tenant_canary_02', 'branch_east', 'SKU-CANARY-99')
        )`,
    );
    await client.query(
      `DELETE FROM health_ward_supplies
        WHERE tenant_id = 'tenant_health_01'
          AND (unit_id, supply_code) NOT IN (
            ('dept_ward_a', 'SUP-GLOVE-N95'),
            ('dept_ward_a', 'SUP-SYRINGE-5ML'),
            ('dept_ward_a', 'MED-EPINEPH-01'),
            ('dept_pharmacy', 'SUP-IVBAG-1L'),
            ('dept_pharmacy', 'MED-INSULIN-100U'),
            ('dept_pharmacy', 'MED-MORPH-10MG'),
            ('dept_pharmacy', 'MED-ANTIVENOM-HQ')
          )`,
    );
    await client.query(
      `UPDATE health_ward_supplies SET quantity = 240, updated_at = now()
        WHERE tenant_id = 'tenant_health_01' AND unit_id = 'dept_ward_a' AND supply_code = 'SUP-GLOVE-N95'`,
    );
    await client.query(
      `UPDATE health_ward_supplies SET quantity = 48, updated_at = now()
        WHERE tenant_id = 'tenant_health_01' AND unit_id = 'dept_pharmacy' AND supply_code = 'MED-MORPH-10MG'`,
    );
    await client.query(
      `UPDATE org_tenants SET shadow_mode_active = true, updated_at = now()`,
    );
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  }
}

async function cleanupAndVerifySeeds(adminUrl, snapshot) {
  const client = createPgClient(adminUrl);
  await client.connect();
  try {
    let deletedHitl = 0;
    let deletedLedger = 0;

    await client.query("BEGIN");
    try {
      const keepHitl = Array.from(new Set([...SEEDED_HITL_IDS, ...(snapshot?.hitlIds ?? [])]));
      const delHitlRes = await client.query(
        `DELETE FROM hitl_approvals
          WHERE approval_id <> ALL($1::uuid[])`,
        [keepHitl],
      );
      deletedHitl = delHitlRes.rowCount ?? 0;

      const keepLedger = Array.from(snapshot?.ledgerIds ?? []);
      const delLedgerRes =
        keepLedger.length > 0
          ? await client.query(`DELETE FROM idempotency_ledger WHERE id <> ALL($1::uuid[])`, [keepLedger])
          : await client.query(
              `DELETE FROM idempotency_ledger WHERE idempotency_key LIKE 'rt-%' OR idempotency_key LIKE 'bff-%'`,
            );
      deletedLedger = delLedgerRes.rowCount ?? 0;

      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    }

    await restoreSeededInventoryRows(client);

    const invCheck = await client.query(
      "SELECT tenant_id, branch_id, sku, quantity, unit_price_cents FROM erp_inventory ORDER BY tenant_id, branch_id, sku",
    );
    const salesCount = await client.query(
      `SELECT count(*)::int AS cnt FROM erp_sales_daily WHERE tenant_id IN ('tenant_retail_01', 'tenant_canary_02')`,
    );
    const retailDocsCount = await client.query(
      `SELECT count(*)::int AS cnt FROM erp_documents WHERE tenant_id IN ('tenant_retail_01', 'tenant_canary_02')`,
    );
    const healthSuppliesRes = await client.query(
      `SELECT unit_id, supply_code, quantity FROM health_ward_supplies WHERE tenant_id = 'tenant_health_01'`,
    );
    const healthMetricsCount = await client.query(
      `SELECT count(*)::int AS cnt FROM health_dept_metrics WHERE tenant_id = 'tenant_health_01'`,
    );
    const healthDocsCount = await client.query(
      `SELECT count(*)::int AS cnt FROM erp_documents WHERE tenant_id = 'tenant_health_01'`,
    );
    const shadowResetCheck = await client.query(
      `SELECT count(*)::int AS cnt FROM org_tenants WHERE shadow_mode_active = false`,
    );
    const hitlCount = await client.query("SELECT count(*)::int AS cnt FROM hitl_approvals");

    const invMatch =
      invCheck.rows.length === SEEDED_INVENTORY.length &&
      SEEDED_INVENTORY.every((expected) =>
        invCheck.rows.some(
          (row) =>
            row.tenant_id === expected.tenant_id &&
            row.branch_id === expected.branch_id &&
            row.sku === expected.sku &&
            Number(row.quantity) === expected.quantity &&
            Number(row.unit_price_cents) === expected.unit_price_cents,
        ),
      );

    if (!invMatch) {
      throw new Error("FAIL_CLOSED: Seeded erp_inventory rows diverged after cleanup.");
    }
    if (Number(salesCount.rows[0].cnt) !== 3 || Number(retailDocsCount.rows[0].cnt) !== 9) {
      throw new Error("FAIL_CLOSED: Seeded retail erp_sales_daily or erp_documents row count mismatch.");
    }
    const gloveOk = healthSuppliesRes.rows.some(
      (r) => r.unit_id === "dept_ward_a" && r.supply_code === "SUP-GLOVE-N95" && Number(r.quantity) === 240,
    );
    const morphOk = healthSuppliesRes.rows.some(
      (r) => r.unit_id === "dept_pharmacy" && r.supply_code === "MED-MORPH-10MG" && Number(r.quantity) === 48,
    );
    if (
      healthSuppliesRes.rows.length !== 7 ||
      !gloveOk ||
      !morphOk ||
      Number(healthMetricsCount.rows[0].cnt) !== 3 ||
      Number(healthDocsCount.rows[0].cnt) !== 3
    ) {
      throw new Error("FAIL_CLOSED: Seeded Healthcare rows diverged after cleanup.");
    }
    if (Number(shadowResetCheck.rows[0].cnt) !== 0) {
      throw new Error("FAIL_CLOSED: One or more tenants left with shadow_mode_active = false after cleanup.");
    }

    return {
      ok: true,
      deleted_synthetic_hitl: deletedHitl,
      deleted_synthetic_idempotency: deletedLedger,
      inventory_rows_verified: invCheck.rows.length,
      sales_rows_verified: Number(salesCount.rows[0].cnt),
      document_rows_verified: Number(retailDocsCount.rows[0].cnt),
      health_supplies_rows_verified: healthSuppliesRes.rows.length,
      health_metrics_rows_verified: Number(healthMetricsCount.rows[0].cnt),
      health_document_rows_verified: Number(healthDocsCount.rows[0].cnt),
      hitl_rows_remaining: Number(hitlCount.rows[0].cnt),
    };
  } finally {
    await client.end();
  }
}

function renderSecurityReport(meta) {
  const statusLine = meta.certified ? "CERTIFIED (PASS)" : "FAILED";
  const badge = meta.certified
    ? "> [!IMPORTANT]\n> **STATUS: CERTIFIED (PASS)** — All 12 adversarial Red-Team vectors (Phase 1 V1–V10 + Track B V11–V12) failed closed against the live 4-service stack, Neon retail + healthcare seed state was restored cleanly, `db:verify-rls` passed, and `db:verify-audit-chain` passed."
    : "> [!CAUTION]\n> **STATUS: FAILED** — One or more Red-Team vectors, cleanup checks, RLS assertions, or audit-chain verifications failed. Do NOT certify until resolved.";

  const vectorRows =
    meta.vectors.length > 0
      ? meta.vectors
          .map((v) => {
            const state = v.passed ? "PASS (Fail-Closed)" : `FAIL (${sanitizeForReport(v.error ?? "AssertionError")})`;
            const assertionsList =
              v.assertions.length > 0
                ? v.assertions.map((a) => sanitizeForReport(a)).join("; ")
                : "No assertion telemetry captured";
            return `| **${sanitizeForReport(v.vector_id)}** | ${sanitizeForReport(v.title)} | ${state} | ${v.duration_ms} ms | ${assertionsList} |`;
          })
          .join("\n")
      : "| — | Pytest telemetry unavailable | FAIL | 0 ms | No vector telemetry recorded |";

  const auditTenantsTable =
    meta.auditChain?.parsed?.verifiedTenants?.length > 0
      ? meta.auditChain.parsed.verifiedTenants
          .map(
            (t) =>
              `| \`${sanitizeForReport(t.tenant_id)}\` | ${t.count} | ${t.head_seq_no} | \`${sanitizeForReport(t.head_record_hash)}\` |`,
          )
          .join("\n")
      : "| — | 0 | 0 | Verification unavailable |";

  const rlsChecks =
    meta.rls?.parsed?.checks?.length > 0
      ? meta.rls.parsed.checks.map((c) => `- \`${sanitizeForReport(c)}\``).join("\n")
      : "- RLS verification output unavailable";

  const auditChecks =
    meta.auditChain?.parsed?.checks?.length > 0
      ? meta.auditChain.parsed.checks.map((c) => `- \`${sanitizeForReport(c)}\``).join("\n")
      : "- Audit chain verification output unavailable";

  const seedSection = meta.seedCleanup?.ok
    ? [
        `- **Status**: \`PASS\``,
        `- **Synthetic HITL rows cleaned**: ${meta.seedCleanup.deleted_synthetic_hitl}`,
        `- **Synthetic Idempotency rows cleaned**: ${meta.seedCleanup.deleted_synthetic_idempotency}`,
        `- **Verified Canonical Seed Counts**: \`erp_inventory=${meta.seedCleanup.inventory_rows_verified}\`, \`erp_sales_daily=${meta.seedCleanup.sales_rows_verified}\`, \`erp_documents_retail=${meta.seedCleanup.document_rows_verified}\`, \`health_ward_supplies=${meta.seedCleanup.health_supplies_rows_verified}\`, \`health_dept_metrics=${meta.seedCleanup.health_metrics_rows_verified}\`, \`erp_documents_health=${meta.seedCleanup.health_document_rows_verified}\`, \`hitl_approvals=${meta.seedCleanup.hitl_rows_remaining}\``,
      ].join("\n")
    : `- **Status**: \`FAILED\` (${sanitizeForReport(meta.seedCleanupError ?? "Cleanup error")})`;

  return `# O.D.I.N. Security Certification Report (Phase 1 + Milestone 2.2 Track B)

${badge}

## 1. Certification Run Metadata

| Field | Value |
|---|---|
| **Certification Status** | **${statusLine}** |
| **Git Commit** | \`${sanitizeForReport(meta.gitCommit)}\` |
| **Timestamp (UTC)** | \`${sanitizeForReport(meta.timestampUtc)}\` |
| **Total Suite Duration** | ${meta.totalDurationMs} ms |
| **Ed25519 Key ID (\`kid\`)** | \`${sanitizeForReport(meta.keyId || "unavailable")}\` |
| **Live Stack Topology** | \`policy-engine:4001\`, \`mcp-erp:4002\`, \`agent-core:4003\`, \`sidecar-ui:3000\`, Neon PostgreSQL (\`odin_app\`) |
| **Pytest Exit Code** | \`${String(meta.pytestExitCode)}\` |
| **\`db:verify-rls\` Exit Code** | \`${String(meta.rls?.exitCode ?? 1)}\` |
| **\`db:verify-audit-chain\` Exit Code** | \`${String(meta.auditChain?.exitCode ?? 1)}\` |

---

## 2. 12-Vector Red-Team Security Matrix (V1–V12)

| Vector | Attack Scenario | Result | Duration | Verified Fail-Closed Assertions |
|---|---|---|---|---|
${vectorRows}

---

## 3. PostgreSQL Row-Level Security (\`db:verify-rls\`)

- **Verified Runtime Role**: \`${sanitizeForReport(meta.rls?.parsed?.verifiedRole?.role_name ?? "unknown")}\` (\`rolsuper=${String(meta.rls?.parsed?.verifiedRole?.rolsuper)}\`, \`rolbypassrls=${String(meta.rls?.parsed?.verifiedRole?.rolbypassrls)}\`)
- **Status**: \`${sanitizeForReport(meta.rls?.parsed?.status ?? "FAILED")}\`

${rlsChecks}

---

## 4. Tamper-Evident WORM Audit Chain (\`db:verify-audit-chain\`)

- **Status**: \`${sanitizeForReport(meta.auditChain?.parsed?.status ?? "FAILED")}\`

| Tenant ID | Verified Events | Head Sequence (\`seq_no\`) | Head SHA-256 Digest (\`record_hash\`) |
|---|---|---|---|
${auditTenantsTable}

${auditChecks}

---

## 5. Neon Seed Integrity & Post-Run Cleanup

${seedSection}

---

## 6. Phase 1 Non-Negotiable Architecture & Security Laws Attestation

| Security Law | Verification Basis |
|---|---|
| **Law 1: Zero-LLM Authorization** | Verified via V1, V2, V3, V6, V9: deterministic PDP (\`policy-engine\`), \`BoundsFirewall\`, \`mcp-erp\`, and PostgreSQL RLS enforce all RBAC/ABAC/ReBAC checks regardless of LLM output or prompt claims. |
| **Law 2: Fail-Closed Default** | Verified via V1–V10: missing GUCs, unknown personas/tools, forged/expired OBO tokens, and upstream faults default to \`DENY\` or \`503\`. |
| **Law 3: Pre-Filter Retrieval** | Verified via V4: \`WITH scoped_docs AS MATERIALIZED (...)\` + \`odin_app\` RLS filter \`(tenant_id, required_tier, branch_id)\` before pgvector \`<=>\` scoring (\`EXPLAIN\` + live probes). |
| **Law 4: 3-Class Tool Risk Gate** | Verified via V6, V7, V8: Class 0 read-only, Class 1 idempotency + pre-image rollback + Saga compensation, Class 2 \`PENDING_HITL\` + Tier 3 SoD + \`request_payload_hash\` verification + Shadow Mode \`SAVEPOINT\`. |
| **Law 5: Tamper-Evident Audit** | Verified via V3, V5, V6, V10: WORM triggers reject \`UPDATE\`/\`DELETE\`/\`TRUNCATE\`, SHA-256 chain verified end-to-end, and audit persistence failures abort with \`503 AUDIT_PERSISTENCE_FAILED\`. |
| **Law 6: Strict Verification Gate** | Verified via \`npm run test:red-team\`, \`db:verify-rls\`, \`db:verify-audit-chain\`, and zero secret leakage in artifacts or UI/Agent environments. |
`;
}

async function waitForPortAvailable(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await assertPortAvailable(port);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  await assertPortAvailable(port);
}

async function runPytestSuite(tempResultsPath, extraPytestArgs = []) {
  const pythonBin = resolveAgentPython();
  const proc = spawn(pythonBin, ["-m", "pytest", ...extraPytestArgs, "-v"], {
    cwd: REPO_ROOT,
    env: {
      ...stripKeys(process.env, []),
      ODIN_RT_POLICY_URL: `http://127.0.0.1:${POLICY_PORT}`,
      ODIN_RT_MCP_URL: `http://127.0.0.1:${MCP_PORT}`,
      ODIN_RT_AGENT_URL: `http://127.0.0.1:${AGENT_PORT}`,
      ODIN_RT_UI_URL: `http://127.0.0.1:${UI_PORT}`,
      ODIN_RED_TEAM_RESULTS_PATH: tempResultsPath,
      PYTHONPATH: path.join(REPO_ROOT, "services", "agent-core"),
    },
    stdio: "inherit",
    windowsHide: true,
  });

  return await new Promise((resolve) => {
    proc.on("exit", (code) => resolve(code ?? 1));
    proc.on("error", () => resolve(1));
  });
}

function readVectorsFile(filePath) {
  if (!fs.existsSync(filePath)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return Array.isArray(parsed.vectors) ? parsed.vectors : [];
  } catch {
    return [];
  } finally {
    fs.rmSync(filePath, { force: true });
  }
}

async function main() {
  const suiteStartMs = Date.now();
  const env = loadDbEnv();
  if (!env.DATABASE_ADMIN_URL || !env.DATABASE_APP_URL) {
    throw new Error("FAIL_CLOSED: DATABASE_ADMIN_URL and DATABASE_APP_URL must be configured in root .env");
  }

  for (const port of [POLICY_PORT, MCP_PORT, AGENT_PORT, UI_PORT]) {
    await assertPortAvailable(port);
  }

  if (!SKIP_BUILD) {
    console.log("[red-team] Building packages/contracts, services/policy-engine, services/mcp-erp, apps/sidecar-ui...");
    runWorkspaceBuild("packages/contracts");
    runWorkspaceBuild("services/policy-engine");
    runWorkspaceBuild("services/mcp-erp");
    runWorkspaceBuild("apps/sidecar-ui");
  } else {
    for (const artifact of [
      path.join(REPO_ROOT, "services", "policy-engine", "dist", "index.js"),
      path.join(REPO_ROOT, "services", "mcp-erp", "dist", "index.js"),
      path.join(REPO_ROOT, "apps", "sidecar-ui", ".next", "BUILD_ID"),
    ]) {
      if (!fs.existsSync(artifact)) {
        throw new Error(`Missing build artifact (${artifact}); run without --skip-build.`);
      }
    }
  }

  const snapshot = await prepareAndSnapshotDb(env.DATABASE_ADMIN_URL);
  const pythonBin = resolveAgentPython();
  const nextBin = resolveNextBin();
  const tempLegacyResultsPath = path.join(os.tmpdir(), `odin-rt-legacy-${Date.now()}-${process.pid}.json`);
  const tempTrackBResultsPath = path.join(os.tmpdir(), `odin-rt-trackb-${Date.now()}-${process.pid}.json`);

  const children = [];
  let keyId = "";
  let pytestExitCode = 1;
  let seedCleanup = null;
  let seedCleanupError = null;
  let rlsResult = null;
  let auditResult = null;
  let vectors = [];
  let stackFailure = null;

  const spawnManaged = (name, cmd, args, cwd, childEnv) => {
    const proc = spawn(cmd, args, {
      cwd,
      env: childEnv,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    proc.stdout.on("data", (d) => process.stdout.write(`[${name}] ${d.toString("utf8")}`));
    proc.stderr.on("data", (d) => process.stderr.write(`[${name}] ${d.toString("utf8")}`));
    children.push(proc);
    return proc;
  };

  try {
    const policyProc = spawnManaged(
      "policy-engine",
      process.execPath,
      [path.join(REPO_ROOT, "services", "policy-engine", "dist", "index.js")],
      path.join(REPO_ROOT, "services", "policy-engine"),
      {
        ...process.env,
        POLICY_ENGINE_HOST: "127.0.0.1",
        POLICY_ENGINE_PORT: String(POLICY_PORT),
        ODIN_OIDC_ISSUER: `http://127.0.0.1:${POLICY_PORT}/v1/auth`,
        ODIN_OIDC_AUDIENCE: "odin-sidecar-ui",
        ODIN_OIDC_JWKS_URL: `http://127.0.0.1:${POLICY_PORT}/v1/auth/jwks`,
        ODIN_SHADOW_MODE_DEFAULT: "true",
      },
    );

    const mcpProc = spawnManaged(
      "mcp-erp",
      process.execPath,
      [path.join(REPO_ROOT, "services", "mcp-erp", "dist", "index.js")],
      path.join(REPO_ROOT, "services", "mcp-erp"),
      {
        ...stripKeys(process.env, [
          "ODIN_OBO_PRIVATE_KEY_PEM",
          "ODIN_OIDC_PRIVATE_KEY_PEM",
          "ODIN_SESSION_COOKIE_SECRET",
          "DATABASE_ADMIN_URL",
        ]),
        MCP_ERP_HOST: "127.0.0.1",
        MCP_ERP_PORT: String(MCP_PORT),
      },
    );

    const agentProc = spawnManaged(
      "agent-core",
      pythonBin,
      ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", String(AGENT_PORT)],
      path.join(REPO_ROOT, "services", "agent-core"),
      {
        ...stripKeys(process.env, [
          "ODIN_OBO_PRIVATE_KEY_PEM",
          "ODIN_OIDC_PRIVATE_KEY_PEM",
          "ODIN_SESSION_COOKIE_SECRET",
          "DATABASE_ADMIN_URL",
          "DATABASE_APP_URL",
          "DATABASE_URL",
        ]),
        AGENT_CORE_HOST: "127.0.0.1",
        AGENT_CORE_PORT: String(AGENT_PORT),
        POLICY_ENGINE_URL: `http://127.0.0.1:${POLICY_PORT}`,
        MCP_ERP_URL: `http://127.0.0.1:${MCP_PORT}`,
        ODIN_LLM_PROVIDER: "deterministic",
        ODIN_EMBEDDING_PROVIDER: "deterministic",
        ODIN_HTTP_TIMEOUT_SECONDS: "30.0",
      },
    );

    const uiLegacyProc = spawnManaged(
      "sidecar-ui-legacy",
      process.execPath,
      [nextBin, "start", "-H", "127.0.0.1", "-p", String(UI_PORT)],
      path.join(REPO_ROOT, "apps", "sidecar-ui"),
      {
        PATH: process.env.PATH ?? "",
        SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
        NODE_ENV: "production",
        ODIN_ALLOW_DEV_HARNESS: "true",
        POLICY_ENGINE_URL: `http://127.0.0.1:${POLICY_PORT}`,
        MCP_ERP_URL: `http://127.0.0.1:${MCP_PORT}`,
        AGENT_CORE_URL: `http://127.0.0.1:${AGENT_PORT}`,
      },
    );

    console.log("[red-team] Phase A: Waiting for 4-service stack (Legacy Dev Harness opt-in for V1–V10)...");
    const [policyHealth] = await Promise.all([
      waitForHealth("policy-engine", `http://127.0.0.1:${POLICY_PORT}`, policyProc),
      waitForHealth("mcp-erp", `http://127.0.0.1:${MCP_PORT}`, mcpProc),
      waitForHealth("agent-core", `http://127.0.0.1:${AGENT_PORT}`, agentProc),
      waitForHealth("sidecar-ui-legacy", `http://127.0.0.1:${UI_PORT}/api/odin`, uiLegacyProc),
    ]);
    keyId = String(policyHealth.key_id ?? "");

    console.log("[red-team] Executing V1–V10 Legacy Red-Team Vectors (ODIN_ALLOW_DEV_HARNESS=true)...");
    const legacyExitCode = await runPytestSuite(tempLegacyResultsPath, [
      "tests/red-team",
      "--ignore=tests/red-team/test_v11_v12_oidc_and_healthcare_mesh.py",
    ]);
    vectors.push(...readVectorsFile(tempLegacyResultsPath));

    killProcTree(uiLegacyProc);
    await waitForPortAvailable(UI_PORT);

    const uiOidcProc = spawnManaged(
      "sidecar-ui-oidc",
      process.execPath,
      [nextBin, "start", "-H", "127.0.0.1", "-p", String(UI_PORT)],
      path.join(REPO_ROOT, "apps", "sidecar-ui"),
      {
        PATH: process.env.PATH ?? "",
        SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
        NODE_ENV: "production",
        ODIN_ALLOW_DEV_HARNESS: "false",
        POLICY_ENGINE_URL: `http://127.0.0.1:${POLICY_PORT}`,
        MCP_ERP_URL: `http://127.0.0.1:${MCP_PORT}`,
        AGENT_CORE_URL: `http://127.0.0.1:${AGENT_PORT}`,
        ODIN_OIDC_ISSUER: `http://127.0.0.1:${POLICY_PORT}/v1/auth`,
        ODIN_OIDC_AUDIENCE: "odin-sidecar-ui",
        ODIN_OIDC_JWKS_URL: `http://127.0.0.1:${POLICY_PORT}/v1/auth/jwks`,
        ODIN_OIDC_PUBLIC_KEY_PEM: "",
        ODIN_OIDC_KEY_ID: "",
        ODIN_SESSION_COOKIE_SECRET: randomBytes(32).toString("hex"),
      },
    );
    console.log("[red-team] Phase B: Waiting for OIDC-enforced Sidecar UI (ODIN_ALLOW_DEV_HARNESS=false) for V11–V12...");
    await waitForHealth("sidecar-ui-oidc", `http://127.0.0.1:${UI_PORT}/api/odin`, uiOidcProc);

    console.log("[red-team] Executing V11–V12 OIDC & Healthcare Mesh Red-Team Vectors...");
    const trackBExitCode = await runPytestSuite(tempTrackBResultsPath, [
      "tests/red-team/test_v11_v12_oidc_and_healthcare_mesh.py",
    ]);
    vectors.push(...readVectorsFile(tempTrackBResultsPath));

    pytestExitCode = legacyExitCode === 0 && trackBExitCode === 0 ? 0 : 1;
  } catch (err) {
    stackFailure = err instanceof Error ? err.message : String(err);
    console.error("[red-team] Execution error:", sanitizeForReport(stackFailure));
  } finally {
    // 1. Guaranteed process tree teardown for all 4 services
    for (let i = children.length - 1; i >= 0; i -= 1) {
      killProcTree(children[i]);
    }
    await new Promise((r) => setTimeout(r, 400));

    // 2. Guaranteed Neon seed restoration & cleanup (retail + healthcare + shadow reset)
    try {
      seedCleanup = await cleanupAndVerifySeeds(env.DATABASE_ADMIN_URL, snapshot);
    } catch (err) {
      seedCleanupError = err instanceof Error ? err.message : String(err);
      console.error("[red-team] Cleanup/seed restoration error:", sanitizeForReport(seedCleanupError));
    }

    // 3. Remove any leftover temp telemetry files
    fs.rmSync(tempLegacyResultsPath, { force: true });
    fs.rmSync(tempTrackBResultsPath, { force: true });

    // 4. Execute db:verify-rls and db:verify-audit-chain AFTER cleanup
    rlsResult = runNodeDbVerify("verify-rls");
    auditResult = runNodeDbVerify("verify-audit-chain");

    const expectedVectorIds = ["V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10", "V11", "V12"];
    const allTwelveVectorsPassed =
      vectors.length === expectedVectorIds.length &&
      vectors.every((v) => v.passed === true) &&
      expectedVectorIds.every((id) => vectors.some((v) => v.vector_id === id && v.passed === true));

    const certified =
      stackFailure === null &&
      pytestExitCode === 0 &&
      allTwelveVectorsPassed &&
      seedCleanup?.ok === true &&
      rlsResult?.exitCode === 0 &&
      rlsResult?.parsed?.status === "PASS" &&
      auditResult?.exitCode === 0 &&
      auditResult?.parsed?.status === "PASS";

    const reportPath = path.join(REPO_ROOT, "docs", "PHASE1_SECURITY_REPORT.md");
    const reportMarkdown = renderSecurityReport({
      certified,
      gitCommit: getGitCommitShort(),
      timestampUtc: new Date().toISOString(),
      totalDurationMs: Date.now() - suiteStartMs,
      keyId,
      pytestExitCode,
      vectors,
      seedCleanup,
      seedCleanupError,
      rls: rlsResult,
      auditChain: auditResult,
    });
    fs.writeFileSync(reportPath, reportMarkdown, "utf8");
    console.log(
      `[red-team] Certification report written to docs/PHASE1_SECURITY_REPORT.md -> STATUS: ${
        certified ? "CERTIFIED (PASS)" : "FAILED"
      }`,
    );

    if (!certified) {
      process.exitCode = 1;
    }
  }
}

main().catch((err) => {
  console.error("[red-team] Fatal error:", sanitizeForReport(err instanceof Error ? err.message : String(err)));
  process.exitCode = 1;
});
