import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { resolvePersonaPreset } from "../src/lib/personas.ts";
import {
  ScopedFetchManager,
  selectSafePayload,
  shouldCommitScopedResponse,
} from "../src/lib/state-guard.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const UI_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(UI_ROOT, "..", "..");
const SRC_DIR = path.join(UI_ROOT, "src");

function listSourceFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...listSourceFiles(full));
    } else if (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) {
      out.push(full);
    }
  }
  return out;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function killProcTree(proc) {
  if (!proc || proc.exitCode !== null || !proc.pid) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
      windowsHide: true,
    });
    return;
  }
  proc.kill("SIGTERM");
}

function resolveNextBin() {
  const req = createRequire(path.join(UI_ROOT, "package.json"));
  return req.resolve("next/dist/bin/next");
}

async function startMockServer(handler) {
  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const raw = Buffer.concat(chunks).toString("utf8");
      const parsedBody = raw.trim() ? JSON.parse(raw) : null;
      await handler(req, res, parsedBody);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    async close() {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    },
  };
}

test("Zero-Trust UI Boundary: zero DB credentials, private keys, direct backend URLs, or client authz in apps/sidecar-ui/src", () => {
  const files = listSourceFiles(SRC_DIR);
  assert.ok(files.length >= 15, "Expected apps/sidecar-ui/src source files to be present");

  const forbiddenPatterns = [
    "DATABASE_ADMIN_URL",
    "DATABASE_APP_URL",
    "DATABASE_URL",
    "ODIN_OBO_PRIVATE_KEY_PEM",
    "ODIN_OIDC_PRIVATE_KEY_PEM",
    "NEXT_PUBLIC_AGENT_CORE_URL",
    'from "pg"',
    "from 'pg'",
    'require("pg")',
    "require('pg')",
    "createPrivateKey",
    "policy-engine/.env",
    "mcp-erp/.env",
    "agent-core/.env",
    ".keys/",
  ];

  const routeFiles = [];
  for (const filePath of files) {
    const content = fs.readFileSync(filePath, "utf8");
    const rel = path.relative(UI_ROOT, filePath).replace(/\\/g, "/");

    for (const pattern of forbiddenPatterns) {
      assert.equal(
        content.includes(pattern),
        false,
        `SECURITY_VIOLATION: forbidden pattern '${pattern}' found in ${rel}`,
      );
    }

    if (content.includes('"use client"') || content.includes("'use client'")) {
      assert.equal(
        content.includes("@/lib/server"),
        false,
        `Client component ${rel} must never import server-only BFF helpers`,
      );
      assert.equal(
        /127\.0\.0\.1:(4001|4002|4003)|localhost:(4001|4002|4003)/.test(content),
        false,
        `Client component ${rel} must never call internal backend ports directly`,
      );
      assert.equal(
        content.includes("process.env"),
        false,
        `Client component ${rel} must not inspect server process.env`,
      );
    }

    if (rel.startsWith("src/app/api/odin/") && rel.endsWith("/route.ts")) {
      routeFiles.push({ rel, content });
    }
  }

  assert.equal(routeFiles.length, 13, `Expected 13 /api/odin/* routes, found ${routeFiles.length}`);
  for (const { rel, content } of routeFiles) {
    assert.ok(
      content.includes('export const dynamic = "force-dynamic"'),
      `Route ${rel} must export dynamic = "force-dynamic" to prevent cross-tier caching`,
    );
    assert.ok(
      content.includes("noStoreJson"),
      `Route ${rel} must return Cache-Control: no-store via noStoreJson`,
    );
  }
  const ingestRoute = routeFiles.find((r) => r.rel.endsWith("documents/ingest/route.ts"));
  assert.ok(ingestRoute, "Expected /api/odin/documents/ingest route handler");
  assert.ok(ingestRoute.content.includes("5_242_880"), "Ingest BFF must enforce 5 MB upload cap");
  assert.ok(
    ingestRoute.content.includes("served_for_persona_id"),
    "Ingest BFF must stamp served_for_persona_id principal binding",
  );

  const proxySource = fs.readFileSync(path.join(SRC_DIR, "lib", "server", "odin-proxy.ts"), "utf8");
  assert.ok(proxySource.includes('cache: "no-store"'), "Upstream fetch must enforce cache: no-store");
  assert.ok(proxySource.includes("no-store"), "Proxy responses must enforce Cache-Control: no-store");

  const devAllSource = fs.readFileSync(path.join(REPO_ROOT, "scripts", "dev-all.mjs"), "utf8");
  for (const strippedKey of [
    "DATABASE_ADMIN_URL",
    "DATABASE_APP_URL",
    "DATABASE_URL",
    "ODIN_OBO_PRIVATE_KEY_PEM",
    "ODIN_OIDC_PRIVATE_KEY_PEM",
    "NEXT_PUBLIC_AGENT_CORE_URL",
  ]) {
    assert.ok(
      devAllSource.includes(strippedKey),
      `scripts/dev-all.mjs must explicitly strip ${strippedKey} from sidecar-ui child env`,
    );
  }
  assert.ok(
    devAllSource.includes('ODIN_ALLOW_DEV_HARNESS: "false"'),
    "scripts/dev-all.mjs must enforce ODIN_ALLOW_DEV_HARNESS=\"false\" default for sidecar-ui",
  );
});

test("Dev Identity Harness preset resolver fails closed on unknown or prototype-pollution keys", () => {
  const personasRaw = fs.readFileSync(path.join(SRC_DIR, "lib", "personas.ts"), "utf8");
  assert.ok(personasRaw.includes("tier_1_north"));
  assert.ok(personasRaw.includes("tier_2_north"));
  assert.ok(personasRaw.includes("tier_2_south"));
  assert.ok(personasRaw.includes("tier_3_hq"));
  assert.ok(personasRaw.includes("canary_hq_east"));
  assert.ok(personasRaw.includes("new Map<PersonaId, PersonaPreset>"));

  assert.equal(resolvePersonaPreset("tier_3_hq")?.principal.sub, "hq_admin_01");
  assert.equal(resolvePersonaPreset("canary_hq_east")?.principal.tenant_id, "tenant_canary_02");
  assert.equal(resolvePersonaPreset("unknown_persona"), null);
  assert.equal(resolvePersonaPreset("__proto__"), null);
  assert.equal(resolvePersonaPreset("constructor"), null);
});

test("Cross-Persona Race Guard: AbortController, monotonic sequence guard, and principal binding block out-of-order leaks", () => {
  const manager = new ScopedFetchManager();

  const tier1 = resolvePersonaPreset("tier_1_north");
  const tier2North = resolvePersonaPreset("tier_2_north");
  const tier2South = resolvePersonaPreset("tier_2_south");
  const tier3Hq = resolvePersonaPreset("tier_3_hq");
  const canary = resolvePersonaPreset("canary_hq_east");
  assert.ok(tier1 && tier2North && tier2South && tier3Hq && canary);

  // Rapid sequence: tier_1_north -> tier_2_north -> tier_2_south -> tier_3_hq -> canary_hq_east
  const t1Ws = manager.startChannelFetch("workspace");
  const t1Audit = manager.startChannelFetch("audit");
  assert.equal(t1Ws.signal.aborted, false);

  manager.beginScopeReset(["workspace", "hitl", "audit"]);
  assert.equal(t1Ws.signal.aborted, true, "Switching away from tier_1_north must abort workspace fetch");
  assert.equal(t1Audit.signal.aborted, true, "Switching away from tier_1_north must abort audit fetch");

  const t2nWs = manager.startChannelFetch("workspace");
  manager.beginScopeReset(["workspace", "hitl", "audit"]);
  assert.equal(t2nWs.signal.aborted, true);

  const t2sWs = manager.startChannelFetch("workspace");
  manager.beginScopeReset(["workspace", "hitl", "audit"]);
  assert.equal(t2sWs.signal.aborted, true);

  const t3Ws = manager.startChannelFetch("workspace");
  manager.beginScopeReset(["workspace", "hitl", "audit"]);
  assert.equal(t3Ws.signal.aborted, true);

  // Final active persona: canary_hq_east
  const canaryWs = manager.startChannelFetch("workspace");
  const canaryAudit = manager.startChannelFetch("audit");

  const delayedTier1Payload = {
    served_for_persona_id: "tier_1_north",
    served_for_tenant_id: "tenant_retail_01",
    inspect_branch_id: "branch_north",
    inventory_skus: 3,
  };
  const freshCanaryPayload = {
    served_for_persona_id: "canary_hq_east",
    served_for_tenant_id: "tenant_canary_02",
    inspect_branch_id: "branch_east",
    inventory_skus: 2,
  };

  // Fresh Canary commits cleanly
  assert.equal(
    manager.canCommit({
      channel: "workspace",
      ticket: canaryWs,
      expected: {
        personaId: canary.id,
        tenantId: canary.principal.tenant_id,
        inspectBranchId: canary.defaultInspectBranch,
      },
      payload: freshCanaryPayload,
      checkBranch: true,
    }),
    true,
  );

  // Delayed Tier 1 response resolving AFTER Canary MUST fail closed on sequence, abort signal, and principal binding
  assert.equal(
    manager.canCommit({
      channel: "workspace",
      ticket: t1Ws,
      expected: {
        personaId: canary.id,
        tenantId: canary.principal.tenant_id,
        inspectBranchId: canary.defaultInspectBranch,
      },
      payload: delayedTier1Payload,
      checkBranch: true,
    }),
    false,
  );

  // Even without signal abort (e.g. forged latest ticket), principal/tenant mismatch MUST fail closed
  assert.equal(
    shouldCommitScopedResponse({
      requestSeq: canaryAudit.seq,
      latestSeq: canaryAudit.seq,
      signalAborted: false,
      expected: {
        personaId: canary.id,
        tenantId: canary.principal.tenant_id,
      },
      payload: {
        served_for_persona_id: "tier_1_north",
        served_for_tenant_id: "tenant_retail_01",
      },
    }),
    false,
  );

  // Branch probe mismatch MUST fail closed for workspace channel
  assert.equal(
    shouldCommitScopedResponse({
      requestSeq: canaryWs.seq,
      latestSeq: canaryWs.seq,
      signalAborted: false,
      expected: {
        personaId: tier3Hq.id,
        tenantId: tier3Hq.principal.tenant_id,
        inspectBranchId: "branch_south",
      },
      payload: {
        served_for_persona_id: "tier_3_hq",
        served_for_tenant_id: "tenant_retail_01",
        inspect_branch_id: "branch_north",
      },
      checkBranch: true,
    }),
    false,
  );

  // Render-time guard refuses stale/mismatched cached payloads and admits only active persona payload
  assert.equal(selectSafePayload(delayedTier1Payload, canary, "branch_east"), null);
  assert.deepEqual(selectSafePayload(freshCanaryPayload, canary, "branch_east"), freshCanaryPayload);
});

test("Next.js BFF Route Handlers enforce no-store, x-odin-persona-id validation, and fail-closed proxy semantics", async () => {
  assert.ok(
    fs.existsSync(path.join(UI_ROOT, ".next", "BUILD_ID")),
    "Run `npm run build --workspace=apps/sidecar-ui` before security-boundary tests",
  );

  const policyRequests = [];
  const mcpRequests = [];
  const agentRequests = [];
  let inFlightMcpInvokes = 0;
  let maxConcurrentMcpInvokes = 0;

  const mockPolicy = await startMockServer(async (req, res, body) => {
    policyRequests.push({ url: req.url, body });
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "policy-engine", db_role: "odin_app" }));
      return;
    }
    if (req.url === "/v1/org-chart/resolve") {
      const principal = body?.principal ?? {};
      const tenantId = principal.tenant_id ?? "tenant_retail_01";
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          tenant: {
            tenant_id: tenantId,
            display_name: tenantId === "tenant_health_01" ? "St. Jude Clinical & Pharmacy" : "ODIN Retail Corp",
            sector: tenantId === "tenant_health_01" ? "healthcare" : "retail",
            shadow_mode_default: true,
            shadow_mode_active: true,
          },
          principal: {
            principal_sub: principal.sub ?? "unknown",
            display_name: "Mock Principal",
            role_title: "Mock Role",
            tier: principal.tier ?? 1,
            primary_unit_id: principal.branch_id ?? "branch_north",
            authorized_units: principal.authorized_branches ?? [principal.branch_id ?? "branch_north"],
          },
          units: [],
        }),
      );
      return;
    }
    if (req.url === "/v1/evaluate") {
      const tier = body?.principal?.tier;
      const toolName = body?.requested_action?.tool_name ?? body?.tool_name;
      if (tier === 1 && toolName === "erp.sales.summary") {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            decision: {
              decision_id: "00000000-0000-4000-8000-000000000013",
              verdict: "DENY",
              reason_code: "DENY_TIER_INSUFFICIENT",
              reason: "Tier 1 cannot read branch_confidential sales summaries.",
              effective_scope: { shadow_mode: true },
            },
            obo_token: null,
            audit_event_id: "00000000-0000-4000-8000-000000000014",
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          decision: {
            decision_id: "00000000-0000-4000-8000-000000000010",
            verdict: "ALLOW",
            reason_code: "ALLOWED",
            reason: "ok",
            effective_scope: { shadow_mode: true },
          },
          obo_token: "mock.eddsa.jwt",
          token_claims: { jti: "00000000-0000-4000-8000-000000000011" },
          audit_event_id: "00000000-0000-4000-8000-000000000012",
        }),
      );
      return;
    }
    if (req.url === "/v1/shadow-mode") {
      const tier = body?.principal?.tier;
      if (tier !== 3) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            tenant_id: body?.tenant_id ?? "tenant_retail_01",
            previous_shadow_mode: true,
            shadow_mode: true,
            decision: {
              decision_id: "00000000-0000-4000-8000-000000000020",
              verdict: "DENY",
              reason_code: "DENY_SHADOW_OVERRIDE_FORBIDDEN",
              reason: "Only Tier 3 HQ Admin may toggle Shadow Mode.",
            },
            audit_event_id: "00000000-0000-4000-8000-000000000021",
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ tenant_id: body.tenant_id, shadow_mode: body.shadow_mode }));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });

  const mockMcp = await startMockServer(async (req, res, body) => {
    mcpRequests.push({ url: req.url, auth: req.headers.authorization });
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "mcp-erp", db_role: "odin_app" }));
      return;
    }
    if (req.url === "/v1/tools/manifest") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          tools: [
            {
              tool_name: "erp.inventory.lookup",
              risk_class: 0,
              min_tier: 1,
              branch_scope: "single",
              description: "Mock stock lookup",
            },
            {
              tool_name: "erp.sales.summary",
              risk_class: 0,
              min_tier: 2,
              branch_scope: "single",
              description: "Mock sales lookup",
            },
          ],
        }),
      );
      return;
    }
    if (req.url === "/v1/tools/invoke") {
      assert.equal(req.headers.authorization, "Bearer mock.eddsa.jwt");
      inFlightMcpInvokes += 1;
      maxConcurrentMcpInvokes = Math.max(maxConcurrentMcpInvokes, inFlightMcpInvokes);
      try {
        // Inject realistic out-of-order latency: branch_north slow, branch_east fast
        const delayMs =
          body?.branch_id === "branch_north"
            ? 240
            : body?.branch_id === "branch_south"
              ? 80
              : 10;
        await new Promise((r) => setTimeout(r, delayMs));

        res.writeHead(200, { "Content-Type": "application/json" });
        if (body?.tool_name === "erp.inventory.lookup") {
          res.end(
            JSON.stringify({
              status: "EXECUTED",
              verdict: "ALLOW",
              reason_code: "ALLOWED",
              audit_event_id: "00000000-0000-4000-8000-000000000050",
              data: {
                items: [
                  {
                    id: `item-${body.branch_id}`,
                    tenant_id: body.tenant_id,
                    branch_id: body.branch_id,
                    sku: body.branch_id === "branch_east" ? "SKU-CANARY-01" : "SKU-NORTH-01",
                    product_name: `Mock Product (${body.branch_id})`,
                    category: "produce",
                    quantity: body.branch_id === "branch_east" ? 42 : 120,
                    reorder_point: 10,
                    unit_price_cents: 499,
                    classification: "operational",
                    required_tier: 1,
                  },
                ],
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            status: "EXECUTED",
            verdict: "ALLOW",
            reason_code: "ALLOWED",
            audit_event_id: "00000000-0000-4000-8000-000000000051",
            data: {
              tenant_id: body?.tenant_id ?? "tenant_retail_01",
              branch_id: body?.branch_id ?? "branch_south",
              total_gross_revenue_cents: body?.branch_id === "branch_east" ? "950000" : "1129000",
              avg_gross_margin_bps: 3150,
              total_transactions: 184,
              daily_records: [],
            },
          }),
        );
        return;
      } finally {
        inFlightMcpInvokes -= 1;
      }
    }
    if (req.url?.startsWith("/v1/audit/logs")) {
      assert.equal(req.headers.authorization, "Bearer mock.eddsa.jwt");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          tenant_id: "tenant_retail_01",
          actor_tier: 3,
          branch_scope: ["branch_north", "branch_south"],
          total_visible_count: 0,
          count: 0,
          chain_integrity: { status: "EMPTY", verified: null },
          logs: [],
          audit_event_id: "00000000-0000-4000-8000-000000000030",
        }),
      );
      return;
    }
    if (req.url?.startsWith("/v1/hitl/approvals")) {
      assert.equal(req.headers.authorization, "Bearer mock.eddsa.jwt");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ tenant_id: "tenant_retail_01", count: 0, approvals: [] }));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });

  const mockAgent = await startMockServer(async (req, res, body) => {
    agentRequests.push({ url: req.url, body });
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "agent-core" }));
      return;
    }
    if (req.url === "/v1/agent/query") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          request_id: "00000000-0000-4000-8000-000000000040",
          status: "COMPLETED",
          verdict: "ALLOW",
          reason_code: "ALLOWED",
          answer: "Mock grounded answer.",
          citations: [],
          tool_executions: [],
          shadow_diff: null,
          hitl_request: null,
          grounding: { verified: true, violations: [], checked_claims: 1 },
          security_flags: { prompt_injection_detected: false, indicators: [], masked_tools: [] },
          audit_event_ids: [],
        }),
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });

  const uiPort = await getFreePort();
  const nextProc = spawn(
    process.execPath,
    [resolveNextBin(), "start", "-H", "127.0.0.1", "-p", String(uiPort)],
    {
      cwd: UI_ROOT,
      env: {
        PATH: process.env.PATH ?? "",
        SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
        NODE_ENV: "production",
        ODIN_ALLOW_DEV_HARNESS: "true",
        POLICY_ENGINE_URL: mockPolicy.url,
        MCP_ERP_URL: mockMcp.url,
        AGENT_CORE_URL: mockAgent.url,
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    },
  );

  const uiBase = `http://127.0.0.1:${uiPort}`;
  try {
    const deadline = Date.now() + 20_000;
    let ready = false;
    while (Date.now() < deadline) {
      if (nextProc.exitCode !== null) {
        throw new Error(`next start exited early with code ${nextProc.exitCode}`);
      }
      try {
        const h = await fetch(`${uiBase}/api/odin/health`);
        if (h.status === 200) {
          ready = true;
          assert.ok(h.headers.get("cache-control")?.includes("no-store"));
          break;
        }
      } catch {
        // Retry
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.equal(ready, true, "Next.js BFF failed to become healthy");

    // 1. Missing/Unknown x-odin-persona-id fails closed (400 / 403) with Cache-Control: no-store
    const noHeaderAudit = await fetch(`${uiBase}/api/odin/audit/logs`);
    assert.equal(noHeaderAudit.status, 400);
    assert.ok(noHeaderAudit.headers.get("cache-control")?.includes("no-store"));

    const badHeaderAudit = await fetch(`${uiBase}/api/odin/audit/logs`, {
      headers: { "x-odin-persona-id": "constructor" },
    });
    assert.equal(badHeaderAudit.status, 403);
    assert.ok(badHeaderAudit.headers.get("cache-control")?.includes("no-store"));

    const noHeaderHitl = await fetch(`${uiBase}/api/odin/hitl/approvals`);
    assert.equal(noHeaderHitl.status, 400);

    // 2. Valid header proxies cleanly with OBO Bearer, principal binding tags, and no-store
    const okAudit = await fetch(`${uiBase}/api/odin/audit/logs?limit=15`, {
      headers: { "x-odin-persona-id": "tier_3_hq" },
    });
    assert.equal(okAudit.status, 200);
    assert.ok(okAudit.headers.get("cache-control")?.includes("no-store"));
    assert.ok(mcpRequests.some((r) => r.url === "/v1/audit/logs?limit=15"));
    const okAuditJson = await okAudit.json();
    assert.equal(okAuditJson.served_for_persona_id, "tier_3_hq");
    assert.equal(okAuditJson.served_for_tenant_id, "tenant_retail_01");

    const okHitl = await fetch(`${uiBase}/api/odin/hitl/approvals?limit=10`, {
      headers: { "x-odin-persona-id": "canary_hq_east" },
    });
    assert.equal(okHitl.status, 200);
    assert.ok(okHitl.headers.get("cache-control")?.includes("no-store"));
    const okHitlJson = await okHitl.json();
    assert.equal(okHitlJson.served_for_persona_id, "canary_hq_east");
    assert.equal(okHitlJson.served_for_tenant_id, "tenant_canary_02");

    // 2b. Parallel workspace fetch executes inventory & sales concurrently and prevents slow tier_1 overwrite of fast canary
    const tier2SouthWsRes = await fetch(`${uiBase}/api/odin/workspace`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona_id: "tier_2_south", inspect_branch_id: "branch_south" }),
    });
    assert.equal(tier2SouthWsRes.status, 200);
    const tier2SouthWsJson = await tier2SouthWsRes.json();
    assert.equal(tier2SouthWsJson.served_for_persona_id, "tier_2_south");
    assert.equal(tier2SouthWsJson.served_for_tenant_id, "tenant_retail_01");
    assert.ok(
      maxConcurrentMcpInvokes >= 2,
      `Expected parallel /api/odin/workspace MCP calls (>= 2 concurrent), observed ${maxConcurrentMcpInvokes}`,
    );

    const canaryPreset = resolvePersonaPreset("canary_hq_east");
    assert.ok(canaryPreset);
    const guard = new ScopedFetchManager();

    // Launch slow tier_1_north response WITHOUT aborting HTTP transport, then switch to fast canary_hq_east
    const delayedTicket = guard.startChannelFetch("workspace");
    const slowTier1Promise = fetch(`${uiBase}/api/odin/workspace`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona_id: "tier_1_north", inspect_branch_id: "branch_north" }),
    }).then((r) => r.json());

    guard.beginScopeReset(["workspace"]);
    const fastCanaryTicket = guard.startChannelFetch("workspace");
    const fastCanaryJson = await fetch(`${uiBase}/api/odin/workspace`, {
      method: "POST",
      signal: fastCanaryTicket.signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona_id: "canary_hq_east", inspect_branch_id: "branch_east" }),
    }).then((r) => r.json());

    assert.equal(fastCanaryJson.served_for_persona_id, "canary_hq_east");
    assert.equal(fastCanaryJson.served_for_tenant_id, "tenant_canary_02");
    assert.equal(
      guard.canCommit({
        channel: "workspace",
        ticket: fastCanaryTicket,
        expected: {
          personaId: canaryPreset.id,
          tenantId: canaryPreset.principal.tenant_id,
          inspectBranchId: "branch_east",
        },
        payload: fastCanaryJson,
        checkBranch: true,
      }),
      true,
    );

    const delayedTier1Json = await slowTier1Promise;
    assert.equal(delayedTier1Json.served_for_persona_id, "tier_1_north");
    assert.equal(delayedTier1Json.served_for_tenant_id, "tenant_retail_01");
    assert.equal(
      guard.canCommit({
        channel: "workspace",
        ticket: delayedTicket,
        expected: {
          personaId: canaryPreset.id,
          tenantId: canaryPreset.principal.tenant_id,
          inspectBranchId: "branch_east",
        },
        payload: delayedTier1Json,
        checkBranch: true,
      }),
      false,
      "Delayed tier_1_north HTTP workspace payload MUST NOT commit under canary_hq_east",
    );
    assert.equal(
      selectSafePayload(delayedTier1Json, canaryPreset, "branch_east"),
      null,
      "Render guard must reject tier_1_north payload when active persona is canary_hq_east",
    );

    // 3. Invalid Content-Type on POST rejected 415
    const badMedia = await fetch(`${uiBase}/api/odin/query`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "hello",
    });
    assert.equal(badMedia.status, 415);

    // 4. Tier 1 Shadow-to-Live attempt preserves upstream 403 DENY
    const t1Shadow = await fetch(`${uiBase}/api/odin/shadow-mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona_id: "tier_1_north", shadow_mode: false }),
    });
    assert.equal(t1Shadow.status, 403);
    assert.ok(t1Shadow.headers.get("cache-control")?.includes("no-store"));
    const t1ShadowJson = await t1Shadow.json();
    assert.equal(t1ShadowJson.decision.reason_code, "DENY_SHADOW_OVERRIDE_FORBIDDEN");
  } finally {
    killProcTree(nextProc);
    await Promise.all([mockPolicy.close(), mockMcp.close(), mockAgent.close()]);
  }
});

test("Zero-Trust OIDC Sign-In Gate, HttpOnly Session Cookies & Fail-Closed 401 Default (ODIN_ALLOW_DEV_HARNESS=false)", async () => {
  assert.ok(fs.existsSync(path.join(UI_ROOT, ".next", "BUILD_ID")), "Sidecar UI must be built first");

  const { privateKey: oidcPrivateKey, publicKey: oidcPublicKey } = generateKeyPairSync("ed25519");
  const oidcPublicJwk = oidcPublicKey.export({ format: "jwk" });
  const oidcSpkiDer = oidcPublicKey.export({ type: "spki", format: "der" });
  const oidcKid = createHash("sha256").update(oidcSpkiDer).digest("hex");
  const cookieSecret = randomBytes(32).toString("hex");

  const b64url = (input) =>
    Buffer.from(input)
      .toString("base64")
      .replace(/=/g, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");

  const signOidcJwt = (claims) => {
    const headerB64 = b64url(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: oidcKid }));
    const payloadB64 = b64url(JSON.stringify(claims));
    const sig = cryptoSign(null, Buffer.from(`${headerB64}.${payloadB64}`, "utf8"), oidcPrivateKey);
    return `${headerB64}.${payloadB64}.${b64url(sig)}`;
  };

  let mockPolicyUrl = "";
  const seenEvaluatePrincipals = [];

  const mockPolicy = await startMockServer(async (req, res, body) => {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "policy-engine", db_role: "odin_app" }));
      return;
    }
    if (req.url === "/v1/auth/jwks") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          keys: [{ ...oidcPublicJwk, kid: oidcKid, alg: "EdDSA", use: "sig" }],
        }),
      );
      return;
    }
    if (req.url === "/v1/auth/login") {
      if (body?.identifier === "nurse_ward_a_01@health.odin.local" && body?.password === "ValidPass!2026") {
        const now = Math.floor(Date.now() / 1000);
        const token = signOidcJwt({
          iss: `${mockPolicyUrl}/v1/auth`,
          aud: "odin-sidecar-ui",
          sub: "nurse_ward_a_01",
          email: "nurse_ward_a_01@health.odin.local",
          display_name: "Clara Reyes, RN",
          role_title: "Charge Nurse (Ward A)",
          tenant_id: "tenant_health_01",
          sector: "healthcare",
          tier: 1,
          branch_id: "dept_ward_a",
          authorized_branches: ["dept_ward_a"],
          jti: "00000000-0000-4000-8000-000000000777",
          iat: now,
          exp: now + 3600,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            id_token: token,
            token_type: "Bearer",
            expires_in: 3600,
            audit_event_id: "00000000-0000-4000-8000-000000000778",
            org_chart: {
              tenant: {
                tenant_id: "tenant_health_01",
                display_name: "St. Jude Clinical & Pharmacy",
                sector: "healthcare",
                shadow_mode_default: true,
                shadow_mode_active: true,
              },
              principal: {
                principal_sub: "nurse_ward_a_01",
                display_name: "Clara Reyes, RN",
                role_title: "Charge Nurse (Ward A)",
                tier: 1,
                primary_unit_id: "dept_ward_a",
                authorized_units: ["dept_ward_a"],
              },
              units: [{ unit_id: "dept_ward_a", display_name: "Ward A Acute", parent_unit_id: null, is_active: true }],
            },
          }),
        );
        return;
      }
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "AUTH_INVALID_CREDENTIALS",
          verdict: "DENY",
          message: "Invalid credentials.",
        }),
      );
      return;
    }
    if (req.url === "/v1/org-chart/resolve") {
      seenEvaluatePrincipals.push(body?.principal);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          tenant: {
            tenant_id: body?.principal?.tenant_id ?? "tenant_health_01",
            display_name: "St. Jude Clinical & Pharmacy",
            sector: "healthcare",
            shadow_mode_default: true,
            shadow_mode_active: true,
          },
          principal: {
            principal_sub: body?.principal?.sub ?? "nurse_ward_a_01",
            display_name: "Clara Reyes, RN",
            role_title: "Charge Nurse (Ward A)",
            tier: body?.principal?.tier ?? 1,
            primary_unit_id: body?.principal?.branch_id ?? "dept_ward_a",
            authorized_units: body?.principal?.authorized_branches ?? ["dept_ward_a"],
          },
          units: [{ unit_id: "dept_ward_a", display_name: "Ward A Acute", parent_unit_id: null, is_active: true }],
        }),
      );
      return;
    }
    if (req.url === "/v1/shadow-mode") {
      seenEvaluatePrincipals.push(body?.principal);
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          shadow_mode: true,
          decision: {
            decision_id: "00000000-0000-4000-8000-000000000779",
            verdict: "DENY",
            reason_code: "DENY_SHADOW_OVERRIDE_FORBIDDEN",
            reason: "Tier 1 cannot override tenant shadow mode.",
          },
        }),
      );
      return;
    }
    if (req.url === "/v1/evaluate") {
      seenEvaluatePrincipals.push(body?.principal);
      const toolName = body?.requested_action?.tool_name ?? body?.tool_name;
      if (body?.principal?.tier === 1 && toolName === "health.metrics.summary") {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            decision: {
              decision_id: "00000000-0000-4000-8000-000000000780",
              verdict: "DENY",
              reason_code: "DENY_TIER_INSUFFICIENT",
              reason: "Tier 1 Nurse cannot view clinical billing metrics.",
              effective_scope: { shadow_mode: true },
            },
            obo_token: null,
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          decision: {
            decision_id: "00000000-0000-4000-8000-000000000781",
            verdict: "ALLOW",
            reason_code: "ALLOW",
            reason: "Mock OIDC allow",
            effective_scope: { shadow_mode: true },
          },
          obo_token: "mock-obo-jwt",
        }),
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });
  mockPolicyUrl = mockPolicy.url;

  const mockMcp = await startMockServer(async (req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "mcp-erp", db_role: "odin_app" }));
      return;
    }
    if (req.url?.startsWith("/v1/audit/logs")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          count: 0,
          logs: [],
          chain_integrity: { status: "RLS_REDACTED", verified: true, checked_rows: 0 },
        }),
      );
      return;
    }
    if (req.url === "/v1/tools/invoke") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ verdict: "ALLOW", data: { supplies: [] } }));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });

  const mockAgent = await startMockServer(async (req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "agent-core" }));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "NOT_FOUND" }));
  });

  const uiPort = await getFreePort();
  const nextProc = spawn(
    process.execPath,
    [resolveNextBin(), "start", "-H", "127.0.0.1", "-p", String(uiPort)],
    {
      cwd: UI_ROOT,
      env: {
        PATH: process.env.PATH ?? "",
        SystemRoot: process.env.SystemRoot ?? "C:\\Windows",
        NODE_ENV: "production",
        ODIN_ALLOW_DEV_HARNESS: "false",
        POLICY_ENGINE_URL: mockPolicy.url,
        MCP_ERP_URL: mockMcp.url,
        AGENT_CORE_URL: mockAgent.url,
        ODIN_OIDC_ISSUER: `${mockPolicy.url}/v1/auth`,
        ODIN_OIDC_AUDIENCE: "odin-sidecar-ui",
        ODIN_OIDC_JWKS_URL: `${mockPolicy.url}/v1/auth/jwks`,
        ODIN_OIDC_PUBLIC_KEY_PEM: "",
        ODIN_OIDC_KEY_ID: "",
        ODIN_SESSION_COOKIE_SECRET: cookieSecret,
      },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    },
  );

  const uiBase = `http://127.0.0.1:${uiPort}`;
  try {
    const deadline = Date.now() + 20_000;
    let ready = false;
    while (Date.now() < deadline) {
      if (nextProc.exitCode !== null) {
        throw new Error(`next start exited early with code ${nextProc.exitCode}`);
      }
      try {
        const h = await fetch(`${uiBase}/api/odin/health`);
        if (h.status === 200) {
          ready = true;
          break;
        }
      } catch {
        // Retry
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    assert.equal(ready, true, "OIDC-enforced Next.js BFF failed to become healthy");

    // 1. Unauthenticated / session probe / dev harness bypass attempts MUST return 401
    const unauthSession = await fetch(`${uiBase}/api/odin/auth/session`);
    assert.equal(unauthSession.status, 401);
    const unauthSessionJson = await unauthSession.json();
    assert.equal(unauthSessionJson.authenticated, false);
    assert.equal(unauthSessionJson.dev_harness_enabled, false);

    for (const [method, urlPath, headers, body] of [
      ["GET", "/api/odin/org-chart", {}, undefined],
      ["GET", "/api/odin/audit/logs", {}, undefined],
      ["GET", "/api/odin/audit/logs", { "x-odin-persona-id": "tier_3_hq" }, undefined],
      ["GET", "/api/odin/hitl/approvals", { "x-odin-persona-id": "tier_3_hq" }, undefined],
      [
        "POST",
        "/api/odin/workspace",
        { "Content-Type": "application/json", "x-odin-persona-id": "tier_3_hq" },
        JSON.stringify({ persona_id: "tier_3_hq" }),
      ],
      [
        "POST",
        "/api/odin/query",
        { "Content-Type": "application/json" },
        JSON.stringify({
          persona_id: "tier_3_hq",
          principal: { sub: "fake", tenant_id: "tenant_retail_01", tier: 3, branch_id: "branch_north" },
          query: "Show me HQ sales",
        }),
      ],
    ]) {
      const res = await fetch(`${uiBase}${urlPath}`, { method, headers, body });
      assert.equal(res.status, 401, `${method} ${urlPath} MUST fail closed 401 when Dev Harness is disabled`);
      assert.ok(res.headers.get("cache-control")?.includes("no-store"));
    }

    // 2. Forged HMAC session cookie & disallowed HS256 / alg:none Bearer tokens MUST fail closed 401
    const forgedMac = b64url(createHmac("sha256", "wrong-secret-00000000000000000000000000").update("tampered").digest());
    const forgedCookieRes = await fetch(`${uiBase}/api/odin/audit/logs`, {
      headers: { Cookie: `odin_session=${b64url(JSON.stringify({ v: 1, user: { sub: "tier_3_hq", tenant_id: "tenant_retail_01", sector: "retail", tier: 3, branch_id: "branch_north", exp: 9999999999 } }))}.${forgedMac}` },
    });
    assert.equal(forgedCookieRes.status, 401);

    const hs256Bearer = `${b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }))}.${b64url(JSON.stringify({ sub: "tier_3_hq", tier: 3 }))}.fakesig`;
    const hsRes = await fetch(`${uiBase}/api/odin/org-chart`, {
      headers: { Authorization: `Bearer ${hs256Bearer}` },
    });
    assert.equal(hsRes.status, 401);

    // 3. Invalid login rejected 401; valid login returns HttpOnly SameSite=Lax odin_session cookie
    const badLogin = await fetch(`${uiBase}/api/odin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "nurse_ward_a_01@health.odin.local", password: "WrongPassword!" }),
    });
    assert.equal(badLogin.status, 401);

    const goodLogin = await fetch(`${uiBase}/api/odin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: "nurse_ward_a_01@health.odin.local", password: "ValidPass!2026" }),
    });
    assert.equal(goodLogin.status, 200);
    const setCookieHeader = goodLogin.headers.get("set-cookie") ?? "";
    assert.ok(setCookieHeader.includes("odin_session="));
    assert.ok(setCookieHeader.includes("HttpOnly"));
    assert.ok(setCookieHeader.includes("SameSite=Lax"));
    const sessionCookiePair = setCookieHeader.split(";")[0];

    const sessionCheck = await fetch(`${uiBase}/api/odin/auth/session`, {
      headers: { Cookie: sessionCookiePair },
    });
    assert.equal(sessionCheck.status, 200);
    const sessionCheckJson = await sessionCheck.json();
    assert.equal(sessionCheckJson.authenticated, true);
    assert.equal(sessionCheckJson.user.sub, "nurse_ward_a_01");
    assert.equal(sessionCheckJson.user.sector, "healthcare");
    assert.equal(sessionCheckJson.user.tier, 1);

    // 4. Forged client body principal/persona_id/tier MUST be ignored in favor of signed OIDC session cookie
    seenEvaluatePrincipals.length = 0;
    const spoofedWs = await fetch(`${uiBase}/api/odin/workspace`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: sessionCookiePair,
        "x-odin-persona-id": "tier_3_hq",
      },
      body: JSON.stringify({
        persona_id: "tier_3_hq",
        principal: {
          sub: "evil_spoofed_admin",
          tenant_id: "tenant_retail_01",
          tier: 3,
          branch_id: "branch_north",
        },
        sector: "retail",
      }),
    });
    assert.equal(spoofedWs.status, 200);
    const spoofedWsJson = await spoofedWs.json();
    assert.equal(spoofedWsJson.served_for_persona_id, "nurse_ward_a_01");
    assert.equal(spoofedWsJson.served_for_tenant_id, "tenant_health_01");
    assert.equal(spoofedWsJson.sector, "healthcare");
    assert.ok(seenEvaluatePrincipals.length >= 2);
    for (const p of seenEvaluatePrincipals) {
      assert.equal(p?.sub, "nurse_ward_a_01");
      assert.equal(p?.tenant_id, "tenant_health_01");
      assert.equal(p?.tier, 1);
    }

    const spoofedShadow = await fetch(`${uiBase}/api/odin/shadow-mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: sessionCookiePair },
      body: JSON.stringify({
        persona_id: "tier_3_hq",
        tenant_id: "tenant_retail_01",
        shadow_mode: false,
      }),
    });
    assert.equal(spoofedShadow.status, 403);

    // 5. Logout clears cookie (Max-Age=0) and empty cookie fails closed 401
    const logoutRes = await fetch(`${uiBase}/api/odin/auth/logout`, { method: "POST" });
    assert.equal(logoutRes.status, 200);
    const clearCookie = logoutRes.headers.get("set-cookie") ?? "";
    assert.ok(clearCookie.includes("Max-Age=0"));
    const postLogout = await fetch(`${uiBase}/api/odin/org-chart`, {
      headers: { Cookie: "odin_session=" },
    });
    assert.equal(postLogout.status, 401);
  } finally {
    killProcTree(nextProc);
    await Promise.all([mockPolicy.close(), mockMcp.close(), mockAgent.close()]);
  }
});
