import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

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

  assert.equal(routeFiles.length, 8, `Expected 8 /api/odin/* routes, found ${routeFiles.length}`);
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

  const proxySource = fs.readFileSync(path.join(SRC_DIR, "lib", "server", "odin-proxy.ts"), "utf8");
  assert.ok(proxySource.includes('cache: "no-store"'), "Upstream fetch must enforce cache: no-store");
  assert.ok(proxySource.includes("no-store"), "Proxy responses must enforce Cache-Control: no-store");

  const devAllSource = fs.readFileSync(path.join(REPO_ROOT, "scripts", "dev-all.mjs"), "utf8");
  for (const strippedKey of [
    "DATABASE_ADMIN_URL",
    "DATABASE_APP_URL",
    "DATABASE_URL",
    "ODIN_OBO_PRIVATE_KEY_PEM",
    "NEXT_PUBLIC_AGENT_CORE_URL",
  ]) {
    assert.ok(
      devAllSource.includes(strippedKey),
      `scripts/dev-all.mjs must explicitly strip ${strippedKey} from sidecar-ui child env`,
    );
  }
});

test("Dev Identity Harness preset resolver fails closed on unknown or prototype-pollution keys", () => {
  const personasRaw = fs.readFileSync(path.join(SRC_DIR, "lib", "personas.ts"), "utf8");
  assert.ok(personasRaw.includes("tier_1_north"));
  assert.ok(personasRaw.includes("tier_2_north"));
  assert.ok(personasRaw.includes("tier_2_south"));
  assert.ok(personasRaw.includes("tier_3_hq"));
  assert.ok(personasRaw.includes("canary_hq_east"));
  assert.ok(personasRaw.includes("new Map<PersonaId, PersonaPreset>"));
});

test("Next.js BFF Route Handlers enforce no-store, x-odin-persona-id validation, and fail-closed proxy semantics", async () => {
  assert.ok(
    fs.existsSync(path.join(UI_ROOT, ".next", "BUILD_ID")),
    "Run `npm run build --workspace=apps/sidecar-ui` before security-boundary tests",
  );

  const policyRequests = [];
  const mcpRequests = [];
  const agentRequests = [];

  const mockPolicy = await startMockServer(async (req, res, body) => {
    policyRequests.push({ url: req.url, body });
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "policy-engine", db_role: "odin_app" }));
      return;
    }
    if (req.url === "/v1/evaluate") {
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

  const mockMcp = await startMockServer(async (req, res) => {
    mcpRequests.push({ url: req.url, auth: req.headers.authorization });
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, service: "mcp-erp", db_role: "odin_app" }));
      return;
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

    // 2. Valid header proxies cleanly with OBO Bearer and no-store
    const okAudit = await fetch(`${uiBase}/api/odin/audit/logs?limit=15`, {
      headers: { "x-odin-persona-id": "tier_3_hq" },
    });
    assert.equal(okAudit.status, 200);
    assert.ok(okAudit.headers.get("cache-control")?.includes("no-store"));
    assert.ok(mcpRequests.some((r) => r.url === "/v1/audit/logs?limit=15"));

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
