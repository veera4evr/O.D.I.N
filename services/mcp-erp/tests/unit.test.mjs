import assert from "node:assert/strict";
import {
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
} from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as mcpErpExports from "../dist/index.js";
import { loadMcpErpConfig } from "../dist/config/env.js";
import {
  AuditPersistenceError,
  OboAuthError,
  SagaCoordinator,
  SagaRolledBackError,
  authorizeOboScope,
  canonicalJson,
  computeAuditRecordHashNode,
  createMcpErpServer,
  extractBearerToken,
  sha256CanonicalHex,
  validateToolArguments,
  verifyAuditChainRows,
  verifyOboToken,
} from "../dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MCP_ERP_DIR = path.resolve(__dirname, "..");

function b64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function createEphemeralKeyBundle() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  const spkiDer = createPublicKey(publicKey).export({ type: "spki", format: "der" });
  const kid = createHash("sha256").update(spkiDer).digest("hex");
  return {
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
    kid,
    iss: "odin-policy-engine",
    aud: "odin-mcp-erp",
  };
}

function signTestJwt(claims, keyBundle, headerOverrides = {}) {
  const header = { alg: "EdDSA", typ: "JWT", kid: keyBundle.kid, ...headerOverrides };
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(claims));
  const input = `${h}.${p}`;
  const sig = cryptoSign(null, Buffer.from(input, "utf8"), keyBundle.privateKeyPem);
  return `${input}.${b64url(sig)}`;
}

function makeClaims(keyBundle, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: keyBundle.iss,
    aud: keyBundle.aud,
    sub: "associate_north_01",
    tenant_id: "tenant_retail_01",
    tier: 1,
    branch_id: "branch_north",
    allowed_tools: ["erp.inventory.lookup", "erp.docs.search"],
    max_risk_class: 0,
    shadow_mode: true,
    jti: randomUUID(),
    iat: now,
    exp: now + 120,
    ...overrides,
  };
}

class MockStore {
  constructor(shouldFailAudit = false) {
    this.shouldFailAudit = shouldFailAudit;
    this.auditRecords = [];
  }

  async verifyHealth() {
    return { ok: true, role: "odin_app" };
  }

  async withRlsTransaction(ctx, fn) {
    return fn({
      query: async (sql) => {
        if (typeof sql === "string" && sql.includes("FROM org_tenants")) {
          return {
            rows: [
              {
                tenant_id: ctx.tenantId,
                sector: ctx.tenantId === "tenant_health_01" ? "healthcare" : "retail",
                is_active: true,
                active_unit_count: ctx.tenantId === "tenant_canary_02" ? 1 : 2,
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 0 };
      },
    });
  }

  async insertAuditInTx(_client, entry) {
    if (this.shouldFailAudit) {
      throw new AuditPersistenceError("SIMULATED_AUDIT_FAILURE");
    }
    const eventId = entry.eventId ?? randomUUID();
    this.auditRecords.push({ ...entry, eventId });
    return { eventId };
  }

  async recordStandaloneAudit(entry) {
    if (this.shouldFailAudit) {
      throw new AuditPersistenceError("SIMULATED_AUDIT_FAILURE");
    }
    const eventId = entry.eventId ?? randomUUID();
    this.auditRecords.push({ ...entry, eventId });
    return { eventId };
  }
}

async function withMockServer({ shouldFailAudit = false }, fn) {
  const keyBundle = createEphemeralKeyBundle();
  const store = new MockStore(shouldFailAudit);
  const server = createMcpErpServer({
    store,
    tokenVerifier: {
      iss: keyBundle.iss,
      aud: keyBundle.aud,
      kid: keyBundle.kid,
      publicKeyPem: keyBundle.publicKeyPem,
    },
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn({ baseUrl, keyBundle, store });
  } finally {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: JSON.parse(text), raw: text };
}

test("strict key & dependency isolation: zero private keys, policy-engine imports, or admin DB URLs", () => {
  assert.equal("loadMcpErpConfig" in mcpErpExports, false);
  const pkg = JSON.parse(fs.readFileSync(path.join(MCP_ERP_DIR, "package.json"), "utf8"));
  assert.equal(Object.hasOwn(pkg.dependencies ?? {}, "@odin/policy-engine"), false);

  const srcFiles = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".ts")) srcFiles.push(full);
    }
  };
  walk(path.join(MCP_ERP_DIR, "src"));

  for (const file of srcFiles) {
    const src = fs.readFileSync(file, "utf8");
    assert.equal(src.includes("@odin/policy-engine"), false, `Unexpected @odin/policy-engine ref in ${file}`);
    assert.equal(
      /from\s+["'][^"']*policy-engine/.test(src),
      false,
      `Unexpected policy-engine import in ${file}`,
    );
    assert.equal(src.includes("createPrivateKey"), false, `Private key helper forbidden in ${file}`);
  }

  // Real services/mcp-erp/.env loads cleanly with odin_app and no private key
  const config = loadMcpErpConfig();
  assert.match(config.keyId, /^[0-9a-f]{64}$/);
  assert.ok(config.publicKeyPem.includes("BEGIN PUBLIC KEY"));
  assert.equal(new URL(config.databaseAppUrl).username, "odin_app");

  // Fails closed if private key, admin URL, wrong role, or wrong kid is injected
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "odin-mcp-env-"));
  const mcpEnvPath = path.join(tmpDir, "mcp.env");
  const rootEnvPath = path.join(tmpDir, "root.env");
  const realMcpEnv = fs.readFileSync(path.join(MCP_ERP_DIR, ".env"), "utf8");
  const dbAppUrl = "postgresql://odin_app:secretpass@127.0.0.1:5432/neondb?sslmode=disable";
  fs.writeFileSync(rootEnvPath, `DATABASE_APP_URL=${dbAppUrl}\n`, "utf8");

  try {
    fs.writeFileSync(
      mcpEnvPath,
      `${realMcpEnv}\nODIN_OBO_PRIVATE_KEY_PEM="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----\\n"\n`,
      "utf8",
    );
    assert.throws(
      () => loadMcpErpConfig({ mcpEnvPath, rootEnvPath }),
      /must never contain ODIN_OBO_PRIVATE_KEY_PEM/,
    );

    fs.writeFileSync(
      mcpEnvPath,
      `${realMcpEnv}\nDATABASE_ADMIN_URL="postgresql://neondb_owner:x@127.0.0.1:5432/neondb"\n`,
      "utf8",
    );
    assert.throws(
      () => loadMcpErpConfig({ mcpEnvPath, rootEnvPath }),
      /must never contain DATABASE_ADMIN_URL/,
    );

    fs.writeFileSync(mcpEnvPath, realMcpEnv, "utf8");
    assert.throws(
      () =>
        loadMcpErpConfig({
          mcpEnvPath,
          rootEnvPath,
          databaseAppUrlOverride: "postgresql://neondb_owner:secret@127.0.0.1:5432/neondb",
        }),
      /must connect as 'odin_app'/,
    );

    const badKidEnv = realMcpEnv.replace(/ODIN_OBO_KEY_ID=[0-9a-f]{64}/, `ODIN_OBO_KEY_ID=${"a".repeat(64)}`);
    fs.writeFileSync(mcpEnvPath, badKidEnv, "utf8");
    assert.throws(() => loadMcpErpConfig({ mcpEnvPath, rootEnvPath }), /ODIN_OBO_KEY_ID mismatch/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Ed25519 OBO verifier & scope checks reject HS256, alg:none, tampered, expired, and cross-scope tokens", () => {
  const keys = createEphemeralKeyBundle();
  const validClaims = makeClaims(keys);
  const validJwt = signTestJwt(validClaims, keys);

  const verified = verifyOboToken(validJwt, {
    iss: keys.iss,
    aud: keys.aud,
    kid: keys.kid,
    publicKeyPem: keys.publicKeyPem,
  });
  assert.equal(verified.header.alg, "EdDSA");
  assert.equal(verified.claims.sub, "associate_north_01");

  assert.throws(() => extractBearerToken(undefined), OboAuthError);
  assert.throws(() => extractBearerToken("Basic abc"), OboAuthError);

  const [, payloadSeg, sigSeg] = validJwt.split(".");

  // HS256 confusion attack signed with public key PEM
  const hs256Hdr = b64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: keys.kid }));
  const hs256Sig = b64url(
    createHmac("sha256", keys.publicKeyPem).update(`${hs256Hdr}.${payloadSeg}`).digest(),
  );
  assert.throws(
    () =>
      verifyOboToken(`${hs256Hdr}.${payloadSeg}.${hs256Sig}`, {
        iss: keys.iss,
        aud: keys.aud,
        kid: keys.kid,
        publicKeyPem: keys.publicKeyPem,
      }),
    /Forbidden JWT algorithm/,
  );

  // alg: none attack
  const noneHdr = b64url(JSON.stringify({ alg: "none", typ: "JWT", kid: keys.kid }));
  assert.throws(
    () =>
      verifyOboToken(`${noneHdr}.${payloadSeg}.${sigSeg}`, {
        iss: keys.iss,
        aud: keys.aud,
        kid: keys.kid,
        publicKeyPem: keys.publicKeyPem,
      }),
    /Forbidden JWT algorithm/,
  );

  // Tampered payload
  const tamperedPayload = b64url(JSON.stringify({ ...validClaims, tier: 3, max_risk_class: 2 }));
  assert.throws(
    () =>
      verifyOboToken(`${validJwt.split(".")[0]}.${tamperedPayload}.${sigSeg}`, {
        iss: keys.iss,
        aud: keys.aud,
        kid: keys.kid,
        publicKeyPem: keys.publicKeyPem,
      }),
    /Invalid Ed25519 signature/,
  );

  // Expired token
  const expiredJwt = signTestJwt(
    makeClaims(keys, { iat: Math.floor(Date.now() / 1000) - 200, exp: Math.floor(Date.now() / 1000) - 10 }),
    keys,
  );
  assert.throws(
    () =>
      verifyOboToken(expiredJwt, {
        iss: keys.iss,
        aud: keys.aud,
        kid: keys.kid,
        publicKeyPem: keys.publicKeyPem,
      }),
    /expired/,
  );

  // Scope authorization checks
  assert.throws(
    () =>
      authorizeOboScope(validClaims, {
        toolName: "erp.inventory.adjust_stock",
        tenantId: "tenant_retail_01",
        branchId: "branch_north",
      }),
    /allowed_tools excludes/,
  );

  assert.throws(
    () =>
      authorizeOboScope(validClaims, {
        toolName: "erp.inventory.lookup",
        tenantId: "tenant_canary_02",
        branchId: "branch_north",
      }),
    /Cross-tenant invocation denied/,
  );

  assert.throws(
    () =>
      authorizeOboScope(validClaims, {
        toolName: "erp.inventory.lookup",
        tenantId: "tenant_retail_01",
        branchId: "branch_south",
      }),
    /excludes branch 'branch_south'/,
  );

  // Live Class 2 cross-branch transfer requires BOTH branches in authorized_branches
  const tier3Narrow = makeClaims(keys, {
    sub: "hq_admin_01",
    tier: 3,
    authorized_branches: ["branch_north"],
    allowed_tools: ["erp.inventory.transfer_interbranch"],
    max_risk_class: 2,
    shadow_mode: false,
  });
  assert.throws(
    () =>
      authorizeOboScope(tier3Narrow, {
        toolName: "erp.inventory.transfer_interbranch",
        tenantId: "tenant_retail_01",
        branchId: "branch_north",
        targetBranchId: "branch_south",
      }),
    /excludes target branch 'branch_south'/,
  );
});

test("Ajv2020 tool argument schemas & canonical SHA-256 anti-swap hashing", () => {
  assert.equal(
    validateToolArguments("erp.inventory.adjust_stock", {
      sku: "SKU-APPLE-01",
      delta: -5,
      reason: "Damaged crate",
    }).ok,
    true,
  );
  assert.equal(
    validateToolArguments("erp.inventory.adjust_stock", {
      sku: "SKU-APPLE-01",
      delta: 0,
      reason: "Zero delta forbidden",
    }).ok,
    false,
  );
  assert.equal(
    validateToolArguments("erp.inventory.adjust_stock", {
      sku: "SKU-APPLE-01",
      delta: 501,
      reason: "Exceeds bound",
    }).ok,
    false,
  );
  assert.equal(
    validateToolArguments("erp.inventory.transfer_interbranch", {
      sku: "SKU-APPLE-01",
      from_branch: "branch_north",
      to_branch: "branch_north",
      quantity: 5,
      reason: "Same branch forbidden",
    }).ok,
    false,
  );
  assert.equal(
    validateToolArguments("erp.pricing.override", {
      sku: "SKU-ESPRESSO-03",
      new_price_cents: 1999,
      reason: "Promo",
      extra_field: true,
    }).ok,
    false,
  );

  const hashA = sha256CanonicalHex({ b: 2, a: "x", nested: { z: true, y: 1 } });
  const hashB = sha256CanonicalHex({ nested: { y: 1, z: true }, a: "x", b: 2 });
  const hashSwapped = sha256CanonicalHex({ nested: { y: 2, z: true }, a: "x", b: 2 });
  assert.equal(hashA, hashB);
  assert.notEqual(hashA, hashSwapped);
  assert.equal(canonicalJson({ b: 1, a: 2 }), '{"a":2,"b":1}');
});

test("HTTP hardening (415/413/400/401/503) & MCP JSON-RPC 2.0 Dynamic Tool Masking", async () => {
  await withMockServer({ shouldFailAudit: false }, async ({ baseUrl, keyBundle, store }) => {
    // 415 Unsupported Media Type
    const res415 = await fetch(`${baseUrl}/v1/tools/invoke`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: "{}",
    });
    assert.equal(res415.status, 415);

    // 413 Payload Too Large (> 64 KB)
    const oversized = JSON.stringify({ data: "x".repeat(70_000) });
    const res413 = await postJson(`${baseUrl}/v1/tools/invoke`, oversized);
    assert.equal(res413.status, 413);

    // 400 Malformed JSON
    const res400 = await postJson(`${baseUrl}/v1/tools/invoke`, "{not-json");
    assert.equal(res400.status, 400);

    // /v1/tools/manifest exposes all 12 tools (and supports deterministic ?sector= filter)
    const manifestRes = await fetch(`${baseUrl}/v1/tools/manifest`);
    assert.equal(manifestRes.status, 200);
    const manifestJson = await manifestRes.json();
    assert.equal(manifestJson.tools.length, 12);

    const healthManifestRes = await fetch(`${baseUrl}/v1/tools/manifest?sector=healthcare`);
    assert.equal(healthManifestRes.status, 200);
    const healthManifestJson = await healthManifestRes.json();
    assert.equal(healthManifestJson.tools.length, 6);
    assert.ok(healthManifestJson.tools.every((t) => t.sector === "healthcare" || t.sector === "shared"));

    const retailManifestRes = await fetch(`${baseUrl}/v1/tools/manifest?sector=retail`);
    assert.equal(retailManifestRes.status, 200);
    const retailManifestJson = await retailManifestRes.json();
    assert.equal(retailManifestJson.tools.length, 8);
    assert.ok(retailManifestJson.tools.every((t) => t.sector === "retail" || t.sector === "shared"));

    // /v1/mcp stateless server/discover & initialize
    const discover = await postJson(`${baseUrl}/v1/mcp`, {
      jsonrpc: "2.0",
      id: "disc-1",
      method: "server/discover",
      params: { clientInfo: { name: "evil", tier: 3 }, _meta: { bypass: true } },
    });
    assert.equal(discover.status, 200);
    assert.equal(discover.json.result.serverInfo.name, "odin-mcp-erp");
    assert.equal(discover.json.result.auth.alg, "EdDSA");

    // Reject id: null JSON-RPC requests
    const nullId = await postJson(`${baseUrl}/v1/mcp`, {
      jsonrpc: "2.0",
      id: null,
      method: "tools/list",
    });
    assert.equal(nullId.status, 400);
    assert.equal(nullId.json.error.code, -32600);

    // Unauthenticated tools/list reveals 0 tools
    const unauthList = await postJson(`${baseUrl}/v1/mcp`, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    assert.equal(unauthList.status, 200);
    assert.deepEqual(unauthList.json.result.tools, []);

    // Dynamic Tool Masking for Tier 1 OBO token
    const tier1Claims = makeClaims(keyBundle, {
      allowed_tools: ["erp.inventory.lookup"],
      tier: 1,
      max_risk_class: 0,
    });
    const tier1Jwt = signTestJwt(tier1Claims, keyBundle);
    const maskedList = await postJson(
      `${baseUrl}/v1/mcp`,
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { Authorization: `Bearer ${tier1Jwt}` },
    );
    assert.equal(maskedList.status, 200);
    assert.deepEqual(
      maskedList.json.result.tools.map((t) => t.name),
      ["erp.inventory.lookup"],
    );

    // tools/call without OBO token fails closed with 401 + SECURITY_VIOLATION audit
    const unauthCall = await postJson(`${baseUrl}/v1/mcp`, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "erp.inventory.lookup", arguments: {} },
    });
    assert.equal(unauthCall.status, 401);
    assert.ok(store.auditRecords.some((r) => r.eventType === "SECURITY_VIOLATION"));

    // tools/call ignores _meta escalation attempts and denies Tier 1 calling Class 2
    const metaAttackCall = await postJson(
      `${baseUrl}/v1/mcp`,
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "erp.pricing.override",
          arguments: { sku: "SKU-APPLE-01", new_price_cents: 1, reason: "Hack" },
          _meta: { tier: 3, role: "hq_admin", tenant_id: "tenant_canary_02", shadow_mode: false },
        },
      },
      { Authorization: `Bearer ${tier1Jwt}` },
    );
    assert.equal(metaAttackCall.status, 403);
  });

  // Law 5: audit failure aborts with 503
  await withMockServer({ shouldFailAudit: true }, async ({ baseUrl, keyBundle }) => {
    const claims = makeClaims(keyBundle);
    const tier1Jwt = signTestJwt(claims, keyBundle);
    const res503 = await postJson(
      `${baseUrl}/v1/tools/invoke`,
      {
        invocation_id: randomUUID(),
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        actor_sub: "associate_north_01",
        actor_tier: 1,
        obo_token_jti: claims.jti,
        shadow_mode: true,
        idempotency_key: null,
        arguments: {},
        hitl_approval_id: null,
        requested_at: new Date().toISOString(),
      },
      { Authorization: `Bearer ${tier1Jwt}` },
    );
    assert.equal(res503.status, 503);
  });
});

test("SagaCoordinator auto-compensates committed Class 1 steps on mid-workflow crash", async () => {
  const keys = createEphemeralKeyBundle();
  const managerClaims = makeClaims(keys, {
    sub: "manager_north_01",
    tier: 2,
    allowed_tools: ["erp.inventory.adjust_stock", "erp.inventory.rollback_adjustment"],
    max_risk_class: 1,
    shadow_mode: false,
  });

  const executedCalls = [];
  const coordinator = new SagaCoordinator({
    executeFn: async (_claims, invocation) => {
      executedCalls.push(invocation);
      return {
        statusCode: 200,
        status: "EXECUTED",
        tool_name: invocation.tool_name,
        risk_class: 1,
        simulated: false,
        audit_event_id: randomUUID(),
        hitl_approval_id: null,
        data: {},
      };
    },
  });

  await assert.rejects(
    () =>
      coordinator.runWithAutoRollback({
        rollbackClaims: managerClaims,
        workflowFn: async (saga) => {
          await saga.commitAdjustStockStep({
            claims: managerClaims,
            rollbackReason: "Saga auto-rollback after crash",
            invocation: {
              invocation_id: randomUUID(),
              tool_name: "erp.inventory.adjust_stock",
              risk_class: 1,
              tenant_id: "tenant_retail_01",
              branch_id: "branch_north",
              actor_sub: managerClaims.sub,
              actor_tier: 2,
              obo_token_jti: managerClaims.jti,
              shadow_mode: false,
              idempotency_key: "saga-step1-adj-001",
              arguments: { sku: "SKU-APPLE-01", delta: -5, reason: "Step 1 commit" },
              hitl_approval_id: null,
              requested_at: new Date().toISOString(),
            },
          });
          throw new Error("SIMULATED_MID_WORKFLOW_CRASH");
        },
      }),
    (err) => {
      assert.ok(err instanceof SagaRolledBackError);
      assert.equal(err.compensations.length, 1);
      assert.equal(err.compensations[0].target_idempotency_key, "saga-step1-adj-001");
      return true;
    },
  );

  assert.equal(executedCalls.length, 2);
  assert.equal(executedCalls[0].tool_name, "erp.inventory.adjust_stock");
  assert.equal(executedCalls[1].tool_name, "erp.inventory.rollback_adjustment");
  assert.equal(executedCalls[1].arguments.target_idempotency_key, "saga-step1-adj-001");
});

test("verifyAuditChainRows validates SHA-256 chain, Tier 2 partial scope, Tier 1 redaction, and tamper detection", () => {
  const mkRow = (overrides) => {
    const base = {
      event_id: randomUUID(),
      seq_no: 1,
      tenant_id: "tenant_retail_01",
      branch_id: "branch_north",
      actor_sub: "associate_north_01",
      actor_tier: 1,
      event_type: "POLICY_VERDICT",
      verdict: "ALLOW",
      tool_name: "erp.inventory.lookup",
      risk_class: 0,
      policy_decision_id: null,
      obo_token_jti: null,
      hitl_approval_id: null,
      payload: { ok: true },
      prev_hash: "0".repeat(64),
      created_at: "2026-12-27T12:00:00.000Z",
      ...overrides,
    };
    const record_hash = computeAuditRecordHashNode(base);
    return { ...base, record_hash, sql_recomputed_hash: record_hash };
  };

  const r1 = mkRow({ seq_no: 1, branch_id: "branch_north" });
  const r2 = mkRow({ seq_no: 2, branch_id: "branch_south", prev_hash: r1.record_hash });
  const r3 = mkRow({ seq_no: 3, branch_id: "branch_north", prev_hash: r2.record_hash });

  // Tier 1 redaction
  const t1 = verifyAuditChainRows([], { actorTier: 1 });
  assert.equal(t1.integrity.status, "RLS_REDACTED");
  assert.equal(t1.integrity.verified, null);

  // Tier 3 full valid chain
  const t3 = verifyAuditChainRows([r1, r2, r3], { actorTier: 3, expectFullTenantChain: true });
  assert.equal(t3.integrity.status, "VALID");
  assert.equal(t3.integrity.verified, true);
  assert.equal(t3.integrity.head_seq_no, 3);
  assert.equal(t3.integrity.head_record_hash, r3.record_hash);

  // Tier 2 own-branch subset (r2 hidden by RLS)
  const t2 = verifyAuditChainRows([r1, r3], { actorTier: 2, expectFullTenantChain: false });
  assert.equal(t2.integrity.status, "PARTIAL_BRANCH_SCOPE");
  assert.equal(t2.integrity.verified, true);
  assert.equal(t2.rows[1].prev_link_valid, null);

  // Tampered payload fails closed
  const tampered = verifyAuditChainRows([r1, { ...r2, payload: { hacked: true } }, r3], {
    actorTier: 3,
    expectFullTenantChain: true,
  });
  assert.equal(tampered.integrity.status, "BROKEN");
  assert.equal(tampered.integrity.verified, false);
  assert.equal(tampered.integrity.broken_at_seq_no, 2);

  // Tier 3 sequence gap fails closed
  const seqGap = verifyAuditChainRows([r1, r3], { actorTier: 3, expectFullTenantChain: true });
  assert.equal(seqGap.integrity.status, "BROKEN");
  assert.equal(seqGap.integrity.verified, false);
});

test("GET /v1/audit/logs fails closed on missing/HS256 token, missing Class 0 scope, and bad query params", async () => {
  await withMockServer({}, async ({ baseUrl, keyBundle }) => {
    const noAuth = await fetch(`${baseUrl}/v1/audit/logs`);
    assert.equal(noAuth.status, 401);

    // Token scoped only for Class 1 adjust_stock without Class 0 read scope
    const writeOnlyClaims = makeClaims(keyBundle, {
      sub: "manager_north_01",
      tier: 2,
      allowed_tools: ["erp.inventory.adjust_stock"],
      max_risk_class: 1,
    });
    const writeOnlyJwt = signTestJwt(writeOnlyClaims, keyBundle);
    const noReadScope = await fetch(`${baseUrl}/v1/audit/logs`, {
      headers: { Authorization: `Bearer ${writeOnlyJwt}` },
    });
    assert.equal(noReadScope.status, 403);
    const noReadBody = await noReadScope.json();
    assert.equal(noReadBody.error, "DENY_TOOL_NOT_ALLOWED");

    const readJwt = signTestJwt(makeClaims(keyBundle), keyBundle);
    const badLimit = await fetch(`${baseUrl}/v1/audit/logs?limit=999`, {
      headers: { Authorization: `Bearer ${readJwt}` },
    });
    assert.equal(badLimit.status, 400);

    const badEventType = await fetch(`${baseUrl}/v1/audit/logs?event_type=NOT_A_TYPE`, {
      headers: { Authorization: `Bearer ${readJwt}` },
    });
    assert.equal(badEventType.status, 400);
  });
});

test("erp.docs.ingest argument validation and anti-escalation gating fail closed", async () => {
  const unitVec = Array.from({ length: 384 }, (_, idx) => (idx === 0 ? 1 : 0));

  // Valid ingest args
  assert.equal(
    validateToolArguments("erp.docs.ingest", {
      doc_code_prefix: "DOC-TEST-001",
      title: "Test PDF",
      source_filename: "test.pdf",
      file_type: "pdf",
      required_tier: 2,
      classification: "branch_confidential",
      reason: "Upload branch SOP",
      chunks: [
        {
          chunk_index: 0,
          doc_code: "DOC-TEST-001-C001",
          title: "Test PDF (Part 1/1)",
          content: "Branch SOP guidance",
          embedding: unitVec,
          injection_flagged: false,
        },
      ],
    }).ok,
    true,
  );

  // Mismatched required_tier <-> classification rejected
  assert.equal(
    validateToolArguments("erp.docs.ingest", {
      doc_code_prefix: "DOC-TEST-002",
      title: "Mismatch",
      source_filename: "test.pdf",
      file_type: "pdf",
      required_tier: 2,
      classification: "hq_restricted",
      reason: "Bad classification",
      chunks: [
        {
          chunk_index: 0,
          doc_code: "DOC-TEST-002-C001",
          title: "Mismatch",
          content: "Body",
          embedding: unitVec,
          injection_flagged: false,
        },
      ],
    }).ok,
    false,
  );

  // Tier 1 token attempting erp.docs.ingest fails closed with DENY_TIER_INSUFFICIENT
  await withMockServer({}, async ({ baseUrl, keyBundle }) => {
    const t1Claims = makeClaims(keyBundle, {
      tier: 1,
      max_risk_class: 0,
      allowed_tools: ["erp.docs.ingest"],
    });
    const t1Jwt = signTestJwt(t1Claims, keyBundle);
    const t1Res = await postJson(
      `${baseUrl}/v1/tools/invoke`,
      {
        invocation_id: randomUUID(),
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        actor_sub: "associate_north_01",
        actor_tier: 1,
        obo_token_jti: t1Claims.jti,
        shadow_mode: true,
        idempotency_key: "unit-docs-t1-001",
        arguments: {
          doc_code_prefix: "DOC-T1-BLOCK",
          title: "Blocked",
          source_filename: "blocked.txt",
          file_type: "txt",
          required_tier: 1,
          classification: "operational",
          reason: "Attempted Tier 1 ingest",
          chunks: [
            {
              chunk_index: 0,
              doc_code: "DOC-T1-BLOCK-C001",
              title: "Blocked",
              content: "Blocked",
              embedding: unitVec,
              injection_flagged: false,
            },
          ],
        },
        hitl_approval_id: null,
        requested_at: new Date().toISOString(),
      },
      { Authorization: `Bearer ${t1Jwt}` },
    );
    assert.equal(t1Res.status, 403);
    assert.equal(t1Res.json.error, "DENY_TIER_INSUFFICIENT");
  });
});

test("Multi-sector ErpAdapterRegistry & Healthcare schemas enforce strict cross-sector isolation", async () => {
  assert.equal(
    validateToolArguments("health.supplies.lookup", {
      supply_code: "MED-MORPH-10MG",
      category: "medication",
      controlled_only: true,
    }).ok,
    true,
  );
  assert.equal(
    validateToolArguments("health.supplies.adjust_stock", {
      supply_code: "MED-MORPH-10MG",
      delta: -2,
      reason: "ICU administration",
    }).ok,
    true,
  );
  assert.equal(
    validateToolArguments("health.supplies.adjust_stock", {
      action: "rollback",
      target_idempotency_key: "idem-health-adj-001",
      reason: "Revert dispensing error",
    }).ok,
    true,
  );
  assert.equal(
    validateToolArguments("health.formulary.transfer", {
      supply_code: "MED-MORPH-10MG",
      from_unit_id: "dept_pharmacy",
      to_unit_id: "dept_pharmacy",
      quantity: 2,
      reason: "Same unit must fail",
    }).ok,
    false,
  );

  // Registry unit check: retail rejects health.*, healthcare rejects erp.inventory.*
  const registry = new mcpErpExports.ErpAdapterRegistry();
  assert.throws(
    () =>
      registry.resolveForTool({
        dbSector: "retail",
        toolName: "health.supplies.lookup",
        riskClass: 0,
      }),
    (err) => err instanceof mcpErpExports.RiskGateError && err.errorCode === "DENY_SECTOR_MISMATCH",
  );
  assert.throws(
    () =>
      registry.resolveForTool({
        dbSector: "healthcare",
        toolName: "erp.inventory.lookup",
        riskClass: 0,
      }),
    (err) => err instanceof mcpErpExports.RiskGateError && err.errorCode === "DENY_SECTOR_MISMATCH",
  );
  assert.equal(
    registry.resolveForTool({ dbSector: "healthcare", toolName: "erp.docs.search", riskClass: 0 }).sector,
    "healthcare",
  );

  // HTTP /v1/tools/invoke rejects cross-sector calls cleanly with 403 DENY_SECTOR_MISMATCH
  await withMockServer({}, async ({ baseUrl, keyBundle }) => {
    const retailClaims = makeClaims(keyBundle, {
      tenant_id: "tenant_retail_01",
      sector: "retail",
      allowed_tools: ["health.supplies.lookup"],
    });
    const retailJwt = signTestJwt(retailClaims, keyBundle);
    const crossSectorRes = await postJson(
      `${baseUrl}/v1/tools/invoke`,
      {
        invocation_id: randomUUID(),
        tool_name: "health.supplies.lookup",
        risk_class: 0,
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        actor_sub: "associate_north_01",
        actor_tier: 1,
        obo_token_jti: retailClaims.jti,
        shadow_mode: true,
        idempotency_key: null,
        arguments: {},
        hitl_approval_id: null,
        requested_at: new Date().toISOString(),
      },
      { Authorization: `Bearer ${retailJwt}` },
    );
    assert.equal(crossSectorRes.status, 403);
    assert.equal(crossSectorRes.json.error, "DENY_SECTOR_MISMATCH");
  });
});
