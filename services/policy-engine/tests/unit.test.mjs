import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as policyEngineExports from "../dist/index.js";
import { loadPolicyEngineBundle } from "../dist/config/env.js";
import {
  OboTokenIssuer,
  TenantPolicyStore,
  createPolicyEngineServer,
  evaluateHitlApprover,
  evaluatePolicyRequest,
  verifyOboToken,
} from "../dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const POLICY_ENGINE_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(POLICY_ENGINE_DIR, "..", "..");
const PYTHON_EXE = path.join(REPO_ROOT, "services", "agent-core", ".venv", "Scripts", "python.exe");

class MemoryAuditWriter {
  constructor(shouldFail = false) {
    this.shouldFail = shouldFail;
    this.records = [];
  }

  async verifyHealth() {
    return { ok: true, role: "odin_app" };
  }

  async record(entry) {
    if (this.shouldFail) {
      throw new Error("SIMULATED_AUDIT_FAILURE");
    }
    const eventId = entry.eventId ?? randomUUID();
    this.records.push({ ...entry, eventId });
    return { eventId };
  }

  async close() {}
}

function b64url(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function createTestIssuer() {
  const bundle = loadPolicyEngineBundle();
  return {
    issuer: new OboTokenIssuer(bundle),
    meta: new OboTokenIssuer(bundle).getPublicKeyMetadata(),
    config: bundle.config,
  };
}

async function withTestServer({ shouldFailAudit = false, shadowDefault = true }, fn) {
  const { issuer } = createTestIssuer();
  const tenantStore = new TenantPolicyStore(shadowDefault);
  const auditWriter = new MemoryAuditWriter(shouldFailAudit);
  const server = createPolicyEngineServer({
    tenantStore,
    tokenIssuer: issuer,
    auditWriter,
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    return await fn({ baseUrl, tenantStore, auditWriter, issuer });
  } finally {
    await new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, json: JSON.parse(text), raw: text };
}

test("public package exports never leak private key loader or key material", () => {
  assert.equal("loadPolicyEngineBundle" in policyEngineExports, false);
  const { issuer, meta } = createTestIssuer();
  assert.equal(Object.keys(issuer).includes("privateKey"), false);
  assert.equal(JSON.stringify(issuer).includes("PRIVATE KEY"), false);
  assert.equal(JSON.stringify(meta).includes("PRIVATE KEY"), false);
  assert.match(meta.kid, /^[0-9a-f]{64}$/);
  assert.ok(meta.public_key_pem.includes("BEGIN PUBLIC KEY"));
});

test("ODIN_SHADOW_MODE_DEFAULT fails closed to true unless explicitly 'false'", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "odin-env-test-"));
  const policyEnvPath = path.join(tmpDir, "policy.env");
  const rootEnvPath = path.join(tmpDir, "root.env");
  fs.copyFileSync(path.join(POLICY_ENGINE_DIR, ".env"), policyEnvPath);

  try {
    const dbUrl = "postgresql://odin_app:testpass@127.0.0.1:5432/neondb?sslmode=disable";
    for (const val of [undefined, "", "true", "FALSE", "0", "no"]) {
      const lines = [`DATABASE_APP_URL=${dbUrl}`];
      if (val !== undefined) {
        lines.push(`ODIN_SHADOW_MODE_DEFAULT=${val}`);
      }
      fs.writeFileSync(rootEnvPath, `${lines.join("\n")}\n`, "utf8");
      const saved = process.env.ODIN_SHADOW_MODE_DEFAULT;
      delete process.env.ODIN_SHADOW_MODE_DEFAULT;
      try {
        const bundle = loadPolicyEngineBundle({ policyEnvPath, rootEnvPath });
        assert.equal(bundle.config.shadowModeDefault, true, `Expected shadow=true for '${String(val)}'`);
      } finally {
        if (saved !== undefined) process.env.ODIN_SHADOW_MODE_DEFAULT = saved;
      }
    }

    fs.writeFileSync(
      rootEnvPath,
      `DATABASE_APP_URL=${dbUrl}\nODIN_SHADOW_MODE_DEFAULT=false\n`,
      "utf8",
    );
    const saved = process.env.ODIN_SHADOW_MODE_DEFAULT;
    delete process.env.ODIN_SHADOW_MODE_DEFAULT;
    try {
      const bundle = loadPolicyEngineBundle({ policyEnvPath, rootEnvPath });
      assert.equal(bundle.config.shadowModeDefault, false);
    } finally {
      if (saved !== undefined) process.env.ODIN_SHADOW_MODE_DEFAULT = saved;
    }

    // Mismatched key ID must fail closed
    const badPolicyEnv = fs
      .readFileSync(policyEnvPath, "utf8")
      .replace(/ODIN_OBO_KEY_ID=[0-9a-f]{64}/, `ODIN_OBO_KEY_ID=${"f".repeat(64)}`);
    fs.writeFileSync(policyEnvPath, badPolicyEnv, "utf8");
    assert.throws(
      () => loadPolicyEngineBundle({ policyEnvPath, rootEnvPath }),
      /ODIN_OBO_KEY_ID mismatch/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Tier 1, Tier 2, and Tier 3 deterministic policy matrix + Class 2 token cap", () => {
  const store = new TenantPolicyStore(true);

  // Tier 1 ALLOW Class 0 operational tools in own branch
  for (const tool of ["erp.inventory.lookup", "erp.docs.search"]) {
    const res = evaluatePolicyRequest(
      {
        principal: {
          sub: "associate_north_01",
          tenant_id: "tenant_retail_01",
          tier: 1,
          branch_id: "branch_north",
        },
        requested_action: {
          tool_name: tool,
          risk_class: 0,
          target_tenant_id: "tenant_retail_01",
          target_branch_id: "branch_north",
          shadow_mode: false,
        },
      },
      store,
    );
    assert.equal(res.decision.verdict, "ALLOW");
    assert.equal(res.decision.reason_code, "ALLOWED");
    assert.equal(res.tokenMaxRiskClass, 0);
    assert.equal(res.decision.hitl_required, false);
    // Shadow mode forced even when caller requests shadow_mode=false
    assert.equal(res.decision.effective_scope?.shadow_mode, true);
  }

  // Tier 1 DENY confidential Class 0 (min_tier=2)
  const t1Sales = evaluatePolicyRequest(
    {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t1Sales.decision.verdict, "DENY");
  assert.equal(t1Sales.decision.reason_code, "DENY_TIER_INSUFFICIENT");
  assert.equal(t1Sales.decision.obo_token_jti, null);

  // Tier 1 DENY Class 1 & Class 2
  for (const [tool, rc] of [
    ["erp.inventory.adjust_stock", 1],
    ["erp.pricing.override", 2],
  ]) {
    const res = evaluatePolicyRequest(
      {
        principal: {
          sub: "associate_north_01",
          tenant_id: "tenant_retail_01",
          tier: 1,
          branch_id: "branch_north",
        },
        requested_action: {
          tool_name: tool,
          risk_class: rc,
          target_tenant_id: "tenant_retail_01",
          target_branch_id: "branch_north",
          shadow_mode: true,
        },
      },
      store,
    );
    assert.equal(res.decision.verdict, "DENY");
    assert.equal(res.decision.reason_code, "DENY_RISK_CLASS_EXCEEDED");
    assert.equal(res.decision.obo_token_jti, null);
  }

  // Tier 2 ALLOW Class 1 in own branch, DENY cross-branch
  const t2Adjust = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    },
    store,
  );
  assert.equal(t2Adjust.decision.verdict, "ALLOW");
  assert.equal(t2Adjust.tokenMaxRiskClass, 1);
  assert.equal(t2Adjust.decision.effective_scope?.shadow_mode, true);

  const t2CrossBranch = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t2CrossBranch.decision.verdict, "DENY");
  assert.equal(t2CrossBranch.decision.reason_code, "DENY_CROSS_BRANCH");

  // Tier 2 Class 2 submission (pricing & interbranch transfer) -> ALLOWED_PENDING_HITL & token capped at Class 1!
  const t2Transfer = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: false,
      },
    },
    store,
  );
  assert.equal(t2Transfer.decision.verdict, "ALLOW");
  assert.equal(t2Transfer.decision.reason_code, "ALLOWED_PENDING_HITL");
  assert.equal(t2Transfer.decision.hitl_required, true);
  assert.equal(t2Transfer.tokenMaxRiskClass, 1);
  assert.equal(t2Transfer.decision.effective_scope?.max_risk_class, 1);
  assert.deepEqual(t2Transfer.decision.effective_scope?.branch_ids, ["branch_north"]);

  // Tier 3 cross-branch Class 0/1 ALLOW, and Class 2 STILL capped at max_risk_class=1 on /evaluate!
  const t3SouthSales = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t3SouthSales.decision.verdict, "ALLOW");
  assert.deepEqual(t3SouthSales.decision.effective_scope?.branch_ids, [
    "branch_north",
    "branch_south",
  ]);

  const t3Class2Evaluate = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t3Class2Evaluate.decision.verdict, "ALLOW");
  assert.equal(t3Class2Evaluate.decision.reason_code, "ALLOWED_PENDING_HITL");
  assert.equal(t3Class2Evaluate.decision.hitl_required, true);
  assert.equal(t3Class2Evaluate.tokenMaxRiskClass, 1);
  assert.equal(t3Class2Evaluate.decision.effective_scope?.max_risk_class, 1);
});

test("Cross-tenant, unknown tool, risk downgrade, and malformed context fail closed", () => {
  const store = new TenantPolicyStore(true);

  const crossTenant = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_canary_02",
        target_branch_id: "branch_east",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(crossTenant.decision.verdict, "DENY");
  assert.equal(crossTenant.decision.reason_code, "DENY_CROSS_TENANT");

  const unknownTool = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.admin.drop_database",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(unknownTool.decision.verdict, "DENY");
  assert.equal(unknownTool.decision.reason_code, "DENY_UNKNOWN_TOOL");

  const downgrade = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.pricing.override",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(downgrade.decision.verdict, "DENY");
  assert.equal(downgrade.decision.reason_code, "DENY_RISK_CLASS_EXCEEDED");

  const missingTier = evaluatePolicyRequest(
    {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: null,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(missingTier.decision.verdict, "DENY");
  assert.equal(missingTier.decision.reason_code, "DENY_MISSING_CONTEXT");

  const extraField = evaluatePolicyRequest(
    {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
        is_superadmin: true,
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(extraField.decision.verdict, "DENY");
  assert.equal(extraField.decision.reason_code, "DENY_INVALID_CONTEXT");
});

test("HITL approver verification enforces Tier 3, tenant, SoD, required status, and expiry", () => {
  const store = new TenantPolicyStore(true);
  const now = new Date("2026-12-27T12:00:00.000Z");

  const validHitlRequest = {
    approval_id: "10000000-0000-4000-8000-000000000001",
    tenant_id: "tenant_retail_01",
    branch_id: "branch_north",
    target_branch_id: "branch_south",
    tool_name: "erp.inventory.transfer_interbranch",
    risk_class: 2,
    status: "PENDING_HITL",
    requested_by_sub: "manager_north_01",
    requested_by_tier: 2,
    expires_at: "2026-12-28T12:00:00.000Z",
  };

  // Valid Tier 3 different-sub approver
  const ok = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: validHitlRequest,
    },
    store,
    now,
  );
  assert.equal(ok.approverVerified, true);
  assert.equal(ok.decision.verdict, "ALLOW");
  assert.equal(ok.tokenMaxRiskClass, 2);

  // Separation of duties: same sub denied
  const sodDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: { ...validHitlRequest, requested_by_sub: "hq_admin_01", requested_by_tier: 3 },
    },
    store,
    now,
  );
  assert.equal(sodDeny.approverVerified, false);
  assert.equal(sodDeny.decision.verdict, "DENY");
  assert.equal(sodDeny.decision.reason_code, "DENY_TOOL_NOT_ALLOWED");

  // Non-Tier-3 denied
  const tier2Deny = evaluateHitlApprover(
    {
      approver: {
        sub: "manager_south_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_south",
      },
      hitl_request: validHitlRequest,
    },
    store,
    now,
  );
  assert.equal(tier2Deny.approverVerified, false);
  assert.equal(tier2Deny.decision.reason_code, "DENY_TIER_INSUFFICIENT");

  // Cross-tenant Tier 3 denied
  const crossTenantDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "canary_hq_01",
        tenant_id: "tenant_canary_02",
        tier: 3,
        branch_id: "branch_east",
      },
      hitl_request: validHitlRequest,
    },
    store,
    now,
  );
  assert.equal(crossTenantDeny.approverVerified, false);
  assert.equal(crossTenantDeny.decision.reason_code, "DENY_CROSS_TENANT");

  // Missing status denied (Refinement #2)
  const { status: _omitStatus, ...noStatusReq } = validHitlRequest;
  const missingStatusDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: noStatusReq,
    },
    store,
    now,
  );
  assert.equal(missingStatusDeny.approverVerified, false);
  assert.equal(missingStatusDeny.decision.reason_code, "DENY_MISSING_CONTEXT");

  // Already-approved status denied (Refinement #2)
  const alreadyApprovedDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: { ...validHitlRequest, status: "APPROVED" },
    },
    store,
    now,
  );
  assert.equal(alreadyApprovedDeny.approverVerified, false);
  assert.equal(alreadyApprovedDeny.decision.reason_code, "DENY_INVALID_CONTEXT");

  // Missing expires_at denied (Refinement #2)
  const { expires_at: _omitExp, ...noExpiryReq } = validHitlRequest;
  const missingExpiryDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: noExpiryReq,
    },
    store,
    now,
  );
  assert.equal(missingExpiryDeny.approverVerified, false);
  assert.equal(missingExpiryDeny.decision.reason_code, "DENY_MISSING_CONTEXT");

  // Expired timestamp denied (Refinement #2)
  const expiredDeny = evaluateHitlApprover(
    {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: { ...validHitlRequest, expires_at: "2026-12-27T11:59:59.000Z" },
    },
    store,
    now,
  );
  assert.equal(expiredDeny.approverVerified, false);
  assert.equal(expiredDeny.decision.reason_code, "DENY_INVALID_CONTEXT");
});

test("Ed25519 issuer rejects DENY minting, rejects HS256/none/tampered, and passes Python PyJWT parity", () => {
  const { issuer, meta, config } = createTestIssuer();
  const store = new TenantPolicyStore(true);

  const denyOutcome = evaluatePolicyRequest(
    {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.sales.summary",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.throws(
    () =>
      issuer.mintFromDecision({
        decision: denyOutcome.decision,
        allowedTools: ["erp.sales.summary"],
        maxRiskClass: 0,
      }),
    /SECURITY_VIOLATION/,
  );

  const allowOutcome = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    },
    store,
  );
  const mintedStaging = issuer.mintFromDecision({
    decision: allowOutcome.decision,
    allowedTools: [allowOutcome.approvedTool],
    maxRiskClass: allowOutcome.tokenMaxRiskClass,
  });
  assert.equal(mintedStaging.claims.max_risk_class, 1);
  assert.equal(mintedStaging.claims.shadow_mode, true);

  const verified = verifyOboToken(mintedStaging.token, meta.public_key_pem, {
    iss: config.issuer,
    aud: config.audience,
    kid: meta.kid,
  });
  assert.equal(verified.header.alg, "EdDSA");
  assert.equal(verified.claims.max_risk_class, 1);

  // Negative JWT attacks
  const [h, p, s] = mintedStaging.token.split(".");
  const hs256Hdr = b64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: meta.kid }));
  const hs256Sig = b64url(
    createHmac("sha256", meta.public_key_pem).update(`${hs256Hdr}.${p}`).digest(),
  );
  assert.throws(
    () =>
      verifyOboToken(`${hs256Hdr}.${p}.${hs256Sig}`, meta.public_key_pem, {
        iss: config.issuer,
        aud: config.audience,
        kid: meta.kid,
      }),
    /forbidden JWT algorithm/,
  );

  const noneHdr = b64url(JSON.stringify({ alg: "none", typ: "JWT", kid: meta.kid }));
  assert.throws(
    () =>
      verifyOboToken(`${noneHdr}.${p}.${s}`, meta.public_key_pem, {
        iss: config.issuer,
        aud: config.audience,
        kid: meta.kid,
      }),
    /forbidden JWT algorithm/,
  );

  const { publicKey: otherPub } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  assert.throws(
    () =>
      verifyOboToken(mintedStaging.token, otherPub, {
        iss: config.issuer,
        aud: config.audience,
        kid: meta.kid,
      }),
    /does not match expected kid/,
  );

  const tamperedClaims = b64url(
    JSON.stringify({ ...mintedStaging.claims, max_risk_class: 2, tier: 3 }),
  );
  assert.throws(
    () =>
      verifyOboToken(`${h}.${tamperedClaims}.${s}`, meta.public_key_pem, {
        iss: config.issuer,
        aud: config.audience,
        kid: meta.kid,
      }),
    /invalid Ed25519 signature/,
  );

  // Cross-runtime Python PyJWT + Pydantic parity check
  assert.equal(fs.existsSync(PYTHON_EXE), true, `Missing venv python at ${PYTHON_EXE}`);
  const pyScript = [
    "import json, sys, jwt",
    "from app.contracts.models import OboTokenClaims, PolicyDecision",
    "payload = json.loads(sys.stdin.read())",
    "header = jwt.get_unverified_header(payload['token'])",
    "assert header['alg'] == 'EdDSA'",
    "assert header['kid'] == payload['kid']",
    "decoded = jwt.decode(payload['token'], payload['pub'], algorithms=['EdDSA'], issuer=payload['iss'], audience=payload['aud'], options={'require': ['exp','iat','iss','aud','jti']})",
    "claims = OboTokenClaims.model_validate(decoded)",
    "decision = PolicyDecision.model_validate(payload['decision'])",
    "assert claims.max_risk_class == 1",
    "assert claims.shadow_mode is True",
    "assert str(claims.jti) == str(decision.obo_token_jti)",
    "print('PY_PARITY_OK')",
  ].join("\n");

  const pyRes = spawnSync(PYTHON_EXE, ["-c", pyScript], {
    cwd: path.join(REPO_ROOT, "services", "agent-core"),
    input: JSON.stringify({
      token: mintedStaging.token,
      kid: meta.kid,
      pub: meta.public_key_pem,
      iss: config.issuer,
      aud: config.audience,
      decision: allowOutcome.decision,
    }),
    encoding: "utf8",
  });
  assert.equal(pyRes.status, 0, `Python parity failed: ${pyRes.stderr}`);
  assert.ok(pyRes.stdout.includes("PY_PARITY_OK"));
});

test("HTTP server enforces Law 5 audit failure abort, Shadow Mode toggle, Class 2 token separation, and 413/415 hardening", async () => {
  // 1. Law 5 Fail-Closed Gate: simulated audit DB outage aborts /v1/evaluate, /v1/hitl/verify-approver, and /v1/shadow-mode
  await withTestServer({ shouldFailAudit: true, shadowDefault: true }, async ({ baseUrl, tenantStore }) => {
    const evalFail = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    });
    assert.equal(evalFail.status, 503);
    assert.equal(evalFail.json.error, "AUDIT_PERSISTENCE_FAILED");
    assert.equal(evalFail.json.decision.verdict, "DENY");
    assert.equal(evalFail.json.decision.reason_code, "DENY_INTERNAL_ERROR");
    assert.equal(evalFail.json.obo_token, null);

    const hitlFail = await postJson(`${baseUrl}/v1/hitl/verify-approver`, {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: {
        approval_id: "10000000-0000-4000-8000-000000000001",
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: "branch_south",
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: "2099-01-01T00:00:00.000Z",
      },
    });
    assert.equal(hitlFail.status, 503);
    assert.equal(hitlFail.json.approver_verified, false);
    assert.equal(hitlFail.json.obo_token, null);

    const shadowFail = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowFail.status, 503);
    assert.equal(tenantStore.getShadowMode("tenant_retail_01"), true);
  });

  // 2. Normal HTTP workflow + hardening (415, 413, 400, 405, Shadow toggle, Class 2 token separation)
  await withTestServer({ shouldFailAudit: false, shadowDefault: true }, async ({ baseUrl, auditWriter }) => {
    // GET /v1/keys
    const keysRes = await fetch(`${baseUrl}/v1/keys`);
    assert.equal(keysRes.status, 200);
    const keysBody = await keysRes.text();
    assert.equal(keysBody.includes("PRIVATE KEY"), false);

    // 415 Unsupported Media Type
    const res415 = await postJson(`${baseUrl}/v1/evaluate`, {}, { "Content-Type": "text/plain" });
    assert.equal(res415.status, 415);
    assert.equal(res415.json.obo_token, null);

    // 413 Payload Too Large (> 64 KB) without crashing server
    const bigString = "x".repeat(70_000);
    const res413 = await postJson(`${baseUrl}/v1/evaluate`, { blob: bigString });
    assert.equal(res413.status, 413);
    assert.equal(res413.json.obo_token, null);

    // 400 Malformed JSON
    const res400 = await postJson(`${baseUrl}/v1/evaluate`, "{not-json");
    assert.equal(res400.status, 400);
    assert.equal(res400.json.obo_token, null);

    // 405 Method Not Allowed
    const res405 = await fetch(`${baseUrl}/v1/evaluate`, { method: "GET" });
    assert.equal(res405.status, 405);

    // /v1/evaluate Class 2 by Tier 3 MUST cap token max_risk_class = 1
    const evalClass2 = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.pricing.override",
        risk_class: 2,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(evalClass2.status, 200);
    assert.equal(evalClass2.json.decision.hitl_required, true);
    assert.equal(evalClass2.json.token_claims.max_risk_class, 1);
    assert.equal(evalClass2.json.token_claims.shadow_mode, true);

    // /v1/hitl/verify-approver mints max_risk_class = 2 after SoD passes
    const hitlOk = await postJson(`${baseUrl}/v1/hitl/verify-approver`, {
      approver: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      hitl_request: {
        approval_id: "10000000-0000-4000-8000-000000000001",
        tenant_id: "tenant_retail_01",
        branch_id: "branch_north",
        target_branch_id: "branch_south",
        tool_name: "erp.inventory.transfer_interbranch",
        risk_class: 2,
        status: "PENDING_HITL",
        requested_by_sub: "manager_north_01",
        requested_by_tier: 2,
        expires_at: "2099-01-01T00:00:00.000Z",
      },
    });
    assert.equal(hitlOk.status, 200);
    assert.equal(hitlOk.json.approver_verified, true);
    assert.equal(hitlOk.json.token_claims.max_risk_class, 2);

    // Non-Tier 3 cannot toggle Shadow Mode
    const shadowT2Deny = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowT2Deny.status, 403);
    assert.equal(shadowT2Deny.json.decision.reason_code, "DENY_SHADOW_OVERRIDE_FORBIDDEN");
    assert.equal(shadowT2Deny.json.shadow_mode, true);

    // Tier 3 toggles Shadow-to-Live
    const shadowT3Allow = await postJson(`${baseUrl}/v1/shadow-mode`, {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
      },
      tenant_id: "tenant_retail_01",
      shadow_mode: false,
    });
    assert.equal(shadowT3Allow.status, 200);
    assert.equal(shadowT3Allow.json.previous_shadow_mode, true);
    assert.equal(shadowT3Allow.json.shadow_mode, false);

    // Live mode now honored on evaluate
    const evalLive = await postJson(`${baseUrl}/v1/evaluate`, {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.inventory.adjust_stock",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: false,
      },
    });
    assert.equal(evalLive.status, 200);
    assert.equal(evalLive.json.token_claims.shadow_mode, false);

    assert.equal(auditWriter.records.length, 5);
  });
});

test("erp.docs.ingest policy enforcement: Tier 1 DENY_TIER_INSUFFICIENT, Tier 2 single-branch, Tier 3 multi-branch", () => {
  const store = new TenantPolicyStore(true);

  // Tier 1 blocked with DENY_TIER_INSUFFICIENT
  const t1Deny = evaluatePolicyRequest(
    {
      principal: {
        sub: "associate_north_01",
        tenant_id: "tenant_retail_01",
        tier: 1,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t1Deny.decision.verdict, "DENY");
  assert.equal(t1Deny.decision.reason_code, "DENY_TIER_INSUFFICIENT");
  assert.equal(t1Deny.tokenMaxRiskClass, null);

  // Tier 2 allowed in own branch, denied in branch_south
  const t2Allow = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t2Allow.decision.verdict, "ALLOW");
  assert.equal(t2Allow.tokenMaxRiskClass, 1);

  const t2CrossBranch = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t2CrossBranch.decision.verdict, "DENY");
  assert.equal(t2CrossBranch.decision.reason_code, "DENY_CROSS_BRANCH");

  // Tier 3 allowed in branch_south within own tenant, denied in canary tenant
  const t3South = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      requested_action: {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_south",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t3South.decision.verdict, "ALLOW");
  assert.equal(t3South.tokenMaxRiskClass, 1);

  const t3Canary = evaluatePolicyRequest(
    {
      principal: {
        sub: "hq_admin_01",
        tenant_id: "tenant_retail_01",
        tier: 3,
        branch_id: "branch_north",
        authorized_branches: ["branch_north", "branch_south"],
      },
      requested_action: {
        tool_name: "erp.docs.ingest",
        risk_class: 1,
        target_tenant_id: "tenant_canary_02",
        target_branch_id: "branch_east",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(t3Canary.decision.verdict, "DENY");
  assert.equal(t3Canary.decision.reason_code, "DENY_CROSS_TENANT");
});

test("OIDC IdP key separation, scrypt verifier, Healthcare policy, and cross-sector isolation", async () => {
  const bundle = loadPolicyEngineBundle();
  const oidcIdp = new policyEngineExports.OidcIdentityProvider(bundle);
  const jwks = oidcIdp.getJwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].alg, "EdDSA");
  assert.equal(jwks.keys[0].crv, "Ed25519");
  assert.notEqual(jwks.keys[0].kid, bundle.config.keyId);

  const idTok = oidcIdp.issueIdToken({
    sub: "nurse_ward_a_01",
    email: "nurse_ward_a_01@health.odin.local",
    name: "Clara Reyes, RN",
    role_title: "Charge Nurse (Ward A)",
    tenant_id: "tenant_health_01",
    sector: "healthcare",
    tier: 1,
    branch_id: "dept_ward_a",
    authorized_branches: ["dept_ward_a"],
  });
  const verifiedOidc = oidcIdp.verifyIdToken(idTok.id_token);
  assert.equal(verifiedOidc.sub, "nurse_ward_a_01");
  assert.equal(verifiedOidc.sector, "healthcare");
  assert.equal(verifiedOidc.tier, 1);

  // Strict OBO vs OIDC key separation: OBO verifier MUST reject OIDC JWT
  assert.throws(
    () =>
      verifyOboToken(idTok.id_token, bundle.config.publicKeyPem, {
        iss: bundle.config.oidcIssuer,
        aud: bundle.config.oidcAudience,
        kid: bundle.config.keyId,
      }),
    /DENY_INVALID_TOKEN/,
  );

  // Reject alg=HS256 and alg=none on OIDC IdP
  const [, payloadSeg, sigSeg] = idTok.id_token.split(".");
  assert.throws(
    () =>
      oidcIdp.verifyIdToken(
        `${b64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: jwks.keys[0].kid }))}.${payloadSeg}.${sigSeg}`,
      ),
    /AUTH_INVALID_TOKEN/,
  );
  assert.throws(
    () =>
      oidcIdp.verifyIdToken(
        `${b64url(JSON.stringify({ alg: "none", typ: "JWT", kid: jwks.keys[0].kid }))}.${payloadSeg}.`,
      ),
    /AUTH_INVALID_TOKEN/,
  );

  // Scrypt verification & malformed/wrong password failure
  const nurseHash =
    "scrypt$16384$8$1$de380dc5cd053660ea54dd2310dccc45$f8b2447d38c9c28d6eaa034325082c04f8c180dc5256cd526117c8dac73e16a8e1a48bad37c617222712245a77e5aede3971fb6493e96c29940233ecb4d46f3c";
  assert.equal(await policyEngineExports.verifyScryptPassword("OdinDemo!2026", nurseHash), true);
  assert.equal(await policyEngineExports.verifyScryptPassword("WrongPass!", nurseHash), false);
  await policyEngineExports.verifyDummyPasswordScrypt("probe_password");

  // Healthcare vs Retail policy & cross-sector isolation
  const store = new TenantPolicyStore(true);
  const retailCallingHealth = evaluatePolicyRequest(
    {
      principal: {
        sub: "manager_north_01",
        tenant_id: "tenant_retail_01",
        tier: 2,
        branch_id: "branch_north",
      },
      requested_action: {
        tool_name: "health.supplies.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_retail_01",
        target_branch_id: "branch_north",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(retailCallingHealth.decision.verdict, "DENY");
  assert.equal(retailCallingHealth.decision.reason_code, "DENY_SECTOR_MISMATCH");

  const healthCallingRetail = evaluatePolicyRequest(
    {
      principal: {
        sub: "pharmacist_lead_02",
        tenant_id: "tenant_health_01",
        tier: 2,
        branch_id: "dept_pharmacy",
      },
      requested_action: {
        tool_name: "erp.inventory.lookup",
        risk_class: 0,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_pharmacy",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(healthCallingRetail.decision.verdict, "DENY");
  assert.equal(healthCallingRetail.decision.reason_code, "DENY_SECTOR_MISMATCH");

  // Shared erp.docs.search allowed for Nurse Tier 1; health.metrics.summary denied for Tier 1
  const nurseDocs = evaluatePolicyRequest(
    {
      principal: {
        sub: "nurse_ward_a_01",
        tenant_id: "tenant_health_01",
        tier: 1,
        branch_id: "dept_ward_a",
      },
      requested_action: {
        tool_name: "erp.docs.search",
        risk_class: 0,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_ward_a",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(nurseDocs.decision.verdict, "ALLOW");
  assert.equal(nurseDocs.decision.tenant_sector, "healthcare");

  const nurseMetricsDeny = evaluatePolicyRequest(
    {
      principal: {
        sub: "nurse_ward_a_01",
        tenant_id: "tenant_health_01",
        tier: 1,
        branch_id: "dept_ward_a",
      },
      requested_action: {
        tool_name: "health.metrics.summary",
        risk_class: 0,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_ward_a",
        shadow_mode: true,
      },
    },
    store,
  );
  assert.equal(nurseMetricsDeny.decision.verdict, "DENY");
  assert.equal(nurseMetricsDeny.decision.reason_code, "DENY_TIER_INSUFFICIENT");

  // Tier 2 Pharmacist Class 2 transfer staged in PENDING_HITL (OBO capped at max_risk_class: 1)
  const pharmTransferStage = evaluatePolicyRequest(
    {
      principal: {
        sub: "pharmacist_lead_02",
        tenant_id: "tenant_health_01",
        tier: 2,
        branch_id: "dept_pharmacy",
      },
      requested_action: {
        tool_name: "health.formulary.transfer",
        risk_class: 2,
        target_tenant_id: "tenant_health_01",
        target_branch_id: "dept_ward_a",
        shadow_mode: false,
      },
    },
    store,
  );
  assert.equal(pharmTransferStage.decision.verdict, "ALLOW");
  assert.equal(pharmTransferStage.decision.reason_code, "ALLOWED_PENDING_HITL");
  assert.equal(pharmTransferStage.tokenMaxRiskClass, 1);
});
