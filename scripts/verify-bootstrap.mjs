import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const EMIT_TEST_JWT = process.argv.includes("--emit-test-jwt");

function loadEnvMap(relPath) {
  const fullPath = path.join(REPO_ROOT, relPath);
  assert.ok(fs.existsSync(fullPath), `Missing expected env file: ${relPath}`);
  const raw = fs.readFileSync(fullPath, "utf8");
  return parseEnv(raw);
}

function computeKid(publicKeyPem) {
  const spkiDer = createPublicKey(publicKeyPem).export({
    type: "spki",
    format: "der",
  });
  return createHash("sha256").update(spkiDer).digest("hex");
}

function b64urlEncode(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function b64urlDecode(segment) {
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function signEdDsaJwt(payload, privateKeyPem, kid) {
  const header = { alg: "EdDSA", typ: "JWT", kid };
  const encodedHeader = b64urlEncode(JSON.stringify(header));
  const encodedPayload = b64urlEncode(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const privateKey = createPrivateKey(privateKeyPem);
  const signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), privateKey);
  return `${signingInput}.${b64urlEncode(signature)}`;
}

function verifyEdDsaJwt(token, publicKeyPem, expected) {
  if (!token || typeof token !== "string") {
    throw new Error("DENY: missing token");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("DENY: malformed JWT");
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const header = JSON.parse(b64urlDecode(encodedHeader).toString("utf8"));
  if (header.alg !== "EdDSA") {
    throw new Error(`DENY: forbidden algorithm ${String(header.alg)}`);
  }
  if (!header.kid || header.kid !== expected.kid) {
    throw new Error("DENY: missing or mismatched kid");
  }

  const publicKey = createPublicKey(publicKeyPem);
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = b64urlDecode(encodedSig);
  const ok = cryptoVerify(null, Buffer.from(signingInput, "utf8"), publicKey, signature);
  if (!ok) {
    throw new Error("DENY: invalid Ed25519 signature");
  }

  const payload = JSON.parse(b64urlDecode(encodedPayload).toString("utf8"));
  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== expected.iss) {
    throw new Error("DENY: issuer mismatch");
  }
  if (payload.aud !== expected.aud) {
    throw new Error("DENY: audience mismatch");
  }
  if (typeof payload.exp !== "number" || payload.exp <= now) {
    throw new Error("DENY: expired token");
  }
  return { header, payload };
}

function createSamplePayload(issuer, audience, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: issuer,
    aud: audience,
    sub: "associate_north_01",
    tenant_id: "tenant_retail_01",
    tier: 1,
    branch_id: "branch_north",
    allowed_tools: ["erp.inventory.lookup"],
    max_risk_class: 0,
    shadow_mode: true,
    jti: randomUUID(),
    iat: now,
    exp: now + 120,
    ...overrides,
  };
}

function runVerification() {
  const policyEnv = loadEnvMap("services/policy-engine/.env");
  const mcpEnv = loadEnvMap("services/mcp-erp/.env");
  const agentEnv = loadEnvMap("services/agent-core/.env");
  const rootEnv = loadEnvMap(".env");

  // 1. Strict private key isolation checks
  assert.ok(policyEnv.ODIN_OBO_PRIVATE_KEY_PEM?.includes("BEGIN PRIVATE KEY"), "policy-engine missing private key");
  assert.ok(!mcpEnv.ODIN_OBO_PRIVATE_KEY_PEM, "SECURITY VIOLATION: mcp-erp .env must not contain private key");
  assert.ok(!agentEnv.ODIN_OBO_PRIVATE_KEY_PEM, "SECURITY VIOLATION: agent-core .env must not contain private key");
  assert.ok(!rootEnv.ODIN_OBO_PRIVATE_KEY_PEM, "SECURITY VIOLATION: root .env must not contain private key");

  // 2. Public key & kid consistency checks across all runtimes
  const expectedKid = computeKid(policyEnv.ODIN_OBO_PUBLIC_KEY_PEM);
  for (const [name, env] of [
    ["policy-engine", policyEnv],
    ["mcp-erp", mcpEnv],
    ["agent-core", agentEnv],
    ["root", rootEnv],
  ]) {
    assert.ok(env.ODIN_OBO_PUBLIC_KEY_PEM?.includes("BEGIN PUBLIC KEY"), `${name} missing public key`);
    assert.equal(computeKid(env.ODIN_OBO_PUBLIC_KEY_PEM), expectedKid, `${name} public key mismatch`);
    assert.equal(env.ODIN_OBO_KEY_ID, expectedKid, `${name} ODIN_OBO_KEY_ID mismatch`);
  }

  const issuer = policyEnv.ODIN_OBO_ISSUER ?? "odin-policy-engine";
  const audience = policyEnv.ODIN_OBO_AUDIENCE ?? "odin-mcp-erp";

  // 3. Sign in policy-engine, verify in mcp-erp (public key only)
  const validJwt = signEdDsaJwt(
    createSamplePayload(issuer, audience),
    policyEnv.ODIN_OBO_PRIVATE_KEY_PEM,
    expectedKid,
  );
  if (EMIT_TEST_JWT) {
    process.stdout.write(validJwt);
    return;
  }

  const verified = verifyEdDsaJwt(validJwt, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
    iss: issuer,
    aud: audience,
    kid: expectedKid,
  });
  assert.equal(verified.header.alg, "EdDSA");
  assert.equal(verified.header.kid, expectedKid);
  assert.equal(verified.payload.tier, 1);

  // 4. Negative fail-closed tests
  const [h, p, s] = validJwt.split(".");
  const tamperedPayload = b64urlEncode(
    JSON.stringify({ ...verified.payload, tier: 3, max_risk_class: 2 }),
  );
  assert.throws(
    () =>
      verifyEdDsaJwt(`${h}.${tamperedPayload}.${s}`, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
        iss: issuer,
        aud: audience,
        kid: expectedKid,
      }),
    /invalid Ed25519 signature/,
  );

  const hs256Header = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT", kid: expectedKid }));
  assert.throws(
    () =>
      verifyEdDsaJwt(`${hs256Header}.${p}.${s}`, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
        iss: issuer,
        aud: audience,
        kid: expectedKid,
      }),
    /forbidden algorithm/,
  );

  const noneHeader = b64urlEncode(JSON.stringify({ alg: "none", typ: "JWT", kid: expectedKid }));
  assert.throws(
    () =>
      verifyEdDsaJwt(`${noneHeader}.${p}.`, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
        iss: issuer,
        aud: audience,
        kid: expectedKid,
      }),
    /forbidden algorithm/,
  );

  const wrongKidJwt = signEdDsaJwt(
    createSamplePayload(issuer, audience),
    policyEnv.ODIN_OBO_PRIVATE_KEY_PEM,
    "0000000000000000000000000000000000000000000000000000000000000000",
  );
  assert.throws(
    () =>
      verifyEdDsaJwt(wrongKidJwt, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
        iss: issuer,
        aud: audience,
        kid: expectedKid,
      }),
    /mismatched kid/,
  );

  const expiredJwt = signEdDsaJwt(
    createSamplePayload(issuer, audience, { exp: Math.floor(Date.now() / 1000) - 10 }),
    policyEnv.ODIN_OBO_PRIVATE_KEY_PEM,
    expectedKid,
  );
  assert.throws(
    () =>
      verifyEdDsaJwt(expiredJwt, mcpEnv.ODIN_OBO_PUBLIC_KEY_PEM, {
        iss: issuer,
        aud: audience,
        kid: expectedKid,
      }),
    /expired token/,
  );

  // 5. Git tracking check ensures secrets/keys are never tracked
  const gitCheck = spawnSync(
    "git",
    [
      "ls-files",
      ".env",
      ".keys",
      "services/policy-engine/.env",
      "services/mcp-erp/.env",
      "services/agent-core/.env",
    ],
    { cwd: REPO_ROOT, encoding: "utf8" },
  );
  assert.equal(gitCheck.status, 0, "git ls-files failed");
  assert.equal(gitCheck.stdout.trim(), "", "Secrets or .env files must never be tracked by Git");

  console.log(
    JSON.stringify(
      {
        status: "PASS",
        kid: expectedKid,
        checks: [
          "private_key_isolation",
          "public_key_and_kid_consistency",
          "eddsa_sign_verify_roundtrip",
          "tampered_claim_rejected",
          "alg_hs256_rejected",
          "alg_none_rejected",
          "mismatched_kid_rejected",
          "expired_token_rejected",
          "git_untracked_secrets_check",
        ],
      },
      null,
      2,
    ),
  );
}

runVerification();
