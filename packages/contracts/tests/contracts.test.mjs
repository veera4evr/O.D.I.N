import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  CONTRACT_SCHEMA_FILES,
  TOOL_MANIFESTS,
  getToolManifest,
  validateAuditEvent,
  validateHitlRequest,
  validateOboToken,
  validatePolicyDecision,
  validateToolInvocation,
  validateToolManifest,
} from "../dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VECTORS_PATH = path.resolve(__dirname, "..", "fixtures", "contract-vectors.json");
const vectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));

const VALIDATORS = {
  obo_token: validateOboToken,
  policy_decision: validatePolicyDecision,
  tool_manifest: validateToolManifest,
  tool_invocation: validateToolInvocation,
  hitl_request: validateHitlRequest,
  audit_event: validateAuditEvent,
};

test("all 6 contract schemas are registered and tool manifests validate fail-closed", () => {
  assert.equal(Object.keys(CONTRACT_SCHEMA_FILES).length, 6);
  const toolNames = Object.keys(TOOL_MANIFESTS);
  assert.equal(toolNames.length, 12);
  assert.equal(getToolManifest("erp.docs.ingest")?.risk_class, 1);
  assert.equal(getToolManifest("erp.docs.ingest")?.min_tier, 2);
  assert.equal(getToolManifest("health.supplies.lookup")?.sector, "healthcare");
  assert.equal(getToolManifest("health.formulary.transfer")?.requires_hitl, true);

  for (const manifest of Object.values(TOOL_MANIFESTS)) {
    const res = validateToolManifest(manifest);
    assert.equal(res.ok, true, `Manifest ${manifest.tool_name} failed validation: ${res.ok ? "" : res.errors.join("; ")}`);
  }

  assert.equal(getToolManifest("erp.unknown.tool"), null);
  assert.equal(getToolManifest("toString"), null);
});

for (const [contractName, validator] of Object.entries(VALIDATORS)) {
  test(`contract vectors pass and fail closed for ${contractName}`, () => {
    const suite = vectors[contractName];
    assert.ok(suite, `Missing test vectors for ${contractName}`);
    assert.ok(suite.valid.length >= 1, `Expected valid vectors for ${contractName}`);
    assert.ok(suite.invalid.length >= 1, `Expected invalid vectors for ${contractName}`);

    for (const item of suite.valid) {
      const result = validator(item.payload);
      assert.equal(
        result.ok,
        true,
        `${contractName}.valid.${item.name} unexpectedly failed: ${result.ok ? "" : result.errors.join("; ")}`,
      );
    }

    for (const item of suite.invalid) {
      const result = validator(item.payload);
      assert.equal(
        result.ok,
        false,
        `${contractName}.invalid.${item.name} unexpectedly passed validation`,
      );
    }
  });
}
