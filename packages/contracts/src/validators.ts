import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import addFormatsPlugin from "ajv-formats";
import type {
  AuditEvent,
  ContractName,
  HitlRequest,
  OboTokenClaims,
  PolicyDecision,
  ToolInvocation,
  ToolManifest,
  ValidationResult,
} from "./types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const SCHEMAS_DIR = path.resolve(__dirname, "..", "schemas");

export const CONTRACT_SCHEMA_FILES: Readonly<Record<ContractName, string>> = Object.freeze({
  obo_token: "obo-token.schema.json",
  policy_decision: "policy-decision.schema.json",
  tool_manifest: "tool-manifest.schema.json",
  tool_invocation: "tool-invocation.schema.json",
  hitl_request: "hitl-request.schema.json",
  audit_event: "audit-event.schema.json",
});

function readSchemaJson(filename: string): Record<string, unknown> {
  const fullPath = path.join(SCHEMAS_DIR, filename);
  return JSON.parse(fs.readFileSync(fullPath, "utf8")) as Record<string, unknown>;
}

const addFormats = addFormatsPlugin as unknown as (ajv: Ajv2020) => Ajv2020;

const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
  allowUnionTypes: true,
});
addFormats(ajv);

const commonSchema = readSchemaJson("common.schema.json");
ajv.addSchema(commonSchema);

const compiledValidators = new Map<ContractName, ValidateFunction>();
for (const [name, file] of Object.entries(CONTRACT_SCHEMA_FILES) as Array<[ContractName, string]>) {
  const schema = readSchemaJson(file);
  compiledValidators.set(name, ajv.compile(schema));
}

function formatAjvErrors(validate: ValidateFunction): string[] {
  return (validate.errors ?? []).map((err) => {
    const loc = err.instancePath || "/";
    return `${loc}: ${err.message ?? "validation error"}`;
  });
}

function runSchemaValidator<T>(name: ContractName, input: unknown, extraCheck?: (value: T) => string | null): ValidationResult<T> {
  const validate = compiledValidators.get(name);
  if (!validate) {
    return { ok: false, errors: [`Missing compiled validator for contract ${name}`] };
  }
  const valid = validate(input);
  if (!valid) {
    return { ok: false, errors: formatAjvErrors(validate) };
  }
  const typed = input as T;
  if (extraCheck) {
    const extraError = extraCheck(typed);
    if (extraError) {
      return { ok: false, errors: [extraError] };
    }
  }
  return { ok: true, value: typed };
}

export function loadContractSchema(name: ContractName): Record<string, unknown> {
  return readSchemaJson(CONTRACT_SCHEMA_FILES[name]);
}

export function validateOboToken(input: unknown): ValidationResult<OboTokenClaims> {
  return runSchemaValidator<OboTokenClaims>("obo_token", input, (claims) => {
    if (claims.exp <= claims.iat) {
      return "/exp: exp must be strictly greater than iat";
    }
    return null;
  });
}

export function validatePolicyDecision(input: unknown): ValidationResult<PolicyDecision> {
  return runSchemaValidator<PolicyDecision>("policy_decision", input, (decision) => {
    if (decision.verdict === "ALLOW" && !decision.reason_code.startsWith("ALLOWED")) {
      return "/reason_code: ALLOW verdict requires ALLOWED* reason_code";
    }
    if (decision.verdict === "DENY" && !decision.reason_code.startsWith("DENY_")) {
      return "/reason_code: DENY verdict requires DENY_* reason_code";
    }
    return null;
  });
}

export function validateToolManifest(input: unknown): ValidationResult<ToolManifest> {
  return runSchemaValidator<ToolManifest>("tool_manifest", input);
}

export function validateToolInvocation(input: unknown): ValidationResult<ToolInvocation> {
  return runSchemaValidator<ToolInvocation>("tool_invocation", input);
}

export function validateHitlRequest(input: unknown): ValidationResult<HitlRequest> {
  return runSchemaValidator<HitlRequest>("hitl_request", input, (req) => {
    if (Date.parse(req.expires_at) <= Date.parse(req.created_at)) {
      return "/expires_at: expires_at must be strictly after created_at";
    }
    return null;
  });
}

export function validateAuditEvent(input: unknown): ValidationResult<AuditEvent> {
  return runSchemaValidator<AuditEvent>("audit_event", input);
}
