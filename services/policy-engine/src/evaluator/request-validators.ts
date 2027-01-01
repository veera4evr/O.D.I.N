import fs from "node:fs";
import path from "node:path";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import addFormatsPlugin from "ajv-formats";
import { SCHEMAS_DIR, type ValidationResult } from "@odin/contracts";
import type {
  AuthLoginRequest,
  EvaluateRequest,
  HitlVerifyApproverRequest,
  OrgChartResolveRequest,
  ShadowModeToggleRequest,
} from "./types.js";

const addFormats = addFormatsPlugin as unknown as (ajv: Ajv2020) => Ajv2020;

const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
  allowUnionTypes: true,
});
addFormats(ajv);

const commonSchema = JSON.parse(
  fs.readFileSync(path.join(SCHEMAS_DIR, "common.schema.json"), "utf8"),
) as Record<string, unknown>;
ajv.addSchema(commonSchema);

const principalSchema = {
  type: "object",
  additionalProperties: false,
  required: ["sub", "tenant_id", "tier", "branch_id"],
  properties: {
    sub: { type: "string", minLength: 1, maxLength: 128 },
    tenant_id: { type: ["string", "null"] },
    tier: { type: ["integer", "null"] },
    branch_id: { type: ["string", "null"] },
    authorized_branches: {
      type: "array",
      items: { type: "string" },
      minItems: 1,
    },
  },
} as const;

const evaluateRequestSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["principal", "requested_action"],
  properties: {
    principal: principalSchema,
    requested_action: {
      type: "object",
      additionalProperties: false,
      required: ["tool_name", "risk_class", "target_tenant_id", "target_branch_id", "shadow_mode"],
      properties: {
        tool_name: { type: "string", minLength: 1, maxLength: 128 },
        risk_class: { type: ["integer", "null"] },
        target_tenant_id: { type: ["string", "null"] },
        target_branch_id: { type: ["string", "null"] },
        shadow_mode: { type: "boolean" },
      },
    },
  },
} as const;

const hitlVerifyApproverSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["approver", "hitl_request"],
  properties: {
    approver: principalSchema,
    hitl_request: {
      type: "object",
      additionalProperties: false,
      required: [
        "approval_id",
        "tenant_id",
        "branch_id",
        "target_branch_id",
        "tool_name",
        "risk_class",
        "status",
        "requested_by_sub",
        "requested_by_tier",
        "expires_at",
      ],
      properties: {
        approval_id: { type: "string", minLength: 1, maxLength: 128 },
        tenant_id: { type: ["string", "null"] },
        branch_id: { type: ["string", "null"] },
        target_branch_id: { type: ["string", "null"] },
        tool_name: { type: "string", minLength: 1, maxLength: 128 },
        risk_class: { type: ["integer", "null"] },
        status: { type: ["string", "null"] },
        requested_by_sub: { type: ["string", "null"] },
        requested_by_tier: { type: ["integer", "null"] },
        expires_at: { type: ["string", "null"] },
      },
    },
  },
} as const;

const shadowModeToggleSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["principal", "tenant_id", "shadow_mode"],
  properties: {
    principal: principalSchema,
    tenant_id: { type: ["string", "null"] },
    shadow_mode: { type: "boolean" },
  },
} as const;

const authLoginSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["identifier", "password"],
  properties: {
    identifier: { type: "string", minLength: 1, maxLength: 254 },
    password: { type: "string", minLength: 1, maxLength: 256 },
  },
} as const;

const orgChartResolveSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["principal"],
  properties: {
    principal: principalSchema,
  },
} as const;

const validateEvaluateFn = ajv.compile(evaluateRequestSchema);
const validateHitlVerifyFn = ajv.compile(hitlVerifyApproverSchema);
const validateShadowModeFn = ajv.compile(shadowModeToggleSchema);
const validateAuthLoginFn = ajv.compile(authLoginSchema);
const validateOrgChartResolveFn = ajv.compile(orgChartResolveSchema);
const validateCommonTenantBranch = ajv.compile({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $ref: "https://odin.local/schemas/common.schema.json#/$defs/tenant_id",
});
const validateCommonNonEmptyId = ajv.compile({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $ref: "https://odin.local/schemas/common.schema.json#/$defs/non_empty_id",
});
const validateCommonUuid = ajv.compile({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $ref: "https://odin.local/schemas/common.schema.json#/$defs/uuid",
});
const validateCommonIsoDateTime = ajv.compile({
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $ref: "https://odin.local/schemas/common.schema.json#/$defs/iso_datetime",
});

function formatErrors(fn: ValidateFunction): string[] {
  return (fn.errors ?? []).map((err) => `${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
}

function runValidator<T>(fn: ValidateFunction, input: unknown): ValidationResult<T> {
  if (!fn(input)) {
    return { ok: false, errors: formatErrors(fn) };
  }
  return { ok: true, value: input as T };
}

export function validateEvaluateInput(input: unknown): ValidationResult<EvaluateRequest> {
  return runValidator<EvaluateRequest>(validateEvaluateFn, input);
}

export function validateHitlVerifyApproverInput(
  input: unknown,
): ValidationResult<HitlVerifyApproverRequest> {
  return runValidator<HitlVerifyApproverRequest>(validateHitlVerifyFn, input);
}

export function validateShadowModeToggleInput(
  input: unknown,
): ValidationResult<ShadowModeToggleRequest> {
  return runValidator<ShadowModeToggleRequest>(validateShadowModeFn, input);
}

export function validateAuthLoginInput(input: unknown): ValidationResult<AuthLoginRequest> {
  return runValidator<AuthLoginRequest>(validateAuthLoginFn, input);
}

export function validateOrgChartResolveInput(
  input: unknown,
): ValidationResult<OrgChartResolveRequest> {
  return runValidator<OrgChartResolveRequest>(validateOrgChartResolveFn, input);
}

export function isValidTenantOrBranchFormat(value: unknown): value is string {
  return typeof value === "string" && Boolean(validateCommonTenantBranch(value));
}

export function isValidNonEmptyIdFormat(value: unknown): value is string {
  return typeof value === "string" && Boolean(validateCommonNonEmptyId(value));
}

export function isValidUuidFormat(value: unknown): value is string {
  return typeof value === "string" && Boolean(validateCommonUuid(value));
}

export function isValidIsoDateTimeFormat(value: unknown): value is string {
  return typeof value === "string" && Boolean(validateCommonIsoDateTime(value));
}
