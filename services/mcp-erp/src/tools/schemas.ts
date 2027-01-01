import fs from "node:fs";
import path from "node:path";
import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import addFormatsPlugin from "ajv-formats";
import {
  SCHEMAS_DIR,
  type KnownToolName,
  type ValidationResult,
} from "@odin/contracts";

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

const SKU_PATTERN = "^[A-Za-z0-9._-]+$";

export const TOOL_ARGUMENT_SCHEMAS: Readonly<Record<KnownToolName, Record<string, unknown>>> = Object.freeze({
  "erp.inventory.lookup": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: {
      sku: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      category: { type: "string", minLength: 1, maxLength: 128 },
      limit: { type: "integer", minimum: 1, maximum: 100 },
    },
  },
  "erp.sales.summary": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: {
      business_date: { type: "string", format: "date" },
      from_date: { type: "string", format: "date" },
      to_date: { type: "string", format: "date" },
      limit: { type: "integer", minimum: 1, maximum: 90 },
    },
  },
  "erp.docs.search": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: {
      query: { type: "string", minLength: 1, maxLength: 512 },
      doc_code: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      query_embedding: {
        type: "array",
        items: { type: "number" },
        minItems: 384,
        maxItems: 384,
      },
      limit: { type: "integer", minimum: 1, maximum: 20 },
    },
  },
  "erp.docs.ingest": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    oneOf: [
      {
        type: "object",
        additionalProperties: false,
        required: [
          "doc_code_prefix",
          "title",
          "source_filename",
          "file_type",
          "required_tier",
          "classification",
          "chunks",
          "reason",
        ],
        properties: {
          action: { const: "ingest" },
          doc_code_prefix: { type: "string", minLength: 1, maxLength: 48, pattern: SKU_PATTERN },
          title: { type: "string", minLength: 1, maxLength: 200 },
          source_filename: { type: "string", minLength: 1, maxLength: 128 },
          file_type: { type: "string", enum: ["pdf", "csv", "xlsx", "txt", "md"] },
          required_tier: { type: "integer", enum: [1, 2, 3] },
          classification: {
            $ref: "https://odin.local/schemas/common.schema.json#/$defs/data_classification",
          },
          reason: { type: "string", minLength: 1, maxLength: 256 },
          chunks: {
            type: "array",
            minItems: 1,
            maxItems: 5,
            items: {
              type: "object",
              additionalProperties: false,
              required: [
                "chunk_index",
                "doc_code",
                "title",
                "content",
                "embedding",
                "injection_flagged",
              ],
              properties: {
                chunk_index: { type: "integer", minimum: 0, maximum: 1000 },
                doc_code: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
                title: { type: "string", minLength: 1, maxLength: 256 },
                content: { type: "string", minLength: 1, maxLength: 4000 },
                embedding: {
                  type: "array",
                  items: { type: "number" },
                  minItems: 384,
                  maxItems: 384,
                },
                injection_flagged: { type: "boolean" },
              },
            },
          },
        },
      },
      {
        type: "object",
        additionalProperties: false,
        required: ["action", "target_idempotency_key", "reason"],
        properties: {
          action: { const: "rollback" },
          target_idempotency_key: { type: "string", minLength: 8, maxLength: 128 },
          reason: { type: "string", minLength: 1, maxLength: 256 },
        },
      },
    ],
  },
  "erp.inventory.adjust_stock": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    required: ["sku", "delta", "reason"],
    properties: {
      sku: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      delta: { type: "integer", minimum: -500, maximum: 500, not: { const: 0 } },
      reason: { type: "string", minLength: 1, maxLength: 256 },
    },
  },
  "erp.inventory.rollback_adjustment": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    required: ["target_idempotency_key", "reason"],
    properties: {
      target_idempotency_key: { type: "string", minLength: 8, maxLength: 128 },
      reason: { type: "string", minLength: 1, maxLength: 256 },
    },
  },
  "erp.pricing.override": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    required: ["sku", "new_price_cents", "reason"],
    properties: {
      sku: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      new_price_cents: { type: "integer", minimum: 1, maximum: 10_000_000 },
      reason: { type: "string", minLength: 1, maxLength: 256 },
    },
  },
  "erp.inventory.transfer_interbranch": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    required: ["sku", "from_branch", "to_branch", "quantity", "reason"],
    properties: {
      sku: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      from_branch: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
      to_branch: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
      quantity: { type: "integer", minimum: 1, maximum: 10_000 },
      reason: { type: "string", minLength: 1, maxLength: 256 },
    },
  },
  "health.supplies.lookup": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: {
      supply_code: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      category: { type: "string", enum: ["medication", "consumable", "diagnostic"] },
      controlled_only: { type: "boolean" },
      limit: { type: "integer", minimum: 1, maximum: 100 },
    },
  },
  "health.metrics.summary": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    properties: {
      from_date: { type: "string", format: "date" },
      to_date: { type: "string", format: "date" },
      limit: { type: "integer", minimum: 1, maximum: 90 },
    },
  },
  "health.supplies.adjust_stock": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    oneOf: [
      {
        type: "object",
        additionalProperties: false,
        required: ["supply_code", "delta", "reason"],
        properties: {
          action: { const: "adjust" },
          supply_code: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
          delta: { type: "integer", minimum: -500, maximum: 500, not: { const: 0 } },
          reason: { type: "string", minLength: 1, maxLength: 256 },
        },
      },
      {
        type: "object",
        additionalProperties: false,
        required: ["action", "target_idempotency_key", "reason"],
        properties: {
          action: { const: "rollback" },
          target_idempotency_key: { type: "string", minLength: 8, maxLength: 128 },
          reason: { type: "string", minLength: 1, maxLength: 256 },
        },
      },
    ],
  },
  "health.formulary.transfer": {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    type: "object",
    additionalProperties: false,
    required: ["supply_code", "from_unit_id", "to_unit_id", "quantity", "reason"],
    properties: {
      supply_code: { type: "string", minLength: 1, maxLength: 64, pattern: SKU_PATTERN },
      from_unit_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
      to_unit_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
      quantity: { type: "integer", minimum: 1, maximum: 10_000 },
      reason: { type: "string", minLength: 1, maxLength: 256 },
    },
  },
});

const rollbackEndpointSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["branch_id", "idempotency_key", "target_idempotency_key", "reason"],
  properties: {
    invocation_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/uuid" },
    tenant_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/tenant_id" },
    branch_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
    tool_name: {
      type: "string",
      enum: ["erp.inventory.rollback_adjustment", "health.supplies.adjust_stock"],
    },
    idempotency_key: { type: "string", minLength: 8, maxLength: 128 },
    target_idempotency_key: { type: "string", minLength: 8, maxLength: 128 },
    reason: { type: "string", minLength: 1, maxLength: 256 },
    shadow_mode: { type: "boolean" },
  },
} as const;

const mcpJsonRpcRequestSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["jsonrpc", "id", "method"],
  properties: {
    jsonrpc: { const: "2.0" },
    id: {
      oneOf: [
        { type: "string", minLength: 1, maxLength: 128 },
        { type: "integer" },
      ],
    },
    method: { type: "string", minLength: 1, maxLength: 64 },
    params: { type: "object" },
  },
} as const;

const mcpToolsCallParamsSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  additionalProperties: false,
  required: ["name", "arguments"],
  properties: {
    name: { type: "string", minLength: 1, maxLength: 128 },
    arguments: { type: "object" },
    branch_id: { $ref: "https://odin.local/schemas/common.schema.json#/$defs/branch_id" },
    idempotency_key: { type: ["string", "null"], minLength: 8, maxLength: 128 },
    hitl_approval_id: { type: ["string", "null"], format: "uuid" },
    shadow_mode: { type: "boolean" },
    // Explicitly allow _meta in transport schema ONLY so we can verify/ignore it deterministically
    // without breaking strict MCP clients; auth/routing NEVER reads _meta or clientInfo.
    _meta: { type: "object" },
  },
} as const;

const compiledToolValidators = new Map<KnownToolName, ValidateFunction>();
for (const [toolName, schema] of Object.entries(TOOL_ARGUMENT_SCHEMAS) as Array<
  [KnownToolName, Record<string, unknown>]
>) {
  compiledToolValidators.set(toolName, ajv.compile(schema));
}

const validateRollbackEndpointFn = ajv.compile(rollbackEndpointSchema);
const validateMcpRpcFn = ajv.compile(mcpJsonRpcRequestSchema);
const validateMcpToolsCallParamsFn = ajv.compile(mcpToolsCallParamsSchema);

function formatErrors(fn: ValidateFunction): string[] {
  return (fn.errors ?? []).map((err) => `${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
}

export interface InventoryLookupArgs {
  sku?: string;
  category?: string;
  limit?: number;
}

export interface SalesSummaryArgs {
  business_date?: string;
  from_date?: string;
  to_date?: string;
  limit?: number;
}

export interface DocsSearchArgs {
  query?: string;
  doc_code?: string;
  query_embedding?: number[];
  limit?: number;
}

export interface DocsIngestChunk {
  chunk_index: number;
  doc_code: string;
  title: string;
  content: string;
  embedding: number[];
  injection_flagged: boolean;
}

export interface DocsIngestUploadArgs {
  action?: "ingest";
  doc_code_prefix: string;
  title: string;
  source_filename: string;
  file_type: "pdf" | "csv" | "xlsx" | "txt" | "md";
  required_tier: 1 | 2 | 3;
  classification: "operational" | "branch_confidential" | "hq_restricted";
  reason: string;
  chunks: DocsIngestChunk[];
}

export interface DocsIngestRollbackArgs {
  action: "rollback";
  target_idempotency_key: string;
  reason: string;
}

export type DocsIngestArgs = DocsIngestUploadArgs | DocsIngestRollbackArgs;

export interface AdjustStockArgs {
  sku: string;
  delta: number;
  reason: string;
}

export interface RollbackAdjustmentArgs {
  target_idempotency_key: string;
  reason: string;
}

export interface PricingOverrideArgs {
  sku: string;
  new_price_cents: number;
  reason: string;
}

export interface TransferInterbranchArgs {
  sku: string;
  from_branch: string;
  to_branch: string;
  quantity: number;
  reason: string;
}

export interface HealthSuppliesLookupArgs {
  supply_code?: string;
  category?: "medication" | "consumable" | "diagnostic";
  controlled_only?: boolean;
  limit?: number;
}

export interface HealthMetricsSummaryArgs {
  from_date?: string;
  to_date?: string;
  limit?: number;
}

export interface HealthSupplyAdjustUploadArgs {
  action?: "adjust";
  supply_code: string;
  delta: number;
  reason: string;
}

export interface HealthSupplyAdjustRollbackArgs {
  action: "rollback";
  target_idempotency_key: string;
  reason: string;
}

export type HealthSupplyAdjustArgs = HealthSupplyAdjustUploadArgs | HealthSupplyAdjustRollbackArgs;

export interface HealthFormularyTransferArgs {
  supply_code: string;
  from_unit_id: string;
  to_unit_id: string;
  quantity: number;
  reason: string;
}

export interface RollbackEndpointRequest {
  invocation_id?: string;
  tenant_id?: string;
  branch_id: string;
  tool_name?: "erp.inventory.rollback_adjustment" | "health.supplies.adjust_stock";
  idempotency_key: string;
  target_idempotency_key: string;
  reason: string;
  shadow_mode?: boolean;
}

export interface McpJsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpToolsCallParams {
  name: string;
  arguments: Record<string, unknown>;
  branch_id?: string;
  idempotency_key?: string | null;
  hitl_approval_id?: string | null;
  shadow_mode?: boolean;
  _meta?: Record<string, unknown>;
}

export interface ToolArgumentMap {
  "erp.inventory.lookup": InventoryLookupArgs;
  "erp.sales.summary": SalesSummaryArgs;
  "erp.docs.search": DocsSearchArgs;
  "erp.docs.ingest": DocsIngestArgs;
  "erp.inventory.adjust_stock": AdjustStockArgs;
  "erp.inventory.rollback_adjustment": RollbackAdjustmentArgs;
  "erp.pricing.override": PricingOverrideArgs;
  "erp.inventory.transfer_interbranch": TransferInterbranchArgs;
  "health.supplies.lookup": HealthSuppliesLookupArgs;
  "health.metrics.summary": HealthMetricsSummaryArgs;
  "health.supplies.adjust_stock": HealthSupplyAdjustArgs;
  "health.formulary.transfer": HealthFormularyTransferArgs;
}

const EXPECTED_TIER_CLASSIFICATION: Readonly<Record<1 | 2 | 3, string>> = Object.freeze({
  1: "operational",
  2: "branch_confidential",
  3: "hq_restricted",
});

export function validateToolArguments<K extends KnownToolName>(
  toolName: K,
  args: unknown,
): ValidationResult<ToolArgumentMap[K]> {
  const fn = compiledToolValidators.get(toolName);
  if (!fn) {
    return { ok: false, errors: [`No argument validator for tool '${toolName}'`] };
  }
  if (!fn(args)) {
    return { ok: false, errors: formatErrors(fn) };
  }

  if (toolName === "erp.docs.search") {
    const rec = args as DocsSearchArgs;
    if (rec.query_embedding !== undefined) {
      for (let i = 0; i < rec.query_embedding.length; i += 1) {
        const val = rec.query_embedding[i];
        if (typeof val !== "number" || !Number.isFinite(val)) {
          return {
            ok: false,
            errors: [`/query_embedding/${i}: must be a finite number`],
          };
        }
      }
    }
  }

  if (toolName === "erp.docs.ingest") {
    const rec = args as DocsIngestArgs;
    if (rec.action !== "rollback") {
      if (EXPECTED_TIER_CLASSIFICATION[rec.required_tier] !== rec.classification) {
        return {
          ok: false,
          errors: [
            `/classification: classification '${rec.classification}' mismatches required_tier ${rec.required_tier}`,
          ],
        };
      }
      const seenCodes = new Set<string>();
      for (let cIdx = 0; cIdx < rec.chunks.length; cIdx += 1) {
        const chunk = rec.chunks[cIdx]!;
        if (seenCodes.has(chunk.doc_code)) {
          return {
            ok: false,
            errors: [`/chunks/${cIdx}/doc_code: duplicate doc_code '${chunk.doc_code}' in batch`],
          };
        }
        seenCodes.add(chunk.doc_code);
        for (let eIdx = 0; eIdx < chunk.embedding.length; eIdx += 1) {
          const val = chunk.embedding[eIdx];
          if (typeof val !== "number" || !Number.isFinite(val)) {
            return {
              ok: false,
              errors: [`/chunks/${cIdx}/embedding/${eIdx}: must be a finite number`],
            };
          }
        }
      }
    }
  }

  if (toolName === "erp.inventory.transfer_interbranch") {
    const rec = args as TransferInterbranchArgs;
    if (rec.from_branch === rec.to_branch) {
      return {
        ok: false,
        errors: ["/to_branch: to_branch must differ from from_branch"],
      };
    }
  }

  if (toolName === "health.formulary.transfer") {
    const rec = args as HealthFormularyTransferArgs;
    if (rec.from_unit_id === rec.to_unit_id) {
      return {
        ok: false,
        errors: ["/to_unit_id: to_unit_id must differ from from_unit_id"],
      };
    }
  }

  return { ok: true, value: args as ToolArgumentMap[K] };
}

export function validateRollbackEndpointInput(
  input: unknown,
): ValidationResult<RollbackEndpointRequest> {
  if (!validateRollbackEndpointFn(input)) {
    return { ok: false, errors: formatErrors(validateRollbackEndpointFn) };
  }
  return { ok: true, value: input as RollbackEndpointRequest };
}

export function validateMcpJsonRpcInput(input: unknown): ValidationResult<McpJsonRpcRequest> {
  if (!validateMcpRpcFn(input)) {
    return { ok: false, errors: formatErrors(validateMcpRpcFn) };
  }
  return { ok: true, value: input as McpJsonRpcRequest };
}

export function validateMcpToolsCallParams(
  input: unknown,
): ValidationResult<McpToolsCallParams> {
  if (!validateMcpToolsCallParamsFn(input)) {
    return { ok: false, errors: formatErrors(validateMcpToolsCallParamsFn) };
  }
  return { ok: true, value: input as McpToolsCallParams };
}
