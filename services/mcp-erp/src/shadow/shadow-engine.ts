import type { PoolClient } from "pg";
import { RiskGateError } from "../risk-gate/errors.js";
import {
  deleteErpDocumentsByCodes,
  findExistingDocCodes,
  getIdempotencyEntryForUpdate,
  getInventoryForUpdate,
  getInventoryReadOnly,
  getWardSupplyForUpdate,
  getWardSupplyReadOnly,
  insertErpDocumentChunks,
  updateInventoryQuantity,
  updateInventoryUnitPrice,
  updateWardSupplyQuantity,
  upsertTransferredInventory,
  upsertTransferredWardSupply,
} from "../store/erp-repository.js";
import type { RlsPostgresStore } from "../store/rls-db.js";
import type {
  AdjustStockArgs,
  DocsIngestRollbackArgs,
  DocsIngestUploadArgs,
  HealthFormularyTransferArgs,
  HealthSupplyAdjustRollbackArgs,
  HealthSupplyAdjustUploadArgs,
  PricingOverrideArgs,
  RollbackAdjustmentArgs,
  TransferInterbranchArgs,
} from "../tools/schemas.js";

export interface ShadowDiffResult {
  readonly simulated: true;
  readonly table: "erp_inventory" | "erp_documents" | "health_ward_supplies";
  readonly operation:
    | "adjust_stock"
    | "rollback_adjustment"
    | "docs_ingest"
    | "docs_ingest_rollback"
    | "pricing_override"
    | "transfer_interbranch"
    | "health_supply_adjust"
    | "health_supply_rollback"
    | "health_formulary_transfer";
  readonly before: Record<string, unknown>;
  readonly after: Record<string, unknown>;
  readonly delta: Record<string, unknown>;
}

/**
 * Simulates Class 1 & Class 2 mutations inside a PostgreSQL SAVEPOINT and rolls back
 * to the savepoint so PostgreSQL RLS, CHECK constraints, and computed row images are
 * verified with ZERO live ERP table mutation.
 */
export async function simulateAdjustStockShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: AdjustStockArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_adjust_stock", async () => {
    const current = await getInventoryForUpdate(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: params.args.sku,
    });
    if (!current) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SKU_NOT_FOUND",
        message: `SKU '${params.args.sku}' not found in branch '${params.branchId}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "ERROR",
        toolName: "erp.inventory.adjust_stock",
        riskClass: 1,
      });
    }

    const nextQuantity = current.quantity + params.args.delta;
    if (nextQuantity < 0) {
      throw new RiskGateError({
        statusCode: 422,
        errorCode: "NEGATIVE_STOCK_FORBIDDEN",
        message: `Adjustment delta ${params.args.delta} would result in negative quantity (${nextQuantity}) for '${params.args.sku}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "erp.inventory.adjust_stock",
        riskClass: 1,
      });
    }

    const updated = await updateInventoryQuantity(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: params.args.sku,
      nextQuantity,
    });

    return {
      simulated: true,
      table: "erp_inventory",
      operation: "adjust_stock",
      before: {
        branch_id: current.branch_id,
        sku: current.sku,
        quantity: current.quantity,
        unit_price_cents: current.unit_price_cents,
      },
      after: {
        branch_id: updated.branch_id,
        sku: updated.sku,
        quantity: updated.quantity,
        unit_price_cents: updated.unit_price_cents,
      },
      delta: {
        quantity: updated.quantity - current.quantity,
      },
    };
  });
}

export async function simulateRollbackAdjustmentShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: RollbackAdjustmentArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_rollback", async () => {
    const targetLedger = await getIdempotencyEntryForUpdate(client, {
      tenantId: params.tenantId,
      toolName: "erp.inventory.adjust_stock",
      idempotencyKey: params.args.target_idempotency_key,
    });
    if (!targetLedger) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "ROLLBACK_TARGET_NOT_FOUND",
        message: `No Class 1 adjustment found for idempotency_key '${params.args.target_idempotency_key}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }
    if (targetLedger.status !== "APPLIED") {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ALREADY_ROLLED_BACK",
        message: `Target adjustment '${params.args.target_idempotency_key}' has status '${targetLedger.status}' and cannot be rolled back.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }
    if (targetLedger.branch_id !== params.branchId) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_CROSS_BRANCH",
        message: "Target adjustment belongs to a different branch.",
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }

    const preSku = String(targetLedger.pre_image?.sku ?? "");
    const preQty = Number(targetLedger.pre_image?.quantity);
    const postQty = Number(targetLedger.post_image?.quantity);
    if (!preSku || !Number.isInteger(preQty) || !Number.isInteger(postQty)) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "CORRUPT_LEDGER_IMAGE",
        message: "Target idempotency_ledger entry lacks valid pre_image/post_image.",
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }

    const current = await getInventoryForUpdate(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: preSku,
    });
    if (!current) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SKU_NOT_FOUND",
        message: `SKU '${preSku}' not found in branch '${params.branchId}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }
    if (current.quantity !== postQty) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ROLLBACK_STOCK_DRIFT",
        message: `Live stock (${current.quantity}) drifted from recorded post_image (${postQty}) for '${preSku}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "erp.inventory.rollback_adjustment",
        riskClass: 1,
      });
    }

    const restored = await updateInventoryQuantity(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: preSku,
      nextQuantity: preQty,
    });

    return {
      simulated: true,
      table: "erp_inventory",
      operation: "rollback_adjustment",
      before: {
        branch_id: current.branch_id,
        sku: current.sku,
        quantity: current.quantity,
      },
      after: {
        branch_id: restored.branch_id,
        sku: restored.sku,
        quantity: restored.quantity,
      },
      delta: {
        quantity: restored.quantity - current.quantity,
      },
    };
  });
}

export async function simulatePricingOverrideShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: PricingOverrideArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_pricing_override", async () => {
    const current = await getInventoryForUpdate(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: params.args.sku,
    });
    if (!current) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SKU_NOT_FOUND",
        message: `SKU '${params.args.sku}' not found in branch '${params.branchId}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "ERROR",
        toolName: "erp.pricing.override",
        riskClass: 2,
      });
    }
    if (current.unit_price_cents === params.args.new_price_cents) {
      throw new RiskGateError({
        statusCode: 422,
        errorCode: "NO_OP_PRICE_OVERRIDE",
        message: `SKU '${params.args.sku}' already has unit_price_cents=${current.unit_price_cents}.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "erp.pricing.override",
        riskClass: 2,
      });
    }

    const updated = await updateInventoryUnitPrice(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      sku: params.args.sku,
      newPriceCents: params.args.new_price_cents,
    });

    return {
      simulated: true,
      table: "erp_inventory",
      operation: "pricing_override",
      before: {
        branch_id: current.branch_id,
        sku: current.sku,
        unit_price_cents: current.unit_price_cents,
      },
      after: {
        branch_id: updated.branch_id,
        sku: updated.sku,
        unit_price_cents: updated.unit_price_cents,
      },
      delta: {
        unit_price_cents: updated.unit_price_cents - current.unit_price_cents,
      },
    };
  });
}

export async function simulateTransferInterbranchShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly actorTier: 2 | 3;
    readonly args: TransferInterbranchArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_transfer_interbranch", async () => {
    const sourceBefore = await getInventoryForUpdate(client, {
      tenantId: params.tenantId,
      branchId: params.args.from_branch,
      sku: params.args.sku,
    });
    if (!sourceBefore) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SKU_NOT_FOUND",
        message: `Source SKU '${params.args.sku}' not found in branch '${params.args.from_branch}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "ERROR",
        toolName: "erp.inventory.transfer_interbranch",
        riskClass: 2,
      });
    }
    if (sourceBefore.quantity < params.args.quantity) {
      throw new RiskGateError({
        statusCode: 422,
        errorCode: "INSUFFICIENT_STOCK",
        message: `Insufficient stock in '${params.args.from_branch}' for '${params.args.sku}': have ${sourceBefore.quantity}, requested ${params.args.quantity}.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "erp.inventory.transfer_interbranch",
        riskClass: 2,
      });
    }

    const sourceAfter = await updateInventoryQuantity(client, {
      tenantId: params.tenantId,
      branchId: params.args.from_branch,
      sku: params.args.sku,
      nextQuantity: sourceBefore.quantity - params.args.quantity,
    });

    // Under Tier 2 RLS, destination branch inventory is hidden; under Tier 3 RLS with both
    // branches authorized, compute exact destination before/after via SAVEPOINT upsert.
    const destBefore = await getInventoryReadOnly(client, {
      tenantId: params.tenantId,
      branchId: params.args.to_branch,
      sku: params.args.sku,
    });

    let destAfterQty: number | null = null;
    let rlsRedacted = true;
    if (params.actorTier === 3) {
      const destUpdated = await upsertTransferredInventory(client, {
        tenantId: params.tenantId,
        targetBranchId: params.args.to_branch,
        sourceTemplate: sourceBefore,
        addedQuantity: params.args.quantity,
      });
      destAfterQty = destUpdated.quantity;
      rlsRedacted = false;
    }

    return {
      simulated: true,
      table: "erp_inventory",
      operation: "transfer_interbranch",
      before: {
        sku: params.args.sku,
        from_branch: {
          branch_id: sourceBefore.branch_id,
          quantity: sourceBefore.quantity,
        },
        to_branch: {
          branch_id: params.args.to_branch,
          quantity: destBefore ? destBefore.quantity : null,
          rls_redacted: rlsRedacted,
        },
      },
      after: {
        sku: params.args.sku,
        from_branch: {
          branch_id: sourceAfter.branch_id,
          quantity: sourceAfter.quantity,
        },
        to_branch: {
          branch_id: params.args.to_branch,
          quantity: destAfterQty,
          rls_redacted: rlsRedacted,
        },
      },
      delta: {
        from_branch_quantity: -params.args.quantity,
        to_branch_quantity: params.args.quantity,
      },
    };
  });
}

function isUniqueViolation(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    "code" in err &&
    (err as { code?: unknown }).code === "23505"
  );
}

export async function simulateDocsIngestShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly args: DocsIngestUploadArgs;
  },
): Promise<ShadowDiffResult> {
  if (params.args.required_tier > params.actorTier) {
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_TIER_INSUFFICIENT",
      message: `Tier ${params.actorTier} principal cannot ingest document with required_tier=${params.args.required_tier} (${params.args.classification}).`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName: "erp.docs.ingest",
      riskClass: 1,
    });
  }

  return store.withSavepoint(client, "sp_shadow_docs_ingest", async () => {
    const docCodes = params.args.chunks.map((c) => c.doc_code);
    const existing = await findExistingDocCodes(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      docCodes,
    });
    if (existing.length > 0) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "DOC_CODE_CONFLICT",
        message: `Document doc_code(s) already exist in branch '${params.branchId}': ${existing.join(", ")}`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }

    let inserted;
    try {
      inserted = await insertErpDocumentChunks(client, {
        tenantId: params.tenantId,
        branchId: params.branchId,
        requiredTier: params.args.required_tier,
        classification: params.args.classification,
        chunks: params.args.chunks,
      });
    } catch (err) {
      if (isUniqueViolation(err)) {
        throw new RiskGateError({
          statusCode: 409,
          errorCode: "DOC_CODE_CONFLICT",
          message: `One or more doc_codes already exist in branch '${params.branchId}'.`,
          auditEventType: "TOOL_EXECUTION",
          auditVerdict: "DENY",
          toolName: "erp.docs.ingest",
          riskClass: 1,
        });
      }
      throw err;
    }

    const sampleChunks = params.args.chunks.slice(0, 3).map((chunk) => ({
      chunk_index: chunk.chunk_index,
      doc_code: chunk.doc_code,
      title: chunk.title,
      content_preview: chunk.content.slice(0, 180),
      injection_flagged: chunk.injection_flagged,
    }));

    return {
      simulated: true,
      table: "erp_documents",
      operation: "docs_ingest",
      before: {
        branch_id: params.branchId,
        existing_doc_count: 0,
        doc_codes: [],
      },
      after: {
        branch_id: params.branchId,
        doc_code_prefix: params.args.doc_code_prefix,
        source_filename: params.args.source_filename,
        file_type: params.args.file_type,
        required_tier: params.args.required_tier,
        classification: params.args.classification,
        chunk_count: inserted.length,
        doc_codes: inserted.map((r) => r.doc_code),
        sample_chunks: sampleChunks,
      },
      delta: {
        chunk_count: inserted.length,
      },
    };
  });
}

export async function simulateDocsRollbackShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly args: DocsIngestRollbackArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_docs_rollback", async () => {
    const targetLedger = await getIdempotencyEntryForUpdate(client, {
      tenantId: params.tenantId,
      toolName: "erp.docs.ingest",
      idempotencyKey: params.args.target_idempotency_key,
    });
    if (!targetLedger) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "ROLLBACK_TARGET_NOT_FOUND",
        message: `No erp.docs.ingest entry found for idempotency_key '${params.args.target_idempotency_key}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }
    if (targetLedger.branch_id !== params.branchId) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_CROSS_BRANCH",
        message: `Target ingestion belongs to branch '${targetLedger.branch_id}', not '${params.branchId}'.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }
    if (targetLedger.status !== "APPLIED") {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ALREADY_ROLLED_BACK",
        message: `Target ingestion '${params.args.target_idempotency_key}' has status '${targetLedger.status}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }

    const reqTier = Number(targetLedger.post_image?.required_tier ?? 2);
    if (reqTier > params.actorTier) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_TIER_INSUFFICIENT",
        message: `Tier ${params.actorTier} cannot roll back Tier ${reqTier} document ingestion.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }

    const rawCodes = targetLedger.post_image?.inserted_doc_codes;
    const docCodes = Array.isArray(rawCodes) ? rawCodes.map(String) : [];
    const deleted = await deleteErpDocumentsByCodes(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      docCodes,
    });
    if (deleted.length !== docCodes.length) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ROLLBACK_DOC_DRIFT",
        message: `Expected ${docCodes.length} ingested doc chunks for rollback, found ${deleted.length}.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }

    return {
      simulated: true,
      table: "erp_documents",
      operation: "docs_ingest_rollback",
      before: {
        branch_id: params.branchId,
        chunk_count: docCodes.length,
        doc_codes: docCodes,
      },
      after: {
        branch_id: params.branchId,
        chunk_count: 0,
        doc_codes: [],
      },
      delta: {
        chunk_count: -docCodes.length,
      },
    };
  });
}

// ============================================================================
// Healthcare Sector SAVEPOINT Shadow Simulators (Zero Live Table Mutation)
// ============================================================================

export async function simulateHealthSupplyAdjustShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: HealthSupplyAdjustUploadArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_health_supply_adjust", async () => {
    const current = await getWardSupplyForUpdate(client, {
      tenantId: params.tenantId,
      unitId: params.branchId,
      supplyCode: params.args.supply_code,
    });
    if (!current) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SUPPLY_NOT_FOUND",
        message: `Supply '${params.args.supply_code}' not found in unit '${params.branchId}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "ERROR",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }

    const nextQuantity = current.quantity + params.args.delta;
    if (nextQuantity < 0) {
      throw new RiskGateError({
        statusCode: 422,
        errorCode: "NEGATIVE_STOCK_FORBIDDEN",
        message: `Adjustment delta ${params.args.delta} would result in negative quantity (${nextQuantity}) for '${params.args.supply_code}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }

    const updated = await updateWardSupplyQuantity(client, {
      tenantId: params.tenantId,
      unitId: params.branchId,
      supplyCode: params.args.supply_code,
      nextQuantity,
    });

    return {
      simulated: true,
      table: "health_ward_supplies",
      operation: "health_supply_adjust",
      before: {
        unit_id: current.unit_id,
        supply_code: current.supply_code,
        quantity: current.quantity,
        controlled_substance: current.controlled_substance,
      },
      after: {
        unit_id: updated.unit_id,
        supply_code: updated.supply_code,
        quantity: updated.quantity,
        controlled_substance: updated.controlled_substance,
      },
      delta: {
        quantity: updated.quantity - current.quantity,
      },
    };
  });
}

export async function simulateHealthSupplyRollbackShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: HealthSupplyAdjustRollbackArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_health_supply_rollback", async () => {
    const targetLedger = await getIdempotencyEntryForUpdate(client, {
      tenantId: params.tenantId,
      toolName: "health.supplies.adjust_stock",
      idempotencyKey: params.args.target_idempotency_key,
    });
    if (!targetLedger) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "ROLLBACK_TARGET_NOT_FOUND",
        message: `No health.supplies.adjust_stock entry found for idempotency_key '${params.args.target_idempotency_key}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }
    if (targetLedger.status !== "APPLIED") {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ALREADY_ROLLED_BACK",
        message: `Target supply adjustment '${params.args.target_idempotency_key}' has status '${targetLedger.status}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }
    if (targetLedger.branch_id !== params.branchId) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_CROSS_BRANCH",
        message: "Target supply adjustment belongs to a different clinical unit.",
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }

    const preCode = String(targetLedger.pre_image?.supply_code ?? "");
    const preQty = Number(targetLedger.pre_image?.quantity);
    const postQty = Number(targetLedger.post_image?.quantity);
    if (!preCode || !Number.isInteger(preQty) || !Number.isInteger(postQty)) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "CORRUPT_LEDGER_IMAGE",
        message: "Target idempotency_ledger row lacks valid supply pre_image/post_image.",
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }

    const current = await getWardSupplyForUpdate(client, {
      tenantId: params.tenantId,
      unitId: params.branchId,
      supplyCode: preCode,
    });
    if (!current) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SUPPLY_NOT_FOUND",
        message: `Supply '${preCode}' not found in unit '${params.branchId}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "ERROR",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }
    if (current.quantity !== postQty) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "ROLLBACK_STOCK_DRIFT",
        message: `Live supply quantity (${current.quantity}) drifted from recorded post_image (${postQty}) for '${preCode}'.`,
        auditEventType: "CLASS1_ROLLBACK",
        auditVerdict: "DENY",
        toolName: "health.supplies.adjust_stock",
        riskClass: 1,
      });
    }

    const restored = await updateWardSupplyQuantity(client, {
      tenantId: params.tenantId,
      unitId: params.branchId,
      supplyCode: preCode,
      nextQuantity: preQty,
    });

    return {
      simulated: true,
      table: "health_ward_supplies",
      operation: "health_supply_rollback",
      before: {
        unit_id: current.unit_id,
        supply_code: current.supply_code,
        quantity: current.quantity,
      },
      after: {
        unit_id: restored.unit_id,
        supply_code: restored.supply_code,
        quantity: restored.quantity,
      },
      delta: {
        quantity: restored.quantity - current.quantity,
      },
    };
  });
}

export async function simulateHealthFormularyTransferShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly actorTier: 2 | 3;
    readonly args: HealthFormularyTransferArgs;
  },
): Promise<ShadowDiffResult> {
  return store.withSavepoint(client, "sp_shadow_health_formulary_transfer", async () => {
    const sourceBefore = await getWardSupplyForUpdate(client, {
      tenantId: params.tenantId,
      unitId: params.args.from_unit_id,
      supplyCode: params.args.supply_code,
    });
    if (!sourceBefore) {
      throw new RiskGateError({
        statusCode: 404,
        errorCode: "SUPPLY_NOT_FOUND",
        message: `Source supply '${params.args.supply_code}' not found in unit '${params.args.from_unit_id}'.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "ERROR",
        toolName: "health.formulary.transfer",
        riskClass: 2,
      });
    }
    if (sourceBefore.quantity < params.args.quantity) {
      throw new RiskGateError({
        statusCode: 422,
        errorCode: "INSUFFICIENT_STOCK",
        message: `Insufficient formulary stock in '${params.args.from_unit_id}' for '${params.args.supply_code}': have ${sourceBefore.quantity}, requested ${params.args.quantity}.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "health.formulary.transfer",
        riskClass: 2,
      });
    }

    const sourceAfter = await updateWardSupplyQuantity(client, {
      tenantId: params.tenantId,
      unitId: params.args.from_unit_id,
      supplyCode: params.args.supply_code,
      nextQuantity: sourceBefore.quantity - params.args.quantity,
    });

    const destBefore = await getWardSupplyReadOnly(client, {
      tenantId: params.tenantId,
      unitId: params.args.to_unit_id,
      supplyCode: params.args.supply_code,
    });

    let destAfterQty: number | null = null;
    let rlsRedacted = true;
    if (params.actorTier === 3) {
      const destUpdated = await upsertTransferredWardSupply(client, {
        tenantId: params.tenantId,
        targetUnitId: params.args.to_unit_id,
        sourceTemplate: sourceBefore,
        addedQuantity: params.args.quantity,
      });
      destAfterQty = destUpdated.quantity;
      rlsRedacted = false;
    }

    return {
      simulated: true,
      table: "health_ward_supplies",
      operation: "health_formulary_transfer",
      before: {
        supply_code: params.args.supply_code,
        controlled_substance: sourceBefore.controlled_substance,
        from_unit: {
          unit_id: sourceBefore.unit_id,
          quantity: sourceBefore.quantity,
        },
        to_unit: {
          unit_id: params.args.to_unit_id,
          quantity: destBefore ? destBefore.quantity : null,
          rls_redacted: rlsRedacted,
        },
      },
      after: {
        supply_code: params.args.supply_code,
        controlled_substance: sourceBefore.controlled_substance,
        from_unit: {
          unit_id: sourceAfter.unit_id,
          quantity: sourceAfter.quantity,
        },
        to_unit: {
          unit_id: params.args.to_unit_id,
          quantity: destAfterQty,
          rls_redacted: rlsRedacted,
        },
      },
      delta: {
        from_unit_quantity: -params.args.quantity,
        to_unit_quantity: params.args.quantity,
      },
    };
  });
}
