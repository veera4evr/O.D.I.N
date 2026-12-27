import type { PoolClient } from "pg";
import { RiskGateError } from "../risk-gate/errors.js";
import {
  getIdempotencyEntryForUpdate,
  getInventoryForUpdate,
  getInventoryReadOnly,
  updateInventoryQuantity,
  updateInventoryUnitPrice,
  upsertTransferredInventory,
} from "../store/erp-repository.js";
import type { RlsPostgresStore } from "../store/rls-db.js";
import type {
  AdjustStockArgs,
  PricingOverrideArgs,
  RollbackAdjustmentArgs,
  TransferInterbranchArgs,
} from "../tools/schemas.js";

export interface ShadowDiffResult {
  readonly simulated: true;
  readonly table: "erp_inventory";
  readonly operation:
    | "adjust_stock"
    | "rollback_adjustment"
    | "pricing_override"
    | "transfer_interbranch";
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
