import type { KnownToolName, Sector } from "@odin/contracts";
import type { PoolClient } from "pg";
import { RiskGateError } from "../risk-gate/errors.js";
import {
  simulateAdjustStockShadow,
  simulatePricingOverrideShadow,
  simulateRollbackAdjustmentShadow,
  simulateTransferInterbranchShadow,
  type ShadowDiffResult,
} from "../shadow/shadow-engine.js";
import type { RlsPostgresStore } from "../store/rls-db.js";
import {
  handleAdjustStockLive,
  handleInventoryLookup,
  handlePricingOverrideLive,
  handleRollbackAdjustmentLive,
  handleSalesSummary,
  handleTransferInterbranchLive,
} from "../tools/handlers.js";
import type {
  AdjustStockArgs,
  InventoryLookupArgs,
  PricingOverrideArgs,
  RollbackAdjustmentArgs,
  SalesSummaryArgs,
  TransferInterbranchArgs,
} from "../tools/schemas.js";
import {
  SHARED_DOC_TOOLS,
  executeSharedDocsClass0,
  executeSharedDocsLive,
  simulateSharedDocsShadow,
} from "./shared-docs-handler.js";
import type {
  AdapterClass0Context,
  AdapterClass1Context,
  AdapterClass1LiveOutcome,
  AdapterClass2Context,
  AdapterClass2LiveOutcome,
  ErpAdapter,
} from "./types.js";

const RETAIL_ONLY_TOOLS: readonly KnownToolName[] = [
  "erp.inventory.lookup",
  "erp.sales.summary",
  "erp.inventory.adjust_stock",
  "erp.inventory.rollback_adjustment",
  "erp.pricing.override",
  "erp.inventory.transfer_interbranch",
];

export class RetailErpAdapter implements ErpAdapter {
  readonly sector: Sector = "retail";
  readonly supportedTools: ReadonlySet<KnownToolName> = new Set([
    ...RETAIL_ONLY_TOOLS,
    ...SHARED_DOC_TOOLS,
  ]);

  supports(toolName: KnownToolName): boolean {
    return this.supportedTools.has(toolName);
  }

  async executeClass0(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass0Context,
  ): Promise<Record<string, unknown>> {
    if (toolName === "erp.inventory.lookup") {
      return handleInventoryLookup(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as InventoryLookupArgs,
      });
    }
    if (toolName === "erp.sales.summary") {
      return handleSalesSummary(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as SalesSummaryArgs,
      });
    }
    if (toolName === "erp.docs.search") {
      return executeSharedDocsClass0(client, ctx);
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Retail adapter does not support Class 0 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 0,
    });
  }

  async simulateClass1Shadow(
    store: RlsPostgresStore,
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass1Context,
  ): Promise<ShadowDiffResult> {
    if (toolName === "erp.inventory.adjust_stock") {
      return simulateAdjustStockShadow(store, client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as AdjustStockArgs,
      });
    }
    if (toolName === "erp.inventory.rollback_adjustment") {
      return simulateRollbackAdjustmentShadow(store, client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as RollbackAdjustmentArgs,
      });
    }
    if (toolName === "erp.docs.ingest") {
      return simulateSharedDocsShadow(store, client, ctx);
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Retail adapter does not support Class 1 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 1,
    });
  }

  async executeClass1Live(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass1Context,
  ): Promise<AdapterClass1LiveOutcome> {
    if (toolName === "erp.docs.ingest") {
      return executeSharedDocsLive(client, ctx);
    }
    if (toolName === "erp.inventory.adjust_stock") {
      const outcome = await handleAdjustStockLive(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        actorTier: ctx.actorTier,
        idempotencyKey: ctx.idempotencyKey,
        requestHash: ctx.requestHash,
        args: ctx.args as unknown as AdjustStockArgs,
      });
      return { ...outcome, isRollback: false };
    }
    if (toolName === "erp.inventory.rollback_adjustment") {
      const outcome = await handleRollbackAdjustmentLive(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        actorTier: ctx.actorTier,
        idempotencyKey: ctx.idempotencyKey,
        requestHash: ctx.requestHash,
        args: ctx.args as unknown as RollbackAdjustmentArgs,
      });
      return { ...outcome, isRollback: true };
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Retail adapter does not support Class 1 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 1,
    });
  }

  async simulateClass2Shadow(
    store: RlsPostgresStore,
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass2Context,
  ): Promise<ShadowDiffResult> {
    if (toolName === "erp.pricing.override") {
      return simulatePricingOverrideShadow(store, client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as PricingOverrideArgs,
      });
    }
    if (toolName === "erp.inventory.transfer_interbranch") {
      return simulateTransferInterbranchShadow(store, client, {
        tenantId: ctx.tenantId,
        actorTier: ctx.actorTier,
        args: ctx.args as unknown as TransferInterbranchArgs,
      });
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Retail adapter does not support Class 2 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 2,
    });
  }

  async executeClass2Live(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass2Context,
  ): Promise<AdapterClass2LiveOutcome> {
    if (toolName === "erp.pricing.override") {
      return handlePricingOverrideLive(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as PricingOverrideArgs,
      });
    }
    if (toolName === "erp.inventory.transfer_interbranch") {
      return handleTransferInterbranchLive(client, {
        tenantId: ctx.tenantId,
        args: ctx.args as unknown as TransferInterbranchArgs,
      });
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Retail adapter does not support Class 2 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 2,
    });
  }
}
