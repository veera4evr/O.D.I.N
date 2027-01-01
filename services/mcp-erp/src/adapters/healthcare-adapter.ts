import type { KnownToolName, Sector } from "@odin/contracts";
import type { PoolClient } from "pg";
import { RiskGateError } from "../risk-gate/errors.js";
import {
  simulateHealthFormularyTransferShadow,
  simulateHealthSupplyAdjustShadow,
  simulateHealthSupplyRollbackShadow,
  type ShadowDiffResult,
} from "../shadow/shadow-engine.js";
import type { RlsPostgresStore } from "../store/rls-db.js";
import {
  handleHealthFormularyTransferLive,
  handleHealthMetricsSummary,
  handleHealthSuppliesLookup,
  handleHealthSupplyAdjustLive,
  handleHealthSupplyRollbackLive,
} from "../tools/handlers.js";
import type {
  HealthFormularyTransferArgs,
  HealthMetricsSummaryArgs,
  HealthSuppliesLookupArgs,
  HealthSupplyAdjustArgs,
  HealthSupplyAdjustRollbackArgs,
  HealthSupplyAdjustUploadArgs,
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

const HEALTHCARE_ONLY_TOOLS: readonly KnownToolName[] = [
  "health.supplies.lookup",
  "health.metrics.summary",
  "health.supplies.adjust_stock",
  "health.formulary.transfer",
];

export class HealthcareErpAdapter implements ErpAdapter {
  readonly sector: Sector = "healthcare";
  readonly supportedTools: ReadonlySet<KnownToolName> = new Set([
    ...HEALTHCARE_ONLY_TOOLS,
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
    if (toolName === "health.supplies.lookup") {
      return handleHealthSuppliesLookup(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as HealthSuppliesLookupArgs,
      });
    }
    if (toolName === "health.metrics.summary") {
      return handleHealthMetricsSummary(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        args: ctx.args as unknown as HealthMetricsSummaryArgs,
      });
    }
    if (toolName === "erp.docs.search") {
      return executeSharedDocsClass0(client, ctx);
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Healthcare adapter does not support Class 0 tool '${toolName}'.`,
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
    if (toolName === "health.supplies.adjust_stock") {
      const supplyArgs = ctx.args as unknown as HealthSupplyAdjustArgs;
      return supplyArgs.action === "rollback"
        ? simulateHealthSupplyRollbackShadow(store, client, {
            tenantId: ctx.tenantId,
            branchId: ctx.branchId,
            args: supplyArgs as HealthSupplyAdjustRollbackArgs,
          })
        : simulateHealthSupplyAdjustShadow(store, client, {
            tenantId: ctx.tenantId,
            branchId: ctx.branchId,
            args: supplyArgs as HealthSupplyAdjustUploadArgs,
          });
    }
    if (toolName === "erp.docs.ingest") {
      return simulateSharedDocsShadow(store, client, ctx);
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Healthcare adapter does not support Class 1 tool '${toolName}'.`,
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
    if (toolName === "health.supplies.adjust_stock") {
      const supplyArgs = ctx.args as unknown as HealthSupplyAdjustArgs;
      if (supplyArgs.action === "rollback") {
        const rb = await handleHealthSupplyRollbackLive(client, {
          tenantId: ctx.tenantId,
          branchId: ctx.branchId,
          actorTier: ctx.actorTier,
          idempotencyKey: ctx.idempotencyKey,
          requestHash: ctx.requestHash,
          args: supplyArgs as HealthSupplyAdjustRollbackArgs,
        });
        return { ...rb, isRollback: true };
      }
      const adj = await handleHealthSupplyAdjustLive(client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        actorTier: ctx.actorTier,
        idempotencyKey: ctx.idempotencyKey,
        requestHash: ctx.requestHash,
        args: supplyArgs as HealthSupplyAdjustUploadArgs,
      });
      return { ...adj, isRollback: false };
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Healthcare adapter does not support Class 1 tool '${toolName}'.`,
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
    if (toolName === "health.formulary.transfer") {
      return simulateHealthFormularyTransferShadow(store, client, {
        tenantId: ctx.tenantId,
        actorTier: ctx.actorTier,
        args: ctx.args as unknown as HealthFormularyTransferArgs,
      });
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Healthcare adapter does not support Class 2 tool '${toolName}'.`,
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
    if (toolName === "health.formulary.transfer") {
      return handleHealthFormularyTransferLive(client, {
        tenantId: ctx.tenantId,
        args: ctx.args as unknown as HealthFormularyTransferArgs,
      });
    }
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_SECTOR_MISMATCH",
      message: `Healthcare adapter does not support Class 2 tool '${toolName}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: 2,
    });
  }
}
