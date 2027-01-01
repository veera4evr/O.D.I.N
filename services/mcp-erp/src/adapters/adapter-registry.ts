import { getToolManifest, type KnownToolName, type RiskClass, type Sector } from "@odin/contracts";
import { RiskGateError } from "../risk-gate/errors.js";
import { HealthcareErpAdapter } from "./healthcare-adapter.js";
import { RetailErpAdapter } from "./retail-adapter.js";
import type { ErpAdapter } from "./types.js";

/**
 * Universal Multi-Sector Adapter Registry dispatching strictly from the
 * verified tenant `sector` stored in PostgreSQL `org_tenants`.
 */
export class ErpAdapterRegistry {
  private readonly adapters = new Map<Sector, ErpAdapter>();

  constructor(adapters: readonly ErpAdapter[] = [new RetailErpAdapter(), new HealthcareErpAdapter()]) {
    for (const adapter of adapters) {
      this.adapters.set(adapter.sector, adapter);
    }
  }

  getAdapter(sector: Sector): ErpAdapter | null {
    return this.adapters.get(sector) ?? null;
  }

  resolveForTool(params: {
    readonly dbSector: Sector;
    readonly toolName: KnownToolName;
    readonly riskClass: RiskClass;
    readonly hitlApprovalId?: string | null;
  }): ErpAdapter {
    const manifest = getToolManifest(params.toolName);
    if (!manifest) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_UNKNOWN_TOOL",
        message: `Unregistered tool '${params.toolName}'.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: params.toolName,
        riskClass: params.riskClass,
        hitlApprovalId: params.hitlApprovalId ?? null,
      });
    }

    if (manifest.sector !== "shared" && manifest.sector !== params.dbSector) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_SECTOR_MISMATCH",
        message: `Cross-sector execution denied: tenant sector '${params.dbSector}' cannot invoke ${manifest.sector} tool '${params.toolName}'.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: params.toolName,
        riskClass: params.riskClass,
        hitlApprovalId: params.hitlApprovalId ?? null,
      });
    }

    const adapter = this.adapters.get(params.dbSector);
    if (!adapter || !adapter.supports(params.toolName)) {
      throw new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_SECTOR_MISMATCH",
        message: `No registered ERP adapter for sector '${params.dbSector}' supports tool '${params.toolName}'.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: params.toolName,
        riskClass: params.riskClass,
        hitlApprovalId: params.hitlApprovalId ?? null,
      });
    }

    return adapter;
  }
}

export const DEFAULT_ERP_ADAPTER_REGISTRY = new ErpAdapterRegistry();
