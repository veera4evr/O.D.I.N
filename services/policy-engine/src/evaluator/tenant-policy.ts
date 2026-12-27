import type { TenantPolicyState } from "./types.js";

export const SYSTEM_AUDIT_TENANT = "tenant_system";
export const SYSTEM_AUDIT_BRANCH = "branch_system";

interface TenantDefinition {
  readonly tenant_id: string;
  readonly branches: readonly string[];
}

const PHASE1_TENANT_DEFINITIONS: readonly TenantDefinition[] = Object.freeze([
  Object.freeze({
    tenant_id: "tenant_retail_01",
    branches: Object.freeze(["branch_north", "branch_south"]),
  }),
  Object.freeze({
    tenant_id: "tenant_canary_02",
    branches: Object.freeze(["branch_east"]),
  }),
]);

export class TenantPolicyStore {
  private readonly tenants = new Map<string, TenantPolicyState>();
  private readonly branchToTenant = new Map<string, string>();
  private readonly defaultShadowMode: boolean;

  constructor(defaultShadowMode = true) {
    this.defaultShadowMode = defaultShadowMode;
    for (const def of PHASE1_TENANT_DEFINITIONS) {
      this.tenants.set(def.tenant_id, {
        tenant_id: def.tenant_id,
        branches: def.branches,
        shadow_mode: defaultShadowMode,
      });
      for (const branchId of def.branches) {
        this.branchToTenant.set(branchId, def.tenant_id);
      }
    }
  }

  getTenant(tenantId: string): TenantPolicyState | null {
    const found = this.tenants.get(tenantId);
    return found ? { ...found, branches: [...found.branches] } : null;
  }

  hasTenant(tenantId: string): boolean {
    return this.tenants.has(tenantId);
  }

  isBranchInTenant(tenantId: string, branchId: string): boolean {
    const tenant = this.tenants.get(tenantId);
    if (!tenant) {
      return false;
    }
    return tenant.branches.includes(branchId);
  }

  findBranchOwner(branchId: string): string | null {
    return this.branchToTenant.get(branchId) ?? null;
  }

  getShadowMode(tenantId: string): boolean {
    const tenant = this.tenants.get(tenantId);
    // Fail-closed: unknown tenants are always treated as Shadow Mode ON.
    return tenant ? tenant.shadow_mode : true;
  }

  setShadowMode(tenantId: string, shadowMode: boolean): { previous: boolean; current: boolean } {
    const tenant = this.tenants.get(tenantId);
    if (!tenant) {
      throw new Error(`FAIL_CLOSED: unknown tenant '${tenantId}'`);
    }
    const previous = tenant.shadow_mode;
    tenant.shadow_mode = shadowMode;
    return { previous, current: tenant.shadow_mode };
  }

  resetDefaults(): void {
    for (const tenant of this.tenants.values()) {
      tenant.shadow_mode = this.defaultShadowMode;
    }
  }
}
