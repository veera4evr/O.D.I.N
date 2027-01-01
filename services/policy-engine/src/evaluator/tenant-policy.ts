import pg from "pg";
import type { PolicyPrincipal, Sector, Tier } from "@odin/contracts";
import { createPoolConfig } from "../audit/audit-writer.js";
import { isValidNonEmptyIdFormat, isValidTenantOrBranchFormat } from "./request-validators.js";
import type {
  IdpPrincipalAuthRecord,
  OrgChartResolution,
  OrgPrincipalRecord,
  OrgUnitRecord,
  TenantPolicyState,
} from "./types.js";

const { Pool } = pg;

export const SYSTEM_AUDIT_TENANT = "tenant_system";
export const SYSTEM_AUDIT_BRANCH = "branch_system";

interface SeedTenantDefinition {
  readonly tenant_id: string;
  readonly display_name: string;
  readonly sector: Sector;
  readonly branches: readonly string[];
  readonly units: readonly OrgUnitRecord[];
}

const DEFAULT_IN_MEMORY_DEFINITIONS: readonly SeedTenantDefinition[] = Object.freeze([
  Object.freeze({
    tenant_id: "tenant_retail_01",
    display_name: "ODIN Retail Chain Corp",
    sector: "retail",
    branches: Object.freeze(["branch_north", "branch_south"]),
    units: Object.freeze([
      {
        tenant_id: "tenant_retail_01",
        unit_id: "branch_north",
        display_name: "North Flagship Store",
        parent_unit_id: null,
        is_active: true,
      },
      {
        tenant_id: "tenant_retail_01",
        unit_id: "branch_south",
        display_name: "South Regional Outlet",
        parent_unit_id: null,
        is_active: true,
      },
    ]),
  }),
  Object.freeze({
    tenant_id: "tenant_canary_02",
    display_name: "Canary Retail Holdings",
    sector: "retail",
    branches: Object.freeze(["branch_east"]),
    units: Object.freeze([
      {
        tenant_id: "tenant_canary_02",
        unit_id: "branch_east",
        display_name: "Canary East Flagship",
        parent_unit_id: null,
        is_active: true,
      },
    ]),
  }),
  Object.freeze({
    tenant_id: "tenant_health_01",
    display_name: "St. Jude Clinical & Pharmacy Network",
    sector: "healthcare",
    branches: Object.freeze(["dept_pharmacy", "dept_ward_a"]),
    units: Object.freeze([
      {
        tenant_id: "tenant_health_01",
        unit_id: "dept_pharmacy",
        display_name: "Central Clinical Pharmacy",
        parent_unit_id: null,
        is_active: true,
      },
      {
        tenant_id: "tenant_health_01",
        unit_id: "dept_ward_a",
        display_name: "Acute Medical Ward A",
        parent_unit_id: "dept_pharmacy",
        is_active: true,
      },
    ]),
  }),
]);

export class TenantPolicyStore {
  private readonly tenants = new Map<string, TenantPolicyState>();
  private readonly branchToTenant = new Map<string, string>();
  private readonly defaultShadowMode: boolean;
  private readonly requireRegisteredPrincipal: boolean;

  constructor(
    defaultShadowMode = true,
    initialStates?: readonly TenantPolicyState[],
    requireRegisteredPrincipal = false,
  ) {
    this.defaultShadowMode = defaultShadowMode;
    this.requireRegisteredPrincipal = requireRegisteredPrincipal;

    if (initialStates !== undefined) {
      for (const state of initialStates) {
        this.tenants.set(state.tenant_id, {
          ...state,
          branches: [...state.branches],
          ...(state.units !== undefined ? { units: [...state.units] } : {}),
          ...(state.principals !== undefined ? { principals: state.principals } : {}),
          ...(state.foreign_branches !== undefined
            ? { foreign_branches: state.foreign_branches }
            : {}),
        });
        for (const branchId of state.branches) {
          this.branchToTenant.set(branchId, state.tenant_id);
        }
        if (state.foreign_branches) {
          for (const foreignBranch of state.foreign_branches) {
            if (!this.branchToTenant.has(foreignBranch)) {
              this.branchToTenant.set(foreignBranch, "__foreign_tenant__");
            }
          }
        }
      }
      return;
    }

    for (const def of DEFAULT_IN_MEMORY_DEFINITIONS) {
      this.tenants.set(def.tenant_id, {
        tenant_id: def.tenant_id,
        display_name: def.display_name,
        sector: def.sector,
        branches: def.branches,
        units: def.units,
        shadow_mode_default: defaultShadowMode,
        shadow_mode: defaultShadowMode,
        is_active: true,
      });
      for (const branchId of def.branches) {
        this.branchToTenant.set(branchId, def.tenant_id);
      }
    }
  }

  getTenant(tenantId: string): TenantPolicyState | null {
    const found = this.tenants.get(tenantId);
    return found
      ? {
          ...found,
          branches: [...found.branches],
          ...(found.units !== undefined ? { units: [...found.units] } : {}),
        }
      : null;
  }

  hasTenant(tenantId: string): boolean {
    return this.tenants.has(tenantId);
  }

  getSector(tenantId: string): Sector | null {
    return this.tenants.get(tenantId)?.sector ?? null;
  }

  getPrincipalRecord(tenantId: string, sub: string): OrgPrincipalRecord | null {
    const tenant = this.tenants.get(tenantId);
    return tenant?.principals?.get(sub) ?? null;
  }

  isRegisteredPrincipalRequired(): boolean {
    return this.requireRegisteredPrincipal;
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
      tenant.shadow_mode = tenant.shadow_mode_default ?? this.defaultShadowMode;
    }
  }
}

export interface SnapshotResolveHints {
  readonly tenantIds: readonly string[];
  readonly unitIds: readonly string[];
  readonly principalSub: string | null;
}

export interface TenantPolicyRepository {
  resolveSnapshot(hints: SnapshotResolveHints): Promise<TenantPolicyStore>;
  lookupPrincipalForLogin(identifier: string): Promise<IdpPrincipalAuthRecord | null>;
  resolveOrgChart(principal: PolicyPrincipal): Promise<OrgChartResolution | null>;
  persistShadowMode(
    tenantId: string,
    shadowMode: boolean,
    actor: { sub: string; tier: Tier; branch_id: string },
  ): Promise<{ previous: boolean; current: boolean }>;
  close(): Promise<void>;
}

export function extractSnapshotHints(rawInput: unknown): SnapshotResolveHints {
  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    return { tenantIds: [], unitIds: [], principalSub: null };
  }
  const rec = rawInput as Record<string, unknown>;
  const tenantIds = new Set<string>();
  const unitIds = new Set<string>();
  let principalSub: string | null = null;

  const collectUnit = (val: unknown): void => {
    if (isValidTenantOrBranchFormat(val)) {
      unitIds.add(val);
    }
  };
  const collectTenant = (val: unknown): void => {
    if (isValidTenantOrBranchFormat(val)) {
      tenantIds.add(val);
    }
  };
  const collectPrincipalObj = (rawP: unknown): void => {
    if (!rawP || typeof rawP !== "object" || Array.isArray(rawP)) return;
    const p = rawP as Record<string, unknown>;
    if (!principalSub && isValidNonEmptyIdFormat(p.sub)) {
      principalSub = p.sub;
    }
    collectTenant(p.tenant_id);
    collectUnit(p.branch_id);
    if (Array.isArray(p.authorized_branches)) {
      for (const b of p.authorized_branches) {
        collectUnit(b);
      }
    }
  };

  collectPrincipalObj(rec.principal);
  collectPrincipalObj(rec.approver);
  collectTenant(rec.tenant_id);

  if (rec.requested_action && typeof rec.requested_action === "object" && !Array.isArray(rec.requested_action)) {
    const act = rec.requested_action as Record<string, unknown>;
    collectTenant(act.target_tenant_id);
    collectUnit(act.target_branch_id);
  }
  if (rec.hitl_request && typeof rec.hitl_request === "object" && !Array.isArray(rec.hitl_request)) {
    const hitl = rec.hitl_request as Record<string, unknown>;
    collectTenant(hitl.tenant_id);
    collectUnit(hitl.branch_id);
    collectUnit(hitl.target_branch_id);
  }

  return {
    tenantIds: [...tenantIds].slice(0, 4),
    unitIds: [...unitIds].slice(0, 8),
    principalSub,
  };
}

export class InMemoryTenantPolicyRepository implements TenantPolicyRepository {
  private readonly store: TenantPolicyStore;

  constructor(store: TenantPolicyStore) {
    this.store = store;
  }

  async resolveSnapshot(): Promise<TenantPolicyStore> {
    return this.store;
  }

  async lookupPrincipalForLogin(): Promise<IdpPrincipalAuthRecord | null> {
    return null;
  }

  async resolveOrgChart(principal: PolicyPrincipal): Promise<OrgChartResolution | null> {
    if (!principal.tenant_id || !principal.tier || !principal.branch_id) {
      return null;
    }
    const tenant = this.store.getTenant(principal.tenant_id);
    if (!tenant || !this.store.isBranchInTenant(tenant.tenant_id, principal.branch_id)) {
      return null;
    }
    const allUnits = tenant.units ?? [];
    const allowedUnits =
      principal.tier === 3
        ? principal.authorized_branches && principal.authorized_branches.length > 0
          ? new Set(principal.authorized_branches)
          : new Set(tenant.branches)
        : new Set([principal.branch_id]);

    return {
      tenant: {
        tenant_id: tenant.tenant_id,
        display_name: tenant.display_name ?? tenant.tenant_id,
        sector: tenant.sector,
        shadow_mode_default: tenant.shadow_mode_default ?? tenant.shadow_mode,
        shadow_mode_active: tenant.shadow_mode,
      },
      units: allUnits.filter((u) => allowedUnits.has(u.unit_id)),
      principal: {
        ...principal,
        sector: tenant.sector,
      },
    };
  }

  async persistShadowMode(tenantId: string, shadowMode: boolean): Promise<{ previous: boolean; current: boolean }> {
    return this.store.setShadowMode(tenantId, shadowMode);
  }

  async close(): Promise<void> {}
}

/**
 * Live PostgreSQL-backed dynamic Org-Chart, Tenant Registry, and Shadow Mode store
 * running strictly under `odin_app` with `FORCE ROW LEVEL SECURITY`.
 */
export class PostgresTenantPolicyRepository implements TenantPolicyRepository {
  private readonly pool: pg.Pool;
  private readonly requireRegisteredPrincipal: boolean;

  constructor(databaseAppUrl: string, options?: { requireRegisteredPrincipal?: boolean }) {
    this.pool = new Pool({
      ...createPoolConfig(databaseAppUrl),
      max: 8,
    });
    this.requireRegisteredPrincipal = options?.requireRegisteredPrincipal ?? false;
  }

  async resolveSnapshot(hints: SnapshotResolveHints): Promise<TenantPolicyStore> {
    if (hints.tenantIds.length === 0) {
      return new TenantPolicyStore(true, [], this.requireRegisteredPrincipal);
    }

    const client = await this.pool.connect();
    try {
      const states: TenantPolicyState[] = [];
      for (const tenantId of hints.tenantIds) {
        const branchHint = hints.unitIds[0] ?? SYSTEM_AUDIT_BRANCH;
        await client.query("BEGIN");
        try {
          await client.query(
            `SELECT set_config('app.tenant_id', $1, true),
                    set_config('app.tier', '3', true),
                    set_config('app.branch_id', $2, true)`,
            [tenantId, branchHint],
          );

          const combinedRes = await client.query<{
            tenant_id: string;
            display_name: string;
            sector: Sector;
            shadow_mode_default: boolean;
            shadow_mode_active: boolean;
            is_active: boolean;
            units_json: OrgUnitRecord[] | null;
            principal_json: OrgPrincipalRecord | null;
          }>(
            `SELECT
               t.tenant_id,
               t.display_name,
               t.sector,
               t.shadow_mode_default,
               t.shadow_mode_active,
               t.is_active,
               (
                 SELECT COALESCE(
                   jsonb_agg(
                     jsonb_build_object(
                       'tenant_id', u.tenant_id,
                       'unit_id', u.unit_id,
                       'display_name', u.display_name,
                       'parent_unit_id', u.parent_unit_id,
                       'is_active', u.is_active
                     )
                     ORDER BY u.unit_id ASC
                   ),
                   '[]'::jsonb
                 )
                 FROM org_units u
                 WHERE u.tenant_id = t.tenant_id AND u.is_active = true
               ) AS units_json,
               CASE
                 WHEN $2::text IS NULL THEN NULL
                 ELSE (
                   SELECT jsonb_build_object(
                     'principal_sub', p.principal_sub,
                     'tenant_id', p.tenant_id,
                     'email', p.email,
                     'display_name', p.display_name,
                     'role_title', p.role_title,
                     'tier', p.tier,
                     'primary_unit_id', p.primary_unit_id,
                     'authorized_units', p.authorized_units,
                     'is_active', p.is_active
                   )
                   FROM org_principals p
                   WHERE p.principal_sub = $2
                   LIMIT 1
                 )
               END AS principal_json
             FROM org_tenants t
            WHERE t.tenant_id = $1`,
            [tenantId, hints.principalSub ?? null],
          );

          if (combinedRes.rowCount === 0) {
            await client.query("ROLLBACK");
            continue;
          }

          const row = combinedRes.rows[0]!;
          const activeUnits = Array.isArray(row.units_json) ? row.units_json : [];
          const activeUnitIds = activeUnits.map((u) => u.unit_id);
          const activeSet = new Set(activeUnitIds);

          const principalsMap = new Map<string, OrgPrincipalRecord>();
          if (row.principal_json) {
            const p = row.principal_json;
            principalsMap.set(p.principal_sub, {
              principal_sub: p.principal_sub,
              tenant_id: p.tenant_id,
              email: p.email,
              display_name: p.display_name,
              role_title: p.role_title,
              tier: Number(p.tier) as Tier,
              primary_unit_id: p.primary_unit_id,
              authorized_units: [...p.authorized_units],
              is_active: p.is_active,
            });
          }

          const missingUnits = hints.unitIds.filter((u) => !activeSet.has(u));
          const foreignSet = new Set<string>();
          if (missingUnits.length > 0) {
            const { rows: fkRows } = await client.query<{ unit_id: string }>(
              `SELECT u AS unit_id
                 FROM unnest($2::text[]) AS u
                WHERE odin_is_foreign_org_unit($1, u) = true`,
              [tenantId, missingUnits],
            );
            for (const fk of fkRows) {
              foreignSet.add(fk.unit_id);
            }
          }

          await client.query("ROLLBACK");

          states.push({
            tenant_id: row.tenant_id,
            display_name: row.display_name,
            sector: row.sector,
            branches: activeUnitIds,
            units: activeUnits,
            principals: principalsMap,
            foreign_branches: foreignSet,
            shadow_mode_default: row.shadow_mode_default,
            shadow_mode: row.shadow_mode_active,
            is_active: row.is_active,
          });
        } catch (err) {
          await client.query("ROLLBACK");
          throw err;
        }
      }

      return new TenantPolicyStore(true, states, this.requireRegisteredPrincipal);
    } finally {
      client.release();
    }
  }

  async lookupPrincipalForLogin(identifier: string): Promise<IdpPrincipalAuthRecord | null> {
    if (typeof identifier !== "string" || identifier.trim().length === 0) {
      return null;
    }
    const { rows } = await this.pool.query<{
      principal_sub: string;
      tenant_id: string;
      email: string;
      display_name: string;
      role_title: string;
      tier: number;
      primary_unit_id: string;
      authorized_units: string[];
      password_hash: string;
      sector: Sector;
      tenant_display_name: string;
      shadow_mode_default: boolean;
      shadow_mode_active: boolean;
    }>("SELECT * FROM odin_idp_lookup_principal($1)", [identifier.trim()]);

    if (rows.length !== 1 || !rows[0]) {
      return null;
    }
    const row = rows[0];
    return {
      principal_sub: row.principal_sub,
      tenant_id: row.tenant_id,
      email: row.email,
      display_name: row.display_name,
      role_title: row.role_title,
      tier: Number(row.tier) as Tier,
      primary_unit_id: row.primary_unit_id,
      authorized_units: [...row.authorized_units],
      password_hash: row.password_hash,
      sector: row.sector,
      tenant_display_name: row.tenant_display_name,
      shadow_mode_default: row.shadow_mode_default,
      shadow_mode_active: row.shadow_mode_active,
      is_active: true,
    };
  }

  async resolveOrgChart(principal: PolicyPrincipal): Promise<OrgChartResolution | null> {
    if (
      !principal.tenant_id ||
      !principal.tier ||
      !principal.branch_id ||
      !isValidTenantOrBranchFormat(principal.tenant_id) ||
      !isValidTenantOrBranchFormat(principal.branch_id)
    ) {
      return null;
    }

    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      try {
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [principal.tenant_id]);
        await client.query("SELECT set_config('app.tier', $1, true)", [String(principal.tier)]);
        await client.query("SELECT set_config('app.branch_id', $1, true)", [principal.branch_id]);
        if (principal.tier === 3 && principal.authorized_branches && principal.authorized_branches.length > 0) {
          await client.query("SELECT set_config('app.authorized_branches', $1, true)", [
            principal.authorized_branches.join(","),
          ]);
        } else {
          await client.query("SELECT set_config('app.authorized_branches', '', true)");
        }

        const tenantRes = await client.query<{
          tenant_id: string;
          display_name: string;
          sector: Sector;
          shadow_mode_default: boolean;
          shadow_mode_active: boolean;
          is_active: boolean;
        }>(
          `SELECT tenant_id, display_name, sector, shadow_mode_default, shadow_mode_active, is_active
             FROM org_tenants
            WHERE tenant_id = $1`,
          [principal.tenant_id],
        );

        const tenantRow = tenantRes.rows[0];
        if (!tenantRow || !tenantRow.is_active) {
          await client.query("ROLLBACK");
          return null;
        }

        const unitsRes = await client.query<{
          tenant_id: string;
          unit_id: string;
          display_name: string;
          parent_unit_id: string | null;
          is_active: boolean;
        }>(
          `SELECT tenant_id, unit_id, display_name, parent_unit_id, is_active
             FROM org_units
            WHERE tenant_id = $1
              AND is_active = true
            ORDER BY unit_id ASC`,
          [principal.tenant_id],
        );

        const principalRes = await client.query<{
          principal_sub: string;
          display_name: string;
          role_title: string;
          tier: number;
          primary_unit_id: string;
          authorized_units: string[];
          is_active: boolean;
        }>(
          `SELECT principal_sub, display_name, role_title, tier, primary_unit_id, authorized_units, is_active
             FROM org_principals
            WHERE principal_sub = $1`,
          [principal.sub],
        );

        await client.query("COMMIT");

        const dbPrincipal = principalRes.rows[0];
        if (dbPrincipal) {
          if (!dbPrincipal.is_active || Number(dbPrincipal.tier) !== principal.tier) {
            return null;
          }
        }

        const unitIds = new Set(unitsRes.rows.map((u) => u.unit_id));
        if (!unitIds.has(principal.branch_id)) {
          return null;
        }

        const allowedUnitSet =
          principal.tier === 3
            ? new Set(
                principal.authorized_branches && principal.authorized_branches.length > 0
                  ? principal.authorized_branches.filter((u) => unitIds.has(u))
                  : dbPrincipal?.authorized_units.filter((u) => unitIds.has(u)) ?? [...unitIds],
              )
            : new Set([principal.branch_id]);

        return {
          tenant: {
            tenant_id: tenantRow.tenant_id,
            display_name: tenantRow.display_name,
            sector: tenantRow.sector,
            shadow_mode_default: tenantRow.shadow_mode_default,
            shadow_mode_active: tenantRow.shadow_mode_active,
          },
          units: unitsRes.rows.filter((u) => allowedUnitSet.has(u.unit_id)),
          principal: {
            ...principal,
            authorized_branches: [...allowedUnitSet],
            sector: tenantRow.sector,
            ...(dbPrincipal
              ? { display_name: dbPrincipal.display_name, role_title: dbPrincipal.role_title }
              : {}),
          },
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      }
    } finally {
      client.release();
    }
  }

  async persistShadowMode(
    tenantId: string,
    shadowMode: boolean,
    actor: { sub: string; tier: Tier; branch_id: string },
  ): Promise<{ previous: boolean; current: boolean }> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      try {
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        await client.query("SELECT set_config('app.tier', $1, true)", [String(actor.tier)]);
        await client.query("SELECT set_config('app.branch_id', $1, true)", [actor.branch_id]);

        const prevRes = await client.query<{ shadow_mode_active: boolean }>(
          `SELECT shadow_mode_active
             FROM org_tenants
            WHERE tenant_id = $1
            FOR UPDATE`,
          [tenantId],
        );
        if (prevRes.rowCount === 0 || !prevRes.rows[0]) {
          throw new Error(`FAIL_CLOSED: tenant '${tenantId}' not found or inactive.`);
        }
        const previous = Boolean(prevRes.rows[0].shadow_mode_active);

        const updRes = await client.query<{ shadow_mode_active: boolean }>(
          `UPDATE org_tenants
              SET shadow_mode_active = $2,
                  updated_at = now()
            WHERE tenant_id = $1
            RETURNING shadow_mode_active`,
          [tenantId, shadowMode],
        );
        if (updRes.rowCount !== 1 || !updRes.rows[0]) {
          throw new Error("FAIL_CLOSED: RLS rejected Shadow Mode update.");
        }
        await client.query("COMMIT");
        return {
          previous,
          current: Boolean(updRes.rows[0].shadow_mode_active),
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      }
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
