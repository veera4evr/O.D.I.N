import type { KnownToolName, Sector } from "@odin/contracts";
import type { PoolClient } from "pg";
import type { ShadowDiffResult } from "../shadow/shadow-engine.js";
import type { RlsPostgresStore } from "../store/rls-db.js";

export interface AdapterClass0Context {
  readonly tenantId: string;
  readonly branchId: string;
  readonly actorTier: 1 | 2 | 3;
  readonly args: Record<string, unknown>;
}

export interface AdapterClass1Context {
  readonly tenantId: string;
  readonly branchId: string;
  readonly actorTier: 2 | 3;
  readonly idempotencyKey: string;
  readonly requestHash: string;
  readonly args: Record<string, unknown>;
}

export interface AdapterClass2Context {
  readonly tenantId: string;
  readonly branchId: string;
  readonly actorTier: 2 | 3;
  readonly args: Record<string, unknown>;
}

export interface AdapterClass1LiveOutcome {
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
  readonly isRollback: boolean;
}

export interface AdapterClass2LiveOutcome {
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
}

/**
 * Pluggable Multi-Sector ERP Adapter contract dispatched deterministically
 * from verified PostgreSQL `org_tenants.sector` — never from untrusted client metadata.
 */
export interface ErpAdapter {
  readonly sector: Sector;
  readonly supportedTools: ReadonlySet<KnownToolName>;
  supports(toolName: KnownToolName): boolean;
  executeClass0(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass0Context,
  ): Promise<Record<string, unknown>>;
  simulateClass1Shadow(
    store: RlsPostgresStore,
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass1Context,
  ): Promise<ShadowDiffResult>;
  executeClass1Live(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass1Context,
  ): Promise<AdapterClass1LiveOutcome>;
  simulateClass2Shadow(
    store: RlsPostgresStore,
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass2Context,
  ): Promise<ShadowDiffResult>;
  executeClass2Live(
    client: PoolClient,
    toolName: KnownToolName,
    ctx: AdapterClass2Context,
  ): Promise<AdapterClass2LiveOutcome>;
}
