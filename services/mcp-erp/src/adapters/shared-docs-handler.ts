import type { KnownToolName } from "@odin/contracts";
import type { PoolClient } from "pg";
import {
  simulateDocsIngestShadow,
  simulateDocsRollbackShadow,
  type ShadowDiffResult,
} from "../shadow/shadow-engine.js";
import type { RlsPostgresStore } from "../store/rls-db.js";
import {
  handleDocsIngestLive,
  handleDocsIngestRollbackLive,
  handleDocsSearch,
} from "../tools/handlers.js";
import type {
  DocsIngestArgs,
  DocsIngestRollbackArgs,
  DocsIngestUploadArgs,
  DocsSearchArgs,
} from "../tools/schemas.js";
import type {
  AdapterClass0Context,
  AdapterClass1Context,
  AdapterClass1LiveOutcome,
} from "./types.js";

export const SHARED_DOC_TOOLS: ReadonlySet<KnownToolName> = new Set([
  "erp.docs.search",
  "erp.docs.ingest",
]);

export function executeSharedDocsClass0(
  client: PoolClient,
  ctx: AdapterClass0Context,
): Promise<Record<string, unknown>> {
  return handleDocsSearch(client, {
    tenantId: ctx.tenantId,
    actorTier: ctx.actorTier,
    branchId: ctx.branchId,
    args: ctx.args as unknown as DocsSearchArgs,
  });
}

export function simulateSharedDocsShadow(
  store: RlsPostgresStore,
  client: PoolClient,
  ctx: AdapterClass1Context,
): Promise<ShadowDiffResult> {
  const ingestArgs = ctx.args as unknown as DocsIngestArgs;
  return ingestArgs.action === "rollback"
    ? simulateDocsRollbackShadow(store, client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        actorTier: ctx.actorTier,
        args: ingestArgs as DocsIngestRollbackArgs,
      })
    : simulateDocsIngestShadow(store, client, {
        tenantId: ctx.tenantId,
        branchId: ctx.branchId,
        actorTier: ctx.actorTier,
        args: ingestArgs as DocsIngestUploadArgs,
      });
}

export async function executeSharedDocsLive(
  client: PoolClient,
  ctx: AdapterClass1Context,
): Promise<AdapterClass1LiveOutcome> {
  const ingestArgs = ctx.args as unknown as DocsIngestArgs;
  if (ingestArgs.action === "rollback") {
    const rbOutcome = await handleDocsIngestRollbackLive(client, {
      tenantId: ctx.tenantId,
      branchId: ctx.branchId,
      actorTier: ctx.actorTier,
      idempotencyKey: ctx.idempotencyKey,
      requestHash: ctx.requestHash,
      args: ingestArgs as DocsIngestRollbackArgs,
    });
    return { ...rbOutcome, isRollback: true };
  }
  const ingestOutcome = await handleDocsIngestLive(client, {
    tenantId: ctx.tenantId,
    branchId: ctx.branchId,
    actorTier: ctx.actorTier,
    idempotencyKey: ctx.idempotencyKey,
    requestHash: ctx.requestHash,
    args: ingestArgs as DocsIngestUploadArgs,
  });
  return { ...ingestOutcome, isRollback: false };
}
