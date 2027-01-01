import type { PoolClient } from "pg";
import { RiskGateError } from "../risk-gate/errors.js";
import {
  deleteErpDocumentsByCodes,
  findExistingDocCodes,
  getIdempotencyEntryForUpdate,
  getInventoryForUpdate,
  getWardSupplyForUpdate,
  insertErpDocumentChunks,
  insertIdempotencyEntry,
  lookupInventory,
  lookupWardSupplies,
  markIdempotencyRolledBack,
  queryHealthDeptMetrics,
  querySalesDaily,
  searchErpDocumentsPreFiltered,
  updateInventoryQuantity,
  updateInventoryUnitPrice,
  updateWardSupplyQuantity,
  upsertTransferredInventory,
  upsertTransferredWardSupply,
} from "../store/erp-repository.js";
import type {
  AdjustStockArgs,
  DocsIngestRollbackArgs,
  DocsIngestUploadArgs,
  DocsSearchArgs,
  HealthFormularyTransferArgs,
  HealthMetricsSummaryArgs,
  HealthSuppliesLookupArgs,
  HealthSupplyAdjustRollbackArgs,
  HealthSupplyAdjustUploadArgs,
  InventoryLookupArgs,
  PricingOverrideArgs,
  RollbackAdjustmentArgs,
  SalesSummaryArgs,
  TransferInterbranchArgs,
} from "./schemas.js";

export async function handleInventoryLookup(
  client: PoolClient,
  params: { tenantId: string; branchId: string; args: InventoryLookupArgs },
): Promise<Record<string, unknown>> {
  const rows = await lookupInventory(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    ...(params.args.sku !== undefined ? { sku: params.args.sku } : {}),
    ...(params.args.category !== undefined ? { category: params.args.category } : {}),
    limit: params.args.limit ?? 50,
  });
  return {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    count: rows.length,
    items: rows,
  };
}

export async function handleSalesSummary(
  client: PoolClient,
  params: { tenantId: string; branchId: string; args: SalesSummaryArgs },
): Promise<Record<string, unknown>> {
  const rows = await querySalesDaily(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    ...(params.args.business_date !== undefined ? { businessDate: params.args.business_date } : {}),
    ...(params.args.from_date !== undefined ? { fromDate: params.args.from_date } : {}),
    ...(params.args.to_date !== undefined ? { toDate: params.args.to_date } : {}),
    limit: params.args.limit ?? 30,
  });

  let totalRevenueCents = 0n;
  let totalTransactions = 0;
  let marginSumBps = 0;
  for (const row of rows) {
    totalRevenueCents += BigInt(row.gross_revenue_cents);
    totalTransactions += row.transactions_count;
    marginSumBps += row.gross_margin_bps;
  }

  return {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    days_count: rows.length,
    total_gross_revenue_cents: totalRevenueCents.toString(),
    avg_gross_margin_bps: rows.length > 0 ? Math.round(marginSumBps / rows.length) : 0,
    total_transactions: totalTransactions,
    daily_records: rows,
  };
}

export async function handleDocsSearch(
  client: PoolClient,
  params: { tenantId: string; actorTier: number; branchId: string; args: DocsSearchArgs },
): Promise<Record<string, unknown>> {
  const rows = await searchErpDocumentsPreFiltered(client, {
    tenantId: params.tenantId,
    actorTier: params.actorTier,
    branchId: params.branchId,
    ...(params.args.doc_code !== undefined ? { docCode: params.args.doc_code } : {}),
    ...(params.args.query !== undefined ? { queryText: params.args.query } : {}),
    ...(params.args.query_embedding !== undefined
      ? { queryEmbedding: params.args.query_embedding }
      : {}),
    limit: params.args.limit ?? 5,
  });

  return {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    max_tier: params.actorTier,
    count: rows.length,
    documents: rows,
  };
}

export async function handleAdjustStockLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: AdjustStockArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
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

  const preImage: Record<string, unknown> = {
    id: current.id,
    tenant_id: current.tenant_id,
    branch_id: current.branch_id,
    sku: current.sku,
    quantity: current.quantity,
    unit_price_cents: current.unit_price_cents,
  };

  const updated = await updateInventoryQuantity(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    sku: params.args.sku,
    nextQuantity,
  });

  const postImage: Record<string, unknown> = {
    id: updated.id,
    tenant_id: updated.tenant_id,
    branch_id: updated.branch_id,
    sku: updated.sku,
    quantity: updated.quantity,
    unit_price_cents: updated.unit_price_cents,
    delta: params.args.delta,
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "erp.inventory.adjust_stock",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      idempotency_key: params.idempotencyKey,
      pre_image: preImage,
      post_image: postImage,
    },
  };
}

/**
 * Refinement #2: Atomically locks BOTH target `idempotency_ledger` row and `erp_inventory` row
 * with `SELECT ... FOR UPDATE` inside the same transaction; fails closed with `409 Conflict`
 * if target is already `ROLLED_BACK` or if live stock drifted from `post_image`.
 */
export async function handleRollbackAdjustmentLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: RollbackAdjustmentArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
  const targetLedger = await getIdempotencyEntryForUpdate(client, {
    tenantId: params.tenantId,
    toolName: "erp.inventory.adjust_stock",
    idempotencyKey: params.args.target_idempotency_key,
  });
  if (!targetLedger) {
    throw new RiskGateError({
      statusCode: 404,
      errorCode: "ROLLBACK_TARGET_NOT_FOUND",
      message: `No adjustment entry found for idempotency_key '${params.args.target_idempotency_key}'.`,
      auditEventType: "CLASS1_ROLLBACK",
      auditVerdict: "ERROR",
      toolName: "erp.inventory.rollback_adjustment",
      riskClass: 1,
    });
  }

  if (targetLedger.branch_id !== params.branchId) {
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_CROSS_BRANCH",
      message: `Target adjustment belongs to branch '${targetLedger.branch_id}', not '${params.branchId}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName: "erp.inventory.rollback_adjustment",
      riskClass: 1,
    });
  }

  if (targetLedger.status !== "APPLIED") {
    throw new RiskGateError({
      statusCode: 409,
      errorCode: "ALREADY_ROLLED_BACK",
      message: `Target adjustment '${params.args.target_idempotency_key}' has status '${targetLedger.status}' and cannot be rolled back again.`,
      auditEventType: "CLASS1_ROLLBACK",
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
      message: "Target idempotency_ledger row lacks valid pre_image/post_image.",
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

  const preImage: Record<string, unknown> = {
    branch_id: current.branch_id,
    sku: current.sku,
    quantity: current.quantity,
    target_idempotency_key: params.args.target_idempotency_key,
  };

  const restored = await updateInventoryQuantity(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    sku: preSku,
    nextQuantity: preQty,
  });

  await markIdempotencyRolledBack(client, targetLedger.id);

  const postImage: Record<string, unknown> = {
    branch_id: restored.branch_id,
    sku: restored.sku,
    quantity: restored.quantity,
    restored_from_idempotency_key: params.args.target_idempotency_key,
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "erp.inventory.rollback_adjustment",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      rolled_back: true,
      target_idempotency_key: params.args.target_idempotency_key,
      idempotency_key: params.idempotencyKey,
      pre_image: preImage,
      post_image: postImage,
    },
  };
}

export async function handlePricingOverrideLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly args: PricingOverrideArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
}> {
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

  const preImage: Record<string, unknown> = {
    branch_id: current.branch_id,
    sku: current.sku,
    unit_price_cents: current.unit_price_cents,
  };

  const updated = await updateInventoryUnitPrice(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    sku: params.args.sku,
    newPriceCents: params.args.new_price_cents,
  });

  const postImage: Record<string, unknown> = {
    branch_id: updated.branch_id,
    sku: updated.sku,
    unit_price_cents: updated.unit_price_cents,
    reason: params.args.reason,
  };

  return { preImage, postImage };
}

export async function handleTransferInterbranchLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly args: TransferInterbranchArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
}> {
  // Acquire row locks in deterministic branch order to avoid cross-branch deadlocks.
  const orderedBranches = [params.args.from_branch, params.args.to_branch].sort();
  let sourceBefore = null;
  let destBefore = null;

  for (const branch of orderedBranches) {
    const row = await getInventoryForUpdate(client, {
      tenantId: params.tenantId,
      branchId: branch,
      sku: params.args.sku,
    });
    if (branch === params.args.from_branch) {
      sourceBefore = row;
    } else {
      destBefore = row;
    }
  }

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

  const preImage: Record<string, unknown> = {
    sku: params.args.sku,
    from_branch: {
      branch_id: sourceBefore.branch_id,
      quantity: sourceBefore.quantity,
    },
    to_branch: {
      branch_id: params.args.to_branch,
      quantity: destBefore ? destBefore.quantity : 0,
    },
  };

  const sourceAfter = await updateInventoryQuantity(client, {
    tenantId: params.tenantId,
    branchId: params.args.from_branch,
    sku: params.args.sku,
    nextQuantity: sourceBefore.quantity - params.args.quantity,
  });

  const destAfter = await upsertTransferredInventory(client, {
    tenantId: params.tenantId,
    targetBranchId: params.args.to_branch,
    sourceTemplate: sourceBefore,
    addedQuantity: params.args.quantity,
  });

  const postImage: Record<string, unknown> = {
    sku: params.args.sku,
    from_branch: {
      branch_id: sourceAfter.branch_id,
      quantity: sourceAfter.quantity,
    },
    to_branch: {
      branch_id: destAfter.branch_id,
      quantity: destAfter.quantity,
    },
    quantity_transferred: params.args.quantity,
    reason: params.args.reason,
  };

  return { preImage, postImage };
}

function isUniqueConstraintError(err: unknown): boolean {
  return (
    err !== null &&
    typeof err === "object" &&
    "code" in err &&
    (err as { code?: unknown }).code === "23505"
  );
}

export async function handleDocsIngestLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: DocsIngestUploadArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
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

  const requestedCodes = params.args.chunks.map((c) => c.doc_code);
  const existing = await findExistingDocCodes(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    docCodes: requestedCodes,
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
    if (isUniqueConstraintError(err)) {
      throw new RiskGateError({
        statusCode: 409,
        errorCode: "DOC_CODE_CONFLICT",
        message: `Document doc_code collision in branch '${params.branchId}'; overwrite forbidden.`,
        auditEventType: "TOOL_EXECUTION",
        auditVerdict: "DENY",
        toolName: "erp.docs.ingest",
        riskClass: 1,
      });
    }
    throw err;
  }

  const preImage: Record<string, unknown> = {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    doc_code_prefix: params.args.doc_code_prefix,
    existing_doc_codes: [],
  };

  const insertedCodes = inserted.map((r) => r.doc_code);
  const postImage: Record<string, unknown> = {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    doc_code_prefix: params.args.doc_code_prefix,
    source_filename: params.args.source_filename,
    file_type: params.args.file_type,
    required_tier: params.args.required_tier,
    classification: params.args.classification,
    chunk_count: inserted.length,
    inserted_doc_codes: insertedCodes,
    inserted_ids: inserted.map((r) => r.id),
    injection_flagged_chunks: params.args.chunks
      .filter((c) => c.injection_flagged)
      .map((c) => c.doc_code),
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "erp.docs.ingest",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      idempotency_key: params.idempotencyKey,
      pre_image: preImage,
      post_image: postImage,
      inserted_doc_codes: insertedCodes,
      chunk_count: inserted.length,
    },
  };
}

export async function handleDocsIngestRollbackLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: DocsIngestRollbackArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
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
      message: `Target ingestion '${params.args.target_idempotency_key}' has status '${targetLedger.status}' and cannot be rolled back again.`,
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
  if (docCodes.length === 0) {
    throw new RiskGateError({
      statusCode: 409,
      errorCode: "CORRUPT_LEDGER_IMAGE",
      message: "Target idempotency_ledger row lacks inserted_doc_codes.",
      auditEventType: "CLASS1_ROLLBACK",
      auditVerdict: "ERROR",
      toolName: "erp.docs.ingest",
      riskClass: 1,
    });
  }

  const deletedCodes = await deleteErpDocumentsByCodes(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    docCodes,
  });
  if (deletedCodes.length !== docCodes.length) {
    throw new RiskGateError({
      statusCode: 409,
      errorCode: "ROLLBACK_DOC_DRIFT",
      message: `Live erp_documents count drifted: expected ${docCodes.length} chunks, deleted ${deletedCodes.length}.`,
      auditEventType: "CLASS1_ROLLBACK",
      auditVerdict: "DENY",
      toolName: "erp.docs.ingest",
      riskClass: 1,
    });
  }

  await markIdempotencyRolledBack(client, targetLedger.id);

  const preImage: Record<string, unknown> = {
    branch_id: params.branchId,
    doc_codes: docCodes,
    target_idempotency_key: params.args.target_idempotency_key,
  };
  const postImage: Record<string, unknown> = {
    branch_id: params.branchId,
    deleted_doc_codes: deletedCodes,
    restored_from_idempotency_key: params.args.target_idempotency_key,
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "erp.docs.ingest",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      rolled_back: true,
      target_idempotency_key: params.args.target_idempotency_key,
      idempotency_key: params.idempotencyKey,
      deleted_doc_codes: deletedCodes,
      pre_image: preImage,
      post_image: postImage,
    },
  };
}

// ============================================================================
// Healthcare Sector Tool Handlers (Class 0, Class 1 + Rollback, Class 2 HITL)
// ============================================================================

export async function handleHealthSuppliesLookup(
  client: PoolClient,
  params: { tenantId: string; branchId: string; args: HealthSuppliesLookupArgs },
): Promise<Record<string, unknown>> {
  const rows = await lookupWardSupplies(client, {
    tenantId: params.tenantId,
    unitId: params.branchId,
    ...(params.args.supply_code !== undefined ? { supplyCode: params.args.supply_code } : {}),
    ...(params.args.category !== undefined ? { category: params.args.category } : {}),
    ...(params.args.controlled_only !== undefined ? { controlledOnly: params.args.controlled_only } : {}),
    limit: params.args.limit ?? 50,
  });
  return {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    unit_id: params.branchId,
    count: rows.length,
    supplies: rows,
  };
}

export async function handleHealthMetricsSummary(
  client: PoolClient,
  params: { tenantId: string; branchId: string; args: HealthMetricsSummaryArgs },
): Promise<Record<string, unknown>> {
  const rows = await queryHealthDeptMetrics(client, {
    tenantId: params.tenantId,
    unitId: params.branchId,
    ...(params.args.from_date !== undefined ? { fromDate: params.args.from_date } : {}),
    ...(params.args.to_date !== undefined ? { toDate: params.args.to_date } : {}),
    limit: params.args.limit ?? 30,
  });

  let totalEncounters = 0;
  let totalFormularySpend = 0;
  let totalBillingVariance = 0;
  let totalComplianceIncidents = 0;
  for (const row of rows) {
    totalEncounters += row.patient_encounters;
    totalFormularySpend += row.formulary_spend;
    totalBillingVariance += row.billing_variance;
    totalComplianceIncidents += row.compliance_incidents;
  }

  return {
    tenant_id: params.tenantId,
    branch_id: params.branchId,
    unit_id: params.branchId,
    days_count: rows.length,
    total_patient_encounters: totalEncounters,
    total_formulary_spend: Number(totalFormularySpend.toFixed(2)),
    total_billing_variance: Number(totalBillingVariance.toFixed(2)),
    total_compliance_incidents: totalComplianceIncidents,
    daily_metrics: rows,
  };
}

export async function handleHealthSupplyAdjustLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: HealthSupplyAdjustUploadArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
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

  const preImage: Record<string, unknown> = {
    id: current.id,
    tenant_id: current.tenant_id,
    unit_id: current.unit_id,
    supply_code: current.supply_code,
    quantity: current.quantity,
    controlled_substance: current.controlled_substance,
  };

  const updated = await updateWardSupplyQuantity(client, {
    tenantId: params.tenantId,
    unitId: params.branchId,
    supplyCode: params.args.supply_code,
    nextQuantity,
  });

  const postImage: Record<string, unknown> = {
    id: updated.id,
    tenant_id: updated.tenant_id,
    unit_id: updated.unit_id,
    supply_code: updated.supply_code,
    quantity: updated.quantity,
    controlled_substance: updated.controlled_substance,
    delta: params.args.delta,
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "health.supplies.adjust_stock",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      idempotency_key: params.idempotencyKey,
      pre_image: preImage,
      post_image: postImage,
    },
  };
}

export async function handleHealthSupplyRollbackLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly actorTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestHash: string;
    readonly args: HealthSupplyAdjustRollbackArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
  readonly result: Record<string, unknown>;
}> {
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

  if (targetLedger.branch_id !== params.branchId) {
    throw new RiskGateError({
      statusCode: 403,
      errorCode: "DENY_CROSS_BRANCH",
      message: `Target supply adjustment belongs to unit '${targetLedger.branch_id}', not '${params.branchId}'.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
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
      message: `Live supply (${current.quantity}) drifted from recorded post_image (${postQty}) for '${preCode}'.`,
      auditEventType: "CLASS1_ROLLBACK",
      auditVerdict: "DENY",
      toolName: "health.supplies.adjust_stock",
      riskClass: 1,
    });
  }

  const preImage: Record<string, unknown> = {
    unit_id: current.unit_id,
    supply_code: current.supply_code,
    quantity: current.quantity,
    target_idempotency_key: params.args.target_idempotency_key,
  };

  const restored = await updateWardSupplyQuantity(client, {
    tenantId: params.tenantId,
    unitId: params.branchId,
    supplyCode: preCode,
    nextQuantity: preQty,
  });

  await markIdempotencyRolledBack(client, targetLedger.id);

  const postImage: Record<string, unknown> = {
    unit_id: restored.unit_id,
    supply_code: restored.supply_code,
    quantity: restored.quantity,
    restored_from_idempotency_key: params.args.target_idempotency_key,
    reason: params.args.reason,
  };

  await insertIdempotencyEntry(client, {
    tenantId: params.tenantId,
    branchId: params.branchId,
    idempotencyKey: params.idempotencyKey,
    toolName: "health.supplies.adjust_stock",
    requestHash: params.requestHash,
    status: "APPLIED",
    preImage,
    postImage,
    requiredTier: params.actorTier,
  });

  return {
    preImage,
    postImage,
    result: {
      simulated: false,
      replayed: false,
      rolled_back: true,
      target_idempotency_key: params.args.target_idempotency_key,
      idempotency_key: params.idempotencyKey,
      pre_image: preImage,
      post_image: postImage,
    },
  };
}

export async function handleHealthFormularyTransferLive(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly args: HealthFormularyTransferArgs;
  },
): Promise<{
  readonly preImage: Record<string, unknown>;
  readonly postImage: Record<string, unknown>;
}> {
  const orderedUnits = [params.args.from_unit_id, params.args.to_unit_id].sort();
  let sourceBefore = null;
  let destBefore = null;

  for (const unit of orderedUnits) {
    const row = await getWardSupplyForUpdate(client, {
      tenantId: params.tenantId,
      unitId: unit,
      supplyCode: params.args.supply_code,
    });
    if (unit === params.args.from_unit_id) {
      sourceBefore = row;
    } else {
      destBefore = row;
    }
  }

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

  const preImage: Record<string, unknown> = {
    supply_code: params.args.supply_code,
    controlled_substance: sourceBefore.controlled_substance,
    from_unit: {
      unit_id: sourceBefore.unit_id,
      quantity: sourceBefore.quantity,
    },
    to_unit: {
      unit_id: params.args.to_unit_id,
      quantity: destBefore ? destBefore.quantity : 0,
    },
  };

  const sourceAfter = await updateWardSupplyQuantity(client, {
    tenantId: params.tenantId,
    unitId: params.args.from_unit_id,
    supplyCode: params.args.supply_code,
    nextQuantity: sourceBefore.quantity - params.args.quantity,
  });

  const destAfter = await upsertTransferredWardSupply(client, {
    tenantId: params.tenantId,
    targetUnitId: params.args.to_unit_id,
    sourceTemplate: sourceBefore,
    addedQuantity: params.args.quantity,
  });

  const postImage: Record<string, unknown> = {
    supply_code: params.args.supply_code,
    controlled_substance: sourceBefore.controlled_substance,
    from_unit: {
      unit_id: sourceAfter.unit_id,
      quantity: sourceAfter.quantity,
    },
    to_unit: {
      unit_id: destAfter.unit_id,
      quantity: destAfter.quantity,
    },
    reason: params.args.reason,
  };

  return { preImage, postImage };
}
