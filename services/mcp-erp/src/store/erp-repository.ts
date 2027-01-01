import type { HitlStatus, KnownToolName, Sector } from "@odin/contracts";
import type { PoolClient } from "pg";

export interface TenantOrgInfo {
  readonly tenant_id: string;
  readonly sector: Sector;
  readonly is_active: boolean;
  readonly active_unit_count: number;
}

export interface WardSupplyRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly unit_id: string;
  readonly supply_code: string;
  readonly supply_name: string;
  readonly category: "medication" | "consumable" | "diagnostic";
  readonly quantity: number;
  readonly par_level: number;
  readonly unit_cost: number;
  readonly controlled_substance: boolean;
  readonly required_tier: number;
  readonly classification: string;
  readonly updated_at: string;
}

export interface HealthDeptMetricRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly unit_id: string;
  readonly metric_date: string;
  readonly patient_encounters: number;
  readonly formulary_spend: number;
  readonly billing_variance: number;
  readonly compliance_incidents: number;
  readonly required_tier: number;
  readonly classification: string;
}

export interface InventoryRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly sku: string;
  readonly product_name: string;
  readonly category: string;
  readonly quantity: number;
  readonly reorder_point: number;
  readonly unit_price_cents: number;
  readonly required_tier: number;
  readonly classification: string;
  readonly updated_at: string;
}

export interface SalesDailyRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly business_date: string;
  readonly gross_revenue_cents: string;
  readonly gross_margin_bps: number;
  readonly transactions_count: number;
  readonly required_tier: number;
  readonly classification: string;
  readonly notes: string | null;
}

export interface ErpDocumentRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly doc_code: string;
  readonly title: string;
  readonly content: string;
  readonly required_tier: number;
  readonly classification: string;
  readonly created_at: string;
  readonly similarity_score: number | null;
}

export interface IngestedDocumentChunkInput {
  readonly doc_code: string;
  readonly title: string;
  readonly content: string;
  readonly embedding: readonly number[];
}

export interface IngestedDocumentRecord {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly doc_code: string;
  readonly title: string;
  readonly required_tier: number;
  readonly classification: string;
  readonly created_at: string;
}

export interface IdempotencyLedgerRow {
  readonly id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly idempotency_key: string;
  readonly tool_name: string;
  readonly request_hash: string;
  readonly status: "APPLIED" | "SHADOW_ONLY" | "ROLLED_BACK" | "PENDING_HITL" | "REJECTED";
  readonly pre_image: Record<string, unknown> | null;
  readonly post_image: Record<string, unknown> | null;
  readonly required_tier: number;
  readonly created_at: string;
  readonly rolled_back_at: string | null;
}

export interface HitlApprovalRow {
  readonly approval_id: string;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly target_branch_id: string | null;
  readonly tool_name: KnownToolName;
  readonly risk_class: 2;
  readonly status: HitlStatus;
  readonly requested_by_sub: string;
  readonly requested_by_tier: 2 | 3;
  readonly required_approver_tier: 3;
  readonly required_tier: 2 | 3;
  readonly idempotency_key: string;
  readonly request_payload_hash: string;
  readonly request_payload: Record<string, unknown>;
  readonly shadow_diff: Record<string, unknown> | null;
  readonly decided_by_sub: string | null;
  readonly decided_by_tier: 3 | null;
  readonly decision_reason: string | null;
  readonly created_at: string;
  readonly expires_at: string;
  readonly decided_at: string | null;
}

function escapeLikePattern(raw: string): string {
  return raw.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
}

function normalizeIsoTimestamp(value: unknown): string {
  if (value instanceof Date) {
    return value.toISOString();
  }
  return new Date(String(value)).toISOString();
}

function normalizeDateOnly(value: unknown): string {
  if (value instanceof Date) {
    return value.toISOString().slice(0, 10);
  }
  return String(value).slice(0, 10);
}

function mapInventoryRow(raw: Record<string, unknown>): InventoryRow {
  return {
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    sku: String(raw.sku),
    product_name: String(raw.product_name),
    category: String(raw.category),
    quantity: Number(raw.quantity),
    reorder_point: Number(raw.reorder_point),
    unit_price_cents: Number(raw.unit_price_cents),
    required_tier: Number(raw.required_tier),
    classification: String(raw.classification),
    updated_at: normalizeIsoTimestamp(raw.updated_at),
  };
}

function mapHitlRow(raw: Record<string, unknown>): HitlApprovalRow {
  return {
    approval_id: String(raw.approval_id),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    target_branch_id: raw.target_branch_id === null ? null : String(raw.target_branch_id),
    tool_name: String(raw.tool_name) as KnownToolName,
    risk_class: 2,
    status: String(raw.status) as HitlStatus,
    requested_by_sub: String(raw.requested_by_sub),
    requested_by_tier: Number(raw.requested_by_tier) as 2 | 3,
    required_approver_tier: 3,
    required_tier: Number(raw.required_tier) as 2 | 3,
    idempotency_key: String(raw.idempotency_key),
    request_payload_hash: String(raw.request_payload_hash),
    request_payload: (raw.request_payload ?? {}) as Record<string, unknown>,
    shadow_diff: (raw.shadow_diff ?? null) as Record<string, unknown> | null,
    decided_by_sub: raw.decided_by_sub === null ? null : String(raw.decided_by_sub),
    decided_by_tier: raw.decided_by_tier === null ? null : 3,
    decision_reason: raw.decision_reason === null ? null : String(raw.decision_reason),
    created_at: normalizeIsoTimestamp(raw.created_at),
    expires_at: normalizeIsoTimestamp(raw.expires_at),
    decided_at: raw.decided_at === null ? null : normalizeIsoTimestamp(raw.decided_at),
  };
}

export async function lookupInventory(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly sku?: string;
    readonly category?: string;
    readonly limit: number;
  },
): Promise<InventoryRow[]> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       id, tenant_id, branch_id, sku, product_name, category,
       quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at
     FROM erp_inventory
     WHERE tenant_id = $1
       AND branch_id = $2
       AND ($3::text IS NULL OR sku = $3)
       AND ($4::text IS NULL OR category = $4)
     ORDER BY sku ASC
     LIMIT $5`,
    [params.tenantId, params.branchId, params.sku ?? null, params.category ?? null, params.limit],
  );
  return rows.map(mapInventoryRow);
}

export async function getInventoryForUpdate(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly sku: string;
  },
): Promise<InventoryRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       id, tenant_id, branch_id, sku, product_name, category,
       quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at
     FROM erp_inventory
     WHERE tenant_id = $1
       AND branch_id = $2
       AND sku = $3
     FOR UPDATE`,
    [params.tenantId, params.branchId, params.sku],
  );
  return rows[0] ? mapInventoryRow(rows[0]) : null;
}

export async function getInventoryReadOnly(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly sku: string;
  },
): Promise<InventoryRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       id, tenant_id, branch_id, sku, product_name, category,
       quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at
     FROM erp_inventory
     WHERE tenant_id = $1
       AND branch_id = $2
       AND sku = $3`,
    [params.tenantId, params.branchId, params.sku],
  );
  return rows[0] ? mapInventoryRow(rows[0]) : null;
}

export async function updateInventoryQuantity(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly sku: string;
    readonly nextQuantity: number;
  },
): Promise<InventoryRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `UPDATE erp_inventory
        SET quantity = $4,
            updated_at = now()
      WHERE tenant_id = $1
        AND branch_id = $2
        AND sku = $3
      RETURNING id, tenant_id, branch_id, sku, product_name, category,
                quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at`,
    [params.tenantId, params.branchId, params.sku, params.nextQuantity],
  );
  if (!rows[0]) {
    throw new Error(`FAIL_CLOSED: inventory row disappeared during update (${params.branchId}/${params.sku})`);
  }
  return mapInventoryRow(rows[0]);
}

export async function upsertTransferredInventory(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly targetBranchId: string;
    readonly sourceTemplate: InventoryRow;
    readonly addedQuantity: number;
  },
): Promise<InventoryRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `INSERT INTO erp_inventory (
       tenant_id, branch_id, sku, product_name, category,
       quantity, reorder_point, unit_price_cents, required_tier, classification
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
     ON CONFLICT (tenant_id, branch_id, sku) DO UPDATE
       SET quantity = erp_inventory.quantity + EXCLUDED.quantity,
           updated_at = now()
     RETURNING id, tenant_id, branch_id, sku, product_name, category,
               quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at`,
    [
      params.tenantId,
      params.targetBranchId,
      params.sourceTemplate.sku,
      params.sourceTemplate.product_name,
      params.sourceTemplate.category,
      params.addedQuantity,
      params.sourceTemplate.reorder_point,
      params.sourceTemplate.unit_price_cents,
      params.sourceTemplate.required_tier,
      params.sourceTemplate.classification,
    ],
  );
  if (!rows[0]) {
    throw new Error("FAIL_CLOSED: failed to upsert destination inventory row");
  }
  return mapInventoryRow(rows[0]);
}

export async function updateInventoryUnitPrice(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly sku: string;
    readonly newPriceCents: number;
  },
): Promise<InventoryRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `UPDATE erp_inventory
        SET unit_price_cents = $4,
            updated_at = now()
      WHERE tenant_id = $1
        AND branch_id = $2
        AND sku = $3
      RETURNING id, tenant_id, branch_id, sku, product_name, category,
                quantity, reorder_point, unit_price_cents, required_tier, classification, updated_at`,
    [params.tenantId, params.branchId, params.sku, params.newPriceCents],
  );
  if (!rows[0]) {
    throw new Error(`FAIL_CLOSED: inventory row disappeared during price update (${params.branchId}/${params.sku})`);
  }
  return mapInventoryRow(rows[0]);
}

export async function querySalesDaily(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly businessDate?: string;
    readonly fromDate?: string;
    readonly toDate?: string;
    readonly limit: number;
  },
): Promise<SalesDailyRow[]> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       id, tenant_id, branch_id, business_date, gross_revenue_cents,
       gross_margin_bps, transactions_count, required_tier, classification, notes
     FROM erp_sales_daily
     WHERE tenant_id = $1
       AND branch_id = $2
       AND ($3::date IS NULL OR business_date = $3::date)
       AND ($4::date IS NULL OR business_date >= $4::date)
       AND ($5::date IS NULL OR business_date <= $5::date)
     ORDER BY business_date DESC
     LIMIT $6`,
    [
      params.tenantId,
      params.branchId,
      params.businessDate ?? null,
      params.fromDate ?? null,
      params.toDate ?? null,
      params.limit,
    ],
  );
  return rows.map((raw) => ({
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    business_date: normalizeDateOnly(raw.business_date),
    gross_revenue_cents: String(raw.gross_revenue_cents),
    gross_margin_bps: Number(raw.gross_margin_bps),
    transactions_count: Number(raw.transactions_count),
    required_tier: Number(raw.required_tier),
    classification: String(raw.classification),
    notes: raw.notes === null ? null : String(raw.notes),
  }));
}

/**
 * Law 3 + Refinement #3: Strict Pre-Filter Order on `erp.docs.search`.
 * Materializes `(tenant_id, required_tier <= actorTier, branch_id)` under active PostgreSQL RLS
 * BEFORE computing `<=>` cosine similarity scoring or ranking.
 */
export async function searchErpDocumentsPreFiltered(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly actorTier: number;
    readonly branchId: string;
    readonly docCode?: string;
    readonly queryText?: string;
    readonly queryEmbedding?: readonly number[];
    readonly limit: number;
  },
): Promise<ErpDocumentRow[]> {
  const embeddingLiteral = params.queryEmbedding
    ? `[${params.queryEmbedding.join(",")}]`
    : null;
  const keywordLike =
    params.queryText && !params.queryEmbedding
      ? `%${escapeLikePattern(params.queryText)}%`
      : null;

  const { rows } = await client.query<Record<string, unknown>>(
    `WITH scoped_docs AS MATERIALIZED (
       SELECT
         id,
         tenant_id,
         branch_id,
         doc_code,
         title,
         content,
         required_tier,
         classification,
         embedding,
         created_at
       FROM erp_documents
       WHERE tenant_id = $1
         AND required_tier <= $2
         AND branch_id = $3
         AND ($4::text IS NULL OR doc_code = $4)
         AND (
           $5::text IS NULL
           OR title ILIKE $5 ESCAPE '\\'
           OR content ILIKE $5 ESCAPE '\\'
         )
     )
     SELECT
       id,
       tenant_id,
       branch_id,
       doc_code,
       title,
       content,
       required_tier,
       classification,
       created_at,
       CASE
         WHEN $6::vector(384) IS NOT NULL
           THEN (1.0 - (embedding <=> $6::vector(384)))::float8
         ELSE NULL
       END AS similarity_score
     FROM scoped_docs
     ORDER BY
       CASE WHEN $6::vector(384) IS NOT NULL THEN (embedding <=> $6::vector(384)) ELSE 0.0 END ASC,
       required_tier ASC,
       doc_code ASC
     LIMIT $7`,
    [
      params.tenantId,
      params.actorTier,
      params.branchId,
      params.docCode ?? null,
      keywordLike,
      embeddingLiteral,
      params.limit,
    ],
  );

  return rows.map((raw) => ({
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    doc_code: String(raw.doc_code),
    title: String(raw.title),
    content: String(raw.content),
    required_tier: Number(raw.required_tier),
    classification: String(raw.classification),
    created_at: normalizeIsoTimestamp(raw.created_at),
    similarity_score:
      raw.similarity_score === null || raw.similarity_score === undefined
        ? null
        : Number(raw.similarity_score),
  }));
}

export async function findExistingDocCodes(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly docCodes: readonly string[];
  },
): Promise<string[]> {
  if (params.docCodes.length === 0) {
    return [];
  }
  const { rows } = await client.query<{ doc_code: string }>(
    `SELECT doc_code
       FROM erp_documents
      WHERE tenant_id = $1
        AND branch_id = $2
        AND doc_code = ANY($3::text[])
      ORDER BY doc_code ASC`,
    [params.tenantId, params.branchId, [...params.docCodes]],
  );
  return rows.map((r) => String(r.doc_code));
}

export async function insertErpDocumentChunks(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly requiredTier: 1 | 2 | 3;
    readonly classification: "operational" | "branch_confidential" | "hq_restricted";
    readonly chunks: readonly IngestedDocumentChunkInput[];
  },
): Promise<IngestedDocumentRecord[]> {
  const inserted: IngestedDocumentRecord[] = [];
  for (const chunk of params.chunks) {
    const embeddingLiteral = `[${chunk.embedding.join(",")}]`;
    const { rows } = await client.query<Record<string, unknown>>(
      `INSERT INTO erp_documents (
         tenant_id, branch_id, doc_code, title, content, required_tier, classification, embedding
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::vector(384))
       RETURNING id, tenant_id, branch_id, doc_code, title, required_tier, classification, created_at`,
      [
        params.tenantId,
        params.branchId,
        chunk.doc_code,
        chunk.title,
        chunk.content,
        params.requiredTier,
        params.classification,
        embeddingLiteral,
      ],
    );
    const row = rows[0];
    if (!row) {
      throw new Error(`FAIL_CLOSED: insert into erp_documents returned no row for '${chunk.doc_code}'`);
    }
    inserted.push({
      id: String(row.id),
      tenant_id: String(row.tenant_id),
      branch_id: String(row.branch_id),
      doc_code: String(row.doc_code),
      title: String(row.title),
      required_tier: Number(row.required_tier),
      classification: String(row.classification),
      created_at: normalizeIsoTimestamp(row.created_at),
    });
  }
  return inserted;
}

export async function deleteErpDocumentsByCodes(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly docCodes: readonly string[];
  },
): Promise<string[]> {
  if (params.docCodes.length === 0) {
    return [];
  }
  const { rows } = await client.query<{ doc_code: string }>(
    `DELETE FROM erp_documents
      WHERE tenant_id = $1
        AND branch_id = $2
        AND doc_code = ANY($3::text[])
      RETURNING doc_code`,
    [params.tenantId, params.branchId, [...params.docCodes]],
  );
  return rows.map((r) => String(r.doc_code));
}

export async function getIdempotencyEntryForUpdate(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly toolName: string;
    readonly idempotencyKey: string;
  },
): Promise<IdempotencyLedgerRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       id, tenant_id, branch_id, idempotency_key, tool_name, request_hash,
       status, pre_image, post_image, required_tier, created_at, rolled_back_at
     FROM idempotency_ledger
     WHERE tenant_id = $1
       AND tool_name = $2
       AND idempotency_key = $3
     FOR UPDATE`,
    [params.tenantId, params.toolName, params.idempotencyKey],
  );
  if (!rows[0]) {
    return null;
  }
  const raw = rows[0];
  return {
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    idempotency_key: String(raw.idempotency_key),
    tool_name: String(raw.tool_name),
    request_hash: String(raw.request_hash),
    status: String(raw.status) as IdempotencyLedgerRow["status"],
    pre_image: (raw.pre_image ?? null) as Record<string, unknown> | null,
    post_image: (raw.post_image ?? null) as Record<string, unknown> | null,
    required_tier: Number(raw.required_tier),
    created_at: normalizeIsoTimestamp(raw.created_at),
    rolled_back_at: raw.rolled_back_at === null ? null : normalizeIsoTimestamp(raw.rolled_back_at),
  };
}

export async function insertIdempotencyEntry(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly idempotencyKey: string;
    readonly toolName: string;
    readonly requestHash: string;
    readonly status: IdempotencyLedgerRow["status"];
    readonly preImage: Record<string, unknown> | null;
    readonly postImage: Record<string, unknown> | null;
    readonly requiredTier: 2 | 3;
  },
): Promise<string> {
  const { rows } = await client.query<{ id: string }>(
    `INSERT INTO idempotency_ledger (
       tenant_id, branch_id, idempotency_key, tool_name, request_hash,
       status, pre_image, post_image, required_tier
     ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9)
     RETURNING id`,
    [
      params.tenantId,
      params.branchId,
      params.idempotencyKey,
      params.toolName,
      params.requestHash,
      params.status,
      params.preImage === null ? null : JSON.stringify(params.preImage),
      params.postImage === null ? null : JSON.stringify(params.postImage),
      params.requiredTier,
    ],
  );
  if (!rows[0]) {
    throw new Error("FAIL_CLOSED: failed to insert idempotency_ledger row");
  }
  return String(rows[0].id);
}

export async function markIdempotencyApplied(
  client: PoolClient,
  params: {
    readonly id: string;
    readonly preImage: Record<string, unknown>;
    readonly postImage: Record<string, unknown>;
  },
): Promise<void> {
  await client.query(
    `UPDATE idempotency_ledger
        SET status = 'APPLIED',
            pre_image = $2::jsonb,
            post_image = $3::jsonb
      WHERE id = $1`,
    [params.id, JSON.stringify(params.preImage), JSON.stringify(params.postImage)],
  );
}

export async function markIdempotencyRolledBack(
  client: PoolClient,
  ledgerId: string,
): Promise<void> {
  await client.query(
    `UPDATE idempotency_ledger
        SET status = 'ROLLED_BACK',
            rolled_back_at = now()
      WHERE id = $1`,
    [ledgerId],
  );
}

export async function getHitlApprovalByIdempotencyForUpdate(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly toolName: string;
    readonly idempotencyKey: string;
  },
): Promise<HitlApprovalRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT *
       FROM hitl_approvals
      WHERE tenant_id = $1
        AND tool_name = $2
        AND idempotency_key = $3
      FOR UPDATE`,
    [params.tenantId, params.toolName, params.idempotencyKey],
  );
  return rows[0] ? mapHitlRow(rows[0]) : null;
}

export async function getHitlApprovalByIdForUpdate(
  client: PoolClient,
  approvalId: string,
): Promise<HitlApprovalRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT *
       FROM hitl_approvals
      WHERE approval_id = $1
      FOR UPDATE`,
    [approvalId],
  );
  return rows[0] ? mapHitlRow(rows[0]) : null;
}

export async function insertHitlApproval(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly targetBranchId: string | null;
    readonly toolName: KnownToolName;
    readonly requestedBySub: string;
    readonly requestedByTier: 2 | 3;
    readonly idempotencyKey: string;
    readonly requestPayloadHash: string;
    readonly requestPayload: Record<string, unknown>;
    readonly shadowDiff: Record<string, unknown>;
    readonly expiresAtIso: string;
  },
): Promise<HitlApprovalRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `INSERT INTO hitl_approvals (
       tenant_id, branch_id, target_branch_id, tool_name, risk_class, status,
       requested_by_sub, requested_by_tier, required_approver_tier, required_tier,
       idempotency_key, request_payload_hash, request_payload, shadow_diff, expires_at
     ) VALUES (
       $1, $2, $3, $4, 2, 'PENDING_HITL',
       $5, $6, 3, 2,
       $7, $8, $9::jsonb, $10::jsonb, $11::timestamptz
     )
     RETURNING *`,
    [
      params.tenantId,
      params.branchId,
      params.targetBranchId,
      params.toolName,
      params.requestedBySub,
      params.requestedByTier,
      params.idempotencyKey,
      params.requestPayloadHash,
      JSON.stringify(params.requestPayload),
      JSON.stringify(params.shadowDiff),
      params.expiresAtIso,
    ],
  );
  if (!rows[0]) {
    throw new Error("FAIL_CLOSED: failed to stage hitl_approvals row");
  }
  return mapHitlRow(rows[0]);
}

export async function markHitlApprovalExecuted(
  client: PoolClient,
  params: {
    readonly approvalId: string;
    readonly decidedBySub: string;
    readonly decisionReason: string;
  },
): Promise<HitlApprovalRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `UPDATE hitl_approvals
        SET status = 'EXECUTED',
            decided_by_sub = $2,
            decided_by_tier = 3,
            decision_reason = $3,
            decided_at = now()
      WHERE approval_id = $1
        AND status = 'PENDING_HITL'
      RETURNING *`,
    [params.approvalId, params.decidedBySub, params.decisionReason.slice(0, 512)],
  );
  if (!rows[0]) {
    throw new Error(`FAIL_CLOSED: failed to transition hitl_approval '${params.approvalId}' to EXECUTED`);
  }
  return mapHitlRow(rows[0]);
}

export async function listHitlApprovals(
  client: PoolClient,
  params: {
    readonly status?: HitlStatus;
    readonly limit: number;
  },
): Promise<HitlApprovalRow[]> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT *
       FROM hitl_approvals
      WHERE ($1::text IS NULL OR status = $1)
      ORDER BY created_at DESC
      LIMIT $2`,
    [params.status ?? null, params.limit],
  );
  return rows.map(mapHitlRow);
}

// ============================================================================
// Dynamic Org-Chart Sector & Healthcare ERP Repository Queries (under odin_app RLS)
// ============================================================================

export async function getTenantSectorAndUnitCount(
  client: PoolClient,
  tenantId: string,
): Promise<TenantOrgInfo | null> {
  const { rows } = await client.query<{
    tenant_id: string;
    sector: Sector;
    is_active: boolean;
    active_unit_count: number;
  }>(
    `SELECT t.tenant_id,
            t.sector,
            t.is_active,
            (SELECT count(*)::int FROM org_units u WHERE u.tenant_id = t.tenant_id AND u.is_active = true) AS active_unit_count
       FROM org_tenants t
      WHERE t.tenant_id = $1`,
    [tenantId],
  );
  const row = rows[0];
  if (!row) {
    return null;
  }
  return {
    tenant_id: row.tenant_id,
    sector: row.sector,
    is_active: row.is_active,
    active_unit_count: Number(row.active_unit_count),
  };
}

function mapWardSupplyRow(raw: Record<string, unknown>): WardSupplyRow {
  return {
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    unit_id: String(raw.unit_id),
    supply_code: String(raw.supply_code),
    supply_name: String(raw.supply_name),
    category: String(raw.category) as WardSupplyRow["category"],
    quantity: Number(raw.quantity),
    par_level: Number(raw.par_level),
    unit_cost: Number(raw.unit_cost),
    controlled_substance: Boolean(raw.controlled_substance),
    required_tier: Number(raw.required_tier),
    classification: String(raw.classification),
    updated_at: normalizeIsoTimestamp(raw.updated_at),
  };
}

export async function lookupWardSupplies(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly unitId: string;
    readonly supplyCode?: string;
    readonly category?: string;
    readonly controlledOnly?: boolean;
    readonly limit: number;
  },
): Promise<WardSupplyRow[]> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT id, tenant_id, unit_id, supply_code, supply_name, category,
            quantity, par_level, unit_cost, controlled_substance,
            required_tier, classification, updated_at
       FROM health_ward_supplies
      WHERE tenant_id = $1
        AND unit_id = $2
        AND ($3::text IS NULL OR supply_code = $3)
        AND ($4::text IS NULL OR category = $4)
        AND ($5::boolean IS NULL OR controlled_substance = $5)
      ORDER BY supply_code ASC
      LIMIT $6`,
    [
      params.tenantId,
      params.unitId,
      params.supplyCode ?? null,
      params.category ?? null,
      params.controlledOnly ?? null,
      params.limit,
    ],
  );
  return rows.map(mapWardSupplyRow);
}

export async function getWardSupplyForUpdate(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly unitId: string;
    readonly supplyCode: string;
  },
): Promise<WardSupplyRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT id, tenant_id, unit_id, supply_code, supply_name, category,
            quantity, par_level, unit_cost, controlled_substance,
            required_tier, classification, updated_at
       FROM health_ward_supplies
      WHERE tenant_id = $1
        AND unit_id = $2
        AND supply_code = $3
      FOR UPDATE`,
    [params.tenantId, params.unitId, params.supplyCode],
  );
  return rows[0] ? mapWardSupplyRow(rows[0]) : null;
}

export async function getWardSupplyReadOnly(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly unitId: string;
    readonly supplyCode: string;
  },
): Promise<WardSupplyRow | null> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT id, tenant_id, unit_id, supply_code, supply_name, category,
            quantity, par_level, unit_cost, controlled_substance,
            required_tier, classification, updated_at
       FROM health_ward_supplies
      WHERE tenant_id = $1
        AND unit_id = $2
        AND supply_code = $3`,
    [params.tenantId, params.unitId, params.supplyCode],
  );
  return rows[0] ? mapWardSupplyRow(rows[0]) : null;
}

export async function updateWardSupplyQuantity(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly unitId: string;
    readonly supplyCode: string;
    readonly nextQuantity: number;
  },
): Promise<WardSupplyRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `UPDATE health_ward_supplies
        SET quantity = $4,
            updated_at = now()
      WHERE tenant_id = $1
        AND unit_id = $2
        AND supply_code = $3
      RETURNING id, tenant_id, unit_id, supply_code, supply_name, category,
                quantity, par_level, unit_cost, controlled_substance,
                required_tier, classification, updated_at`,
    [params.tenantId, params.unitId, params.supplyCode, params.nextQuantity],
  );
  if (!rows[0]) {
    throw new Error(`FAIL_CLOSED: ward supply row missing during update (${params.unitId}/${params.supplyCode})`);
  }
  return mapWardSupplyRow(rows[0]);
}

export async function upsertTransferredWardSupply(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly targetUnitId: string;
    readonly sourceTemplate: WardSupplyRow;
    readonly addedQuantity: number;
  },
): Promise<WardSupplyRow> {
  const { rows } = await client.query<Record<string, unknown>>(
    `INSERT INTO health_ward_supplies (
       tenant_id, unit_id, supply_code, supply_name, category,
       quantity, par_level, unit_cost, controlled_substance, required_tier, classification
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
     ON CONFLICT (tenant_id, unit_id, supply_code) DO UPDATE
       SET quantity = health_ward_supplies.quantity + EXCLUDED.quantity,
           updated_at = now()
     RETURNING id, tenant_id, unit_id, supply_code, supply_name, category,
               quantity, par_level, unit_cost, controlled_substance,
               required_tier, classification, updated_at`,
    [
      params.tenantId,
      params.targetUnitId,
      params.sourceTemplate.supply_code,
      params.sourceTemplate.supply_name,
      params.sourceTemplate.category,
      params.addedQuantity,
      params.sourceTemplate.par_level,
      params.sourceTemplate.unit_cost,
      params.sourceTemplate.controlled_substance,
      params.sourceTemplate.required_tier,
      params.sourceTemplate.classification,
    ],
  );
  if (!rows[0]) {
    throw new Error("FAIL_CLOSED: failed to upsert destination ward supply row");
  }
  return mapWardSupplyRow(rows[0]);
}

export async function queryHealthDeptMetrics(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly unitId: string;
    readonly fromDate?: string;
    readonly toDate?: string;
    readonly limit: number;
  },
): Promise<HealthDeptMetricRow[]> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT id, tenant_id, unit_id, metric_date, patient_encounters,
            formulary_spend, billing_variance, compliance_incidents,
            required_tier, classification
       FROM health_dept_metrics
      WHERE tenant_id = $1
        AND unit_id = $2
        AND ($3::date IS NULL OR metric_date >= $3::date)
        AND ($4::date IS NULL OR metric_date <= $4::date)
      ORDER BY metric_date DESC
      LIMIT $5`,
    [params.tenantId, params.unitId, params.fromDate ?? null, params.toDate ?? null, params.limit],
  );
  return rows.map((raw) => ({
    id: String(raw.id),
    tenant_id: String(raw.tenant_id),
    unit_id: String(raw.unit_id),
    metric_date: normalizeDateOnly(raw.metric_date),
    patient_encounters: Number(raw.patient_encounters),
    formulary_spend: Number(raw.formulary_spend),
    billing_variance: Number(raw.billing_variance),
    compliance_incidents: Number(raw.compliance_incidents),
    required_tier: Number(raw.required_tier),
    classification: String(raw.classification),
  }));
}
