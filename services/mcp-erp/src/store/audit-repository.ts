import { createHash } from "node:crypto";
import type { ActorTier, AuditEventType, AuditVerdict, RiskClass, Tier } from "@odin/contracts";
import type { PoolClient } from "pg";
import { canonicalJson } from "../risk-gate/canonical-hash.js";

const GENESIS_HASH = "0".repeat(64);

export interface AuditLogVerifiedRow {
  readonly event_id: string;
  readonly seq_no: number;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly actor_sub: string;
  readonly actor_tier: ActorTier;
  readonly event_type: AuditEventType;
  readonly verdict: AuditVerdict;
  readonly tool_name: string | null;
  readonly risk_class: RiskClass | null;
  readonly policy_decision_id: string | null;
  readonly obo_token_jti: string | null;
  readonly hitl_approval_id: string | null;
  readonly payload: Record<string, unknown>;
  readonly prev_hash: string;
  readonly record_hash: string;
  readonly created_at: string;
  readonly sql_hash_valid: boolean;
  readonly node_hash_valid: boolean;
  readonly prev_link_valid: boolean | null;
}

export type AuditChainStatus = "VALID" | "PARTIAL_BRANCH_SCOPE" | "RLS_REDACTED" | "EMPTY" | "BROKEN";

export interface AuditChainIntegrity {
  readonly status: AuditChainStatus;
  readonly verified: boolean | null;
  readonly visible_count: number;
  readonly all_visible_row_hashes_valid: boolean;
  readonly contiguous_chain: boolean;
  readonly head_seq_no: number | null;
  readonly head_record_hash: string | null;
  readonly broken_at_seq_no: number | null;
  readonly reason: string;
}

export interface AuditLogsQueryResult {
  readonly total_visible_count: number;
  readonly count: number;
  readonly chain_integrity: AuditChainIntegrity;
  readonly logs: AuditLogVerifiedRow[];
}

function normalizeIsoMillis(value: unknown): string {
  if (value instanceof Date) {
    return value.toISOString();
  }
  return new Date(String(value)).toISOString();
}

export function computeAuditRecordHashNode(row: {
  readonly event_id: string;
  readonly seq_no: number;
  readonly tenant_id: string;
  readonly branch_id: string;
  readonly actor_sub: string;
  readonly actor_tier: number;
  readonly event_type: string;
  readonly verdict: string;
  readonly tool_name: string | null;
  readonly risk_class: number | null;
  readonly policy_decision_id: string | null;
  readonly obo_token_jti: string | null;
  readonly hitl_approval_id: string | null;
  readonly payload: Record<string, unknown>;
  readonly prev_hash: string;
  readonly created_at: string;
}): string {
  const canonicalPayload = canonicalJson({
    event_id: row.event_id,
    seq_no: Number(row.seq_no),
    tenant_id: row.tenant_id,
    branch_id: row.branch_id,
    actor_sub: row.actor_sub,
    actor_tier: Number(row.actor_tier),
    event_type: row.event_type,
    verdict: row.verdict,
    tool_name: row.tool_name ?? null,
    risk_class: row.risk_class === null || row.risk_class === undefined ? null : Number(row.risk_class),
    policy_decision_id: row.policy_decision_id ?? null,
    obo_token_jti: row.obo_token_jti ?? null,
    hitl_approval_id: row.hitl_approval_id ?? null,
    payload: row.payload ?? {},
    created_at: normalizeIsoMillis(row.created_at),
  });
  return createHash("sha256").update(`${canonicalPayload}${row.prev_hash}`, "utf8").digest("hex");
}

function mapRawAuditRow(
  raw: Record<string, unknown>,
): Omit<AuditLogVerifiedRow, "prev_link_valid"> {
  const createdAt = normalizeIsoMillis(raw.created_at);
  const payload =
    raw.payload !== null && typeof raw.payload === "object" && !Array.isArray(raw.payload)
      ? (raw.payload as Record<string, unknown>)
      : {};
  const mappedBase = {
    event_id: String(raw.event_id),
    seq_no: Number(raw.seq_no),
    tenant_id: String(raw.tenant_id),
    branch_id: String(raw.branch_id),
    actor_sub: String(raw.actor_sub),
    actor_tier: Number(raw.actor_tier) as ActorTier,
    event_type: String(raw.event_type) as AuditEventType,
    verdict: String(raw.verdict) as AuditVerdict,
    tool_name: raw.tool_name === null || raw.tool_name === undefined ? null : String(raw.tool_name),
    risk_class:
      raw.risk_class === null || raw.risk_class === undefined
        ? null
        : (Number(raw.risk_class) as RiskClass),
    policy_decision_id:
      raw.policy_decision_id === null || raw.policy_decision_id === undefined
        ? null
        : String(raw.policy_decision_id),
    obo_token_jti:
      raw.obo_token_jti === null || raw.obo_token_jti === undefined
        ? null
        : String(raw.obo_token_jti),
    hitl_approval_id:
      raw.hitl_approval_id === null || raw.hitl_approval_id === undefined
        ? null
        : String(raw.hitl_approval_id),
    payload,
    prev_hash: String(raw.prev_hash),
    record_hash: String(raw.record_hash),
    created_at: createdAt,
  };

  const nodeRecomputed = computeAuditRecordHashNode(mappedBase);
  const sqlRecomputed =
    typeof raw.sql_recomputed_hash === "string" ? raw.sql_recomputed_hash : mappedBase.record_hash;

  return {
    ...mappedBase,
    sql_hash_valid: sqlRecomputed === mappedBase.record_hash,
    node_hash_valid: nodeRecomputed === mappedBase.record_hash,
  };
}

/**
 * Verifies SHA-256 `prev_hash -> record_hash` linkage across all RLS-visible rows
 * (sorted ascending by `seq_no`).
 */
export function verifyAuditChainRows(
  rawRows: readonly Record<string, unknown>[],
  options: {
    readonly actorTier: Tier;
    readonly expectFullTenantChain?: boolean;
  },
): {
  readonly rows: AuditLogVerifiedRow[];
  readonly integrity: AuditChainIntegrity;
} {
  if (rawRows.length === 0) {
    if (options.actorTier === 1) {
      return {
        rows: [],
        integrity: {
          status: "RLS_REDACTED",
          verified: null,
          visible_count: 0,
          all_visible_row_hashes_valid: true,
          contiguous_chain: false,
          head_seq_no: null,
          head_record_hash: null,
          broken_at_seq_no: null,
          reason:
            "PostgreSQL FORCE ROW LEVEL SECURITY blocks Tier 1 SELECT on audit_logs (0 rows returned).",
        },
      };
    }
    return {
      rows: [],
      integrity: {
        status: "EMPTY",
        verified: null,
        visible_count: 0,
        all_visible_row_hashes_valid: true,
        contiguous_chain: false,
        head_seq_no: null,
        head_record_hash: null,
        broken_at_seq_no: null,
        reason: "No audit rows visible in current RLS scope.",
      },
    };
  }

  const mapped = rawRows.map(mapRawAuditRow).sort((a, b) => a.seq_no - b.seq_no);
  const expectFull = options.expectFullTenantChain ?? options.actorTier === 3;

  let allRowHashesValid = true;
  let contiguous = true;
  let brokenAtSeqNo: number | null = null;
  let brokenReason: string | null = null;
  const verifiedRows: AuditLogVerifiedRow[] = [];

  for (let i = 0; i < mapped.length; i += 1) {
    const current = mapped[i]!;
    const prev = i > 0 ? mapped[i - 1]! : null;

    if (!current.sql_hash_valid || !current.node_hash_valid) {
      allRowHashesValid = false;
      contiguous = false;
      if (brokenAtSeqNo === null) {
        brokenAtSeqNo = current.seq_no;
        brokenReason = `SHA-256 record_hash mismatch at seq_no=${current.seq_no}.`;
      }
    }

    let prevLinkValid: boolean | null = null;
    if (current.seq_no === 1) {
      prevLinkValid = current.prev_hash === GENESIS_HASH;
      if (!prevLinkValid && brokenAtSeqNo === null) {
        brokenAtSeqNo = current.seq_no;
        brokenReason = `Genesis prev_hash mismatch at seq_no=1.`;
      }
      if (!prevLinkValid) {
        contiguous = false;
      }
    } else if (prev !== null && current.seq_no === prev.seq_no + 1) {
      prevLinkValid = current.prev_hash === prev.record_hash;
      if (!prevLinkValid && brokenAtSeqNo === null) {
        brokenAtSeqNo = current.seq_no;
        brokenReason = `Broken prev_hash -> record_hash link between seq_no=${prev.seq_no} and seq_no=${current.seq_no}.`;
      }
      if (!prevLinkValid) {
        contiguous = false;
      }
    } else {
      // Missing preceding seq_no in visible result set (expected under Tier 2 branch RLS,
      // or tamper gap if Tier 3 holds full tenant branch visibility).
      contiguous = false;
      prevLinkValid = expectFull ? false : null;
      if (expectFull && brokenAtSeqNo === null) {
        const expected = prev ? prev.seq_no + 1 : 1;
        brokenAtSeqNo = current.seq_no;
        brokenReason = `Sequence gap detected in full-tenant audit chain: expected seq_no=${expected}, got seq_no=${current.seq_no}.`;
      }
    }

    verifiedRows.push({
      ...current,
      prev_link_valid: prevLinkValid,
    });
  }

  const head = verifiedRows[verifiedRows.length - 1]!;
  let status: AuditChainStatus;
  let verified: boolean;
  let reason: string;

  if (brokenAtSeqNo !== null || !allRowHashesValid) {
    status = "BROKEN";
    verified = false;
    reason = brokenReason ?? "Audit chain hash verification failed.";
  } else if (!contiguous) {
    status = "PARTIAL_BRANCH_SCOPE";
    verified = true;
    reason =
      `Verified ${verifiedRows.length} branch-scoped SHA-256 records; cross-branch seq_no entries are redacted by PostgreSQL RLS.`;
  } else {
    status = "VALID";
    verified = true;
    reason =
      `Verified unbroken tenant SHA-256 chain from genesis through seq_no=${head.seq_no} (${verifiedRows.length} records).`;
  }

  return {
    rows: verifiedRows,
    integrity: {
      status,
      verified,
      visible_count: verifiedRows.length,
      all_visible_row_hashes_valid: allRowHashesValid,
      contiguous_chain: contiguous,
      head_seq_no: head.seq_no,
      head_record_hash: head.record_hash,
      broken_at_seq_no: brokenAtSeqNo,
      reason,
    },
  };
}

export async function listAuditLogsWithIntegrity(
  client: PoolClient,
  params: {
    readonly actorTier: Tier;
    readonly expectFullTenantChain: boolean;
    readonly limit: number;
    readonly eventType?: AuditEventType;
    readonly verdict?: AuditVerdict;
    readonly branchId?: string;
  },
): Promise<AuditLogsQueryResult> {
  const { rows } = await client.query<Record<string, unknown>>(
    `SELECT
       event_id,
       seq_no,
       tenant_id,
       branch_id,
       actor_sub,
       actor_tier,
       event_type,
       verdict,
       tool_name,
       risk_class,
       policy_decision_id,
       obo_token_jti,
       hitl_approval_id,
       payload,
       prev_hash,
       record_hash,
       created_at,
       odin_compute_audit_hash(
         odin_canonical_audit_payload(
           event_id, seq_no, tenant_id, branch_id, actor_sub, actor_tier,
           event_type, verdict, tool_name, risk_class, policy_decision_id,
           obo_token_jti, hitl_approval_id, payload, created_at
         ),
         prev_hash
       ) AS sql_recomputed_hash
     FROM audit_logs
     ORDER BY seq_no ASC`,
  );

  const verified = verifyAuditChainRows(rows, {
    actorTier: params.actorTier,
    expectFullTenantChain: params.expectFullTenantChain,
  });

  const filtered = verified.rows.filter((row) => {
    if (params.eventType && row.event_type !== params.eventType) {
      return false;
    }
    if (params.verdict && row.verdict !== params.verdict) {
      return false;
    }
    if (params.branchId && row.branch_id !== params.branchId) {
      return false;
    }
    return true;
  });

  const newestFirstSlice = [...filtered].reverse().slice(0, params.limit);

  return {
    total_visible_count: verified.rows.length,
    count: newestFirstSlice.length,
    chain_integrity: verified.integrity,
    logs: newestFirstSlice,
  };
}
