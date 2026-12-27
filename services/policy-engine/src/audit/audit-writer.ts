import { randomUUID } from "node:crypto";
import {
  getToolManifest,
  type ActorTier,
  type AuditEventType,
  type AuditVerdict,
  type RiskClass,
} from "@odin/contracts";
import pg, { type Pool, type PoolConfig } from "pg";

const { Pool: PgPool } = pg;

export interface AuditWriteRecord {
  readonly eventId?: string;
  readonly tenantId: string;
  readonly branchId: string;
  readonly actorSub: string;
  readonly actorTier: ActorTier;
  readonly eventType: AuditEventType;
  readonly verdict: AuditVerdict;
  readonly toolName: string | null;
  readonly riskClass: RiskClass | null;
  readonly policyDecisionId: string | null;
  readonly oboTokenJti: string | null;
  readonly hitlApprovalId: string | null;
  readonly payload: Record<string, unknown>;
}

export interface AuditWriteReceipt {
  readonly eventId: string;
}

export interface AuditWriter {
  record(entry: AuditWriteRecord): Promise<AuditWriteReceipt>;
  verifyHealth(): Promise<{ ok: boolean; role: string }>;
  close(): Promise<void>;
}

export function createPoolConfig(connectionString: string): PoolConfig {
  const url = new URL(connectionString);
  const sslmode = (url.searchParams.get("sslmode") ?? "").toLowerCase();

  let ssl: PoolConfig["ssl"];
  if (sslmode === "disable") {
    ssl = false;
  } else if (sslmode === "no-verify") {
    ssl = { rejectUnauthorized: false };
  } else if (sslmode === "require" || sslmode === "verify-ca" || sslmode === "verify-full" || sslmode === "") {
    ssl =
      sslmode === "" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")
        ? false
        : { rejectUnauthorized: true };
  } else {
    ssl = { rejectUnauthorized: true };
  }

  return {
    host: url.hostname,
    port: url.port ? Number(url.port) : 5432,
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    database: decodeURIComponent(url.pathname.replace(/^\//, "")) || "neondb",
    ssl,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  };
}

export class PostgresAuditWriter implements AuditWriter {
  private readonly pool: Pool;

  constructor(databaseAppUrl: string) {
    const parsed = new URL(databaseAppUrl);
    if (decodeURIComponent(parsed.username) !== "odin_app") {
      throw new Error("SECURITY_VIOLATION: PostgresAuditWriter requires 'odin_app' connection URI");
    }
    this.pool = new PgPool(createPoolConfig(databaseAppUrl));
  }

  async verifyHealth(): Promise<{ ok: boolean; role: string }> {
    const client = await this.pool.connect();
    try {
      const { rows } = await client.query<{
        role_name: string;
        rolsuper: boolean;
        rolbypassrls: boolean;
      }>(
        `SELECT current_user AS role_name, rolsuper, rolbypassrls
           FROM pg_roles
          WHERE rolname = current_user`,
      );
      const row = rows[0];
      if (!row || row.role_name !== "odin_app" || row.rolsuper || row.rolbypassrls) {
        throw new Error(
          `SECURITY_VIOLATION: unsafe audit DB role '${row?.role_name ?? "unknown"}'`,
        );
      }
      return { ok: true, role: row.role_name };
    } finally {
      client.release();
    }
  }

  async record(entry: AuditWriteRecord): Promise<AuditWriteReceipt> {
    const eventId = entry.eventId ?? randomUUID();
    // Only known manifest tool names are stored in the typed tool_name column;
    // unknown or malformed tool strings remain safely inside JSONB payload.
    const safeToolName =
      entry.toolName && getToolManifest(entry.toolName) !== null ? entry.toolName : null;
    const safeRiskClass = safeToolName !== null ? entry.riskClass : null;
    // PostgreSQL RLS odin_has_valid_context() requires app.tier in {'1','2','3'}.
    const rlsTier = entry.actorTier === 0 ? "1" : String(entry.actorTier);

    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [entry.tenantId]);
      await client.query("SELECT set_config('app.tier', $1, true)", [rlsTier]);
      await client.query("SELECT set_config('app.branch_id', $1, true)", [entry.branchId]);
      await client.query("SELECT set_config('app.authorized_branches', '', true)");

      // CRITICAL (Milestone 1.1 RLS invariant):
      // Omit RETURNING so Tier 1 sessions succeed while Tier 1 SELECT remains blocked by RLS.
      await client.query(
        `INSERT INTO audit_logs (
           event_id,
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
           payload
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)`,
        [
          eventId,
          entry.tenantId,
          entry.branchId,
          entry.actorSub,
          entry.actorTier,
          entry.eventType,
          entry.verdict,
          safeToolName,
          safeRiskClass,
          entry.policyDecisionId,
          entry.oboTokenJti,
          entry.hitlApprovalId,
          JSON.stringify(entry.payload),
        ],
      );

      await client.query("COMMIT");
      return { eventId };
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
