import { randomUUID } from "node:crypto";
import {
  getToolManifest,
  type ActorTier,
  type AuditEventType,
  type AuditVerdict,
  type RiskClass,
  type Tier,
} from "@odin/contracts";
import pg, { type Pool, type PoolClient, type PoolConfig } from "pg";

const { Pool: PgPool } = pg;

export const SYSTEM_AUDIT_TENANT = "tenant_system";
export const SYSTEM_AUDIT_BRANCH = "branch_system";

export interface RlsSessionContext {
  readonly tenantId: string;
  readonly tier: Tier;
  readonly branchId: string;
  readonly authorizedBranches?: readonly string[];
}

export interface AuditWriteInput {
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

export interface AuditHook {
  beforeAuditInsert?(entry: AuditWriteInput): Promise<void> | void;
}

export function createPoolConfig(connectionString: string): PoolConfig {
  const url = new URL(connectionString);
  const sslmode = (url.searchParams.get("sslmode") ?? "").toLowerCase();

  let ssl: PoolConfig["ssl"];
  if (sslmode === "disable") {
    ssl = false;
  } else if (sslmode === "no-verify") {
    ssl = { rejectUnauthorized: false };
  } else if (
    sslmode === "require" ||
    sslmode === "verify-ca" ||
    sslmode === "verify-full" ||
    sslmode === ""
  ) {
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

export class AuditPersistenceError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
  }
}

export class RlsPostgresStore {
  private readonly pool: Pool;
  private readonly auditHook: AuditHook | undefined;

  constructor(databaseAppUrl: string, auditHook?: AuditHook) {
    const parsed = new URL(databaseAppUrl);
    if (decodeURIComponent(parsed.username) !== "odin_app") {
      throw new Error("SECURITY_VIOLATION: RlsPostgresStore requires 'odin_app' connection URI");
    }
    this.pool = new PgPool(createPoolConfig(databaseAppUrl));
    this.auditHook = auditHook;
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
        throw new Error(`SECURITY_VIOLATION: unsafe DB role '${row?.role_name ?? "unknown"}'`);
      }
      return { ok: true, role: row.role_name };
    } finally {
      client.release();
    }
  }

  async withRlsTransaction<T>(
    ctx: RlsSessionContext,
    fn: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    const authorizedBranchesCsv =
      ctx.tier === 3
        ? ctx.authorizedBranches && ctx.authorizedBranches.length > 0
          ? ctx.authorizedBranches.join(",")
          : ctx.branchId
        : ctx.branchId;

    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [ctx.tenantId]);
      await client.query("SELECT set_config('app.tier', $1, true)", [String(ctx.tier)]);
      await client.query("SELECT set_config('app.branch_id', $1, true)", [ctx.branchId]);
      await client.query("SELECT set_config('app.authorized_branches', $1, true)", [
        authorizedBranchesCsv,
      ]);

      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async withSavepoint<T>(
    client: PoolClient,
    savepointName: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    if (!/^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/.test(savepointName)) {
      throw new Error(`FAIL_CLOSED: invalid SQL savepoint name '${savepointName}'`);
    }
    await client.query(`SAVEPOINT ${savepointName}`);
    try {
      return await fn();
    } finally {
      await client.query(`ROLLBACK TO SAVEPOINT ${savepointName}`);
      await client.query(`RELEASE SAVEPOINT ${savepointName}`);
    }
  }

  /**
   * Appends a tamper-evident audit row inside an existing RLS transaction.
   * Omits RETURNING so Tier 1 sessions succeed while Tier 1 SELECT remains blocked by RLS.
   * Any failure throws AuditPersistenceError so the enclosing transaction rolls back atomically.
   */
  async insertAuditInTx(client: PoolClient, entry: AuditWriteInput): Promise<AuditWriteReceipt> {
    const eventId = entry.eventId ?? randomUUID();
    const safeToolName =
      entry.toolName && getToolManifest(entry.toolName) !== null ? entry.toolName : null;
    const safeRiskClass = safeToolName !== null ? entry.riskClass : null;

    try {
      if (this.auditHook?.beforeAuditInsert) {
        await this.auditHook.beforeAuditInsert(entry);
      }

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

      return { eventId };
    } catch (err) {
      throw new AuditPersistenceError(
        `Audit persistence failed; aborting guarded operation (Law 5): ${
          err instanceof Error ? err.message : String(err)
        }`,
        err,
      );
    }
  }

  /**
   * Commits an audit log entry in a standalone RLS transaction (used for DENY / SECURITY_VIOLATION
   * responses after any rejected work transaction has rolled back).
   */
  async recordStandaloneAudit(
    entry: AuditWriteInput,
    rlsOverride?: RlsSessionContext,
  ): Promise<AuditWriteReceipt> {
    const rlsCtx: RlsSessionContext = rlsOverride ?? {
      tenantId: entry.tenantId,
      tier: entry.actorTier === 0 ? 1 : entry.actorTier,
      branchId: entry.branchId,
      authorizedBranches: [entry.branchId],
    };

    return this.withRlsTransaction(rlsCtx, async (client) => {
      return this.insertAuditInTx(client, entry);
    });
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
