import { randomUUID } from "node:crypto";
import type { OboTokenClaims, ToolInvocation } from "@odin/contracts";
import type { RlsPostgresStore } from "../store/rls-db.js";
import { executeRiskGatedTool, type ToolExecutionReceipt } from "./risk-gate.js";

export interface SagaCommittedStep {
  readonly branchId: string;
  readonly adjustIdempotencyKey: string;
  readonly rollbackInvocation: ToolInvocation;
  readonly receipt: ToolExecutionReceipt;
}

export interface SagaCompensationReceipt {
  readonly target_idempotency_key: string;
  readonly rollback_idempotency_key: string;
  readonly audit_event_id: string;
  readonly status: ToolExecutionReceipt["status"];
}

export class SagaRolledBackError extends Error {
  readonly causeError: unknown;
  readonly compensations: readonly SagaCompensationReceipt[];

  constructor(
    message: string,
    causeError: unknown,
    compensations: readonly SagaCompensationReceipt[],
  ) {
    super(message, { cause: causeError });
    this.causeError = causeError;
    this.compensations = compensations;
  }
}

export interface SagaWorkflowStep {
  readonly name: string;
  run(): Promise<void>;
}

/**
 * Coordinates multi-step Class 1 workflows with deterministic reverse-order compensation.
 * Whenever a downstream step fails after one or more Class 1 `erp.inventory.adjust_stock`
 * commits, each committed mutation is compensated via `erp.inventory.rollback_adjustment`.
 */
export class SagaCoordinator {
  private readonly committedSteps: SagaCommittedStep[] = [];
  private readonly executor: (
    claims: OboTokenClaims,
    invocation: ToolInvocation,
  ) => Promise<ToolExecutionReceipt>;

  constructor(
    deps:
      | { readonly store: RlsPostgresStore; readonly now?: () => Date }
      | {
          readonly executeFn: (
            claims: OboTokenClaims,
            invocation: ToolInvocation,
          ) => Promise<ToolExecutionReceipt>;
        },
  ) {
    if ("executeFn" in deps) {
      this.executor = deps.executeFn;
    } else {
      this.executor = (claims, invocation) =>
        executeRiskGatedTool({ store: deps.store, ...(deps.now ? { now: deps.now } : {}) }, claims, invocation);
    }
  }

  async commitAdjustStockStep(params: {
    readonly claims: OboTokenClaims;
    readonly invocation: ToolInvocation;
    readonly rollbackReason: string;
  }): Promise<ToolExecutionReceipt> {
    if (params.invocation.tool_name !== "erp.inventory.adjust_stock") {
      throw new Error(
        `FAIL_CLOSED: SagaCoordinator only supports Class 1 'erp.inventory.adjust_stock' (got '${params.invocation.tool_name}')`,
      );
    }
    if (!params.invocation.idempotency_key) {
      throw new Error("FAIL_CLOSED: Saga Class 1 step requires an idempotency_key");
    }

    const receipt = await this.executor(params.claims, params.invocation);
    if (!receipt.simulated && receipt.status === "EXECUTED") {
      const rollbackInvocation: ToolInvocation = {
        invocation_id: randomUUID(),
        tool_name: "erp.inventory.rollback_adjustment",
        risk_class: 1,
        tenant_id: params.invocation.tenant_id,
        branch_id: params.invocation.branch_id,
        actor_sub: params.claims.sub,
        actor_tier: params.claims.tier,
        obo_token_jti: params.claims.jti,
        shadow_mode: false,
        idempotency_key: `saga-rb-${params.invocation.idempotency_key}`.slice(0, 128),
        arguments: {
          target_idempotency_key: params.invocation.idempotency_key,
          reason: params.rollbackReason,
        },
        hitl_approval_id: null,
        requested_at: new Date().toISOString(),
      };
      this.committedSteps.push({
        branchId: params.invocation.branch_id,
        adjustIdempotencyKey: params.invocation.idempotency_key,
        rollbackInvocation,
        receipt,
      });
    }
    return receipt;
  }

  async runWithAutoRollback(params: {
    readonly rollbackClaims: OboTokenClaims;
    readonly workflowFn: (coordinator: SagaCoordinator) => Promise<void>;
  }): Promise<void> {
    try {
      await params.workflowFn(this);
    } catch (err) {
      const compensations: SagaCompensationReceipt[] = [];
      for (let i = this.committedSteps.length - 1; i >= 0; i -= 1) {
        const step = this.committedSteps[i];
        if (!step) {
          continue;
        }
        const rollbackInv: ToolInvocation = {
          ...step.rollbackInvocation,
          actor_sub: params.rollbackClaims.sub,
          actor_tier: params.rollbackClaims.tier,
          obo_token_jti: params.rollbackClaims.jti,
        };
        const rbReceipt = await this.executor(params.rollbackClaims, rollbackInv);
        compensations.push({
          target_idempotency_key: step.adjustIdempotencyKey,
          rollback_idempotency_key: rollbackInv.idempotency_key as string,
          audit_event_id: rbReceipt.audit_event_id,
          status: rbReceipt.status,
        });
      }
      throw new SagaRolledBackError(
        `Mid-workflow failure triggered automatic Saga rollback of ${compensations.length} Class 1 step(s): ${
          err instanceof Error ? err.message : String(err)
        }`,
        err,
        compensations,
      );
    }
  }
}
