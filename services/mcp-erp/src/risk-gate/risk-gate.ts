import {
  validateToolInvocation,
  type KnownToolName,
  type OboTokenClaims,
  type RiskClass,
  type ToolInvocation,
} from "@odin/contracts";
import type { PoolClient } from "pg";
import { authorizeOboScope, OboAuthError, resolveSafeAuditBranch } from "../auth/obo-verifier.js";
import {
  simulateAdjustStockShadow,
  simulateDocsIngestShadow,
  simulateDocsRollbackShadow,
  simulatePricingOverrideShadow,
  simulateRollbackAdjustmentShadow,
  simulateTransferInterbranchShadow,
} from "../shadow/shadow-engine.js";
import {
  getHitlApprovalByIdForUpdate,
  getHitlApprovalByIdempotencyForUpdate,
  getIdempotencyEntryForUpdate,
  insertHitlApproval,
  insertIdempotencyEntry,
  markHitlApprovalExecuted,
  markIdempotencyApplied,
} from "../store/erp-repository.js";
import { AuditPersistenceError, type RlsPostgresStore, type RlsSessionContext } from "../store/rls-db.js";
import {
  handleAdjustStockLive,
  handleDocsIngestLive,
  handleDocsIngestRollbackLive,
  handleDocsSearch,
  handleInventoryLookup,
  handlePricingOverrideLive,
  handleRollbackAdjustmentLive,
  handleSalesSummary,
  handleTransferInterbranchLive,
} from "../tools/handlers.js";
import {
  validateToolArguments,
  type AdjustStockArgs,
  type DocsIngestArgs,
  type DocsIngestRollbackArgs,
  type DocsIngestUploadArgs,
  type DocsSearchArgs,
  type InventoryLookupArgs,
  type PricingOverrideArgs,
  type RollbackAdjustmentArgs,
  type SalesSummaryArgs,
  type TransferInterbranchArgs,
} from "../tools/schemas.js";
import { sha256CanonicalHex } from "./canonical-hash.js";
import { RiskGateError } from "./errors.js";

export interface ToolExecutionReceipt {
  readonly statusCode: 200 | 202;
  readonly status: "EXECUTED" | "REPLAYED" | "SHADOW_PREVIEW" | "PENDING_HITL";
  readonly tool_name: KnownToolName;
  readonly risk_class: RiskClass;
  readonly simulated: boolean;
  readonly audit_event_id: string;
  readonly hitl_approval_id: string | null;
  readonly data: Record<string, unknown>;
}

export interface ExecuteToolInvocationDeps {
  readonly store: RlsPostgresStore;
  readonly now?: () => Date;
  readonly hitlTtlHours?: number;
}

function buildAuditRlsScope(claims: OboTokenClaims): {
  tenantId: string;
  branchId: string;
  rlsCtx: RlsSessionContext;
} {
  const safeBranch = resolveSafeAuditBranch(claims);
  return {
    tenantId: claims.tenant_id,
    branchId: safeBranch,
    rlsCtx: {
      tenantId: claims.tenant_id,
      tier: claims.tier,
      branchId: safeBranch,
      authorizedBranches:
        claims.tier === 3
          ? claims.authorized_branches && claims.authorized_branches.length > 0
            ? claims.authorized_branches
            : [claims.branch_id]
          : [claims.branch_id],
    },
  };
}

function extractTargetBranchFromArgs(
  toolName: KnownToolName,
  args: Record<string, unknown>,
): string | null {
  if (toolName === "erp.inventory.transfer_interbranch") {
    return typeof args.to_branch === "string" ? args.to_branch : null;
  }
  return null;
}

async function recordFailureAudit(
  store: RlsPostgresStore,
  claims: OboTokenClaims,
  err: RiskGateError,
  invocation: ToolInvocation,
): Promise<string> {
  const scope = buildAuditRlsScope(claims);
  const receipt = await store.recordStandaloneAudit(
    {
      tenantId: scope.tenantId,
      branchId: scope.branchId,
      actorSub: claims.sub,
      actorTier: claims.tier,
      eventType: err.auditEventType,
      verdict: err.auditVerdict,
      toolName: invocation.tool_name,
      riskClass: invocation.risk_class,
      policyDecisionId: null,
      oboTokenJti: claims.jti,
      hitlApprovalId: err.hitlApprovalId ?? invocation.hitl_approval_id,
      payload: {
        error_code: err.errorCode,
        message: err.message,
        target_branch_id: invocation.branch_id,
        idempotency_key: invocation.idempotency_key,
        ...err.details,
      },
    },
    scope.rlsCtx,
  );
  return receipt.eventId;
}

async function upsertExecutedLedger(
  client: PoolClient,
  params: {
    readonly tenantId: string;
    readonly branchId: string;
    readonly idempotencyKey: string;
    readonly toolName: KnownToolName;
    readonly requestHash: string;
    readonly preImage: Record<string, unknown>;
    readonly postImage: Record<string, unknown>;
  },
): Promise<void> {
  const existing = await getIdempotencyEntryForUpdate(client, {
    tenantId: params.tenantId,
    toolName: params.toolName,
    idempotencyKey: params.idempotencyKey,
  });
  if (!existing) {
    await insertIdempotencyEntry(client, {
      tenantId: params.tenantId,
      branchId: params.branchId,
      idempotencyKey: params.idempotencyKey,
      toolName: params.toolName,
      requestHash: params.requestHash,
      status: "APPLIED",
      preImage: params.preImage,
      postImage: params.postImage,
      requiredTier: 3,
    });
    return;
  }
  if (existing.request_hash !== params.requestHash) {
    throw new RiskGateError({
      statusCode: 409,
      errorCode: "IDEMPOTENCY_CONFLICT",
      message: `idempotency_key '${params.idempotencyKey}' already used with a different request payload.`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName: params.toolName,
      riskClass: 2,
    });
  }
  if (existing.status === "PENDING_HITL") {
    await markIdempotencyApplied(client, {
      id: existing.id,
      preImage: params.preImage,
      postImage: params.postImage,
    });
  }
}

export async function executeRiskGatedTool(
  deps: ExecuteToolInvocationDeps,
  claims: OboTokenClaims,
  rawInvocation: unknown,
): Promise<ToolExecutionReceipt> {
  const now = deps.now ?? (() => new Date());
  const hitlTtlMs = (deps.hitlTtlHours ?? 24) * 3600 * 1000;

  const rawRec =
    rawInvocation !== null && typeof rawInvocation === "object" && !Array.isArray(rawInvocation)
      ? (rawInvocation as Record<string, unknown>)
      : null;

  if (
    rawRec &&
    typeof rawRec.tool_name === "string" &&
    typeof rawRec.tenant_id === "string" &&
    typeof rawRec.branch_id === "string"
  ) {
    const preArgs =
      rawRec.arguments !== null && typeof rawRec.arguments === "object" && !Array.isArray(rawRec.arguments)
        ? (rawRec.arguments as Record<string, unknown>)
        : {};
    try {
      authorizeOboScope(claims, {
        toolName: rawRec.tool_name,
        tenantId: rawRec.tenant_id,
        branchId: rawRec.branch_id,
        targetBranchId:
          rawRec.tool_name === "erp.inventory.transfer_interbranch" &&
          typeof preArgs.to_branch === "string"
            ? preArgs.to_branch
            : null,
        ...(typeof rawRec.actor_sub === "string" ? { actorSub: rawRec.actor_sub } : {}),
        ...(rawRec.actor_tier === 1 || rawRec.actor_tier === 2 || rawRec.actor_tier === 3
          ? { actorTier: rawRec.actor_tier }
          : {}),
        ...(typeof rawRec.obo_token_jti === "string"
          ? { oboTokenJti: rawRec.obo_token_jti }
          : {}),
        ...(typeof rawRec.risk_class === "number" ? { riskClass: rawRec.risk_class } : {}),
      });
    } catch (err) {
      if (err instanceof OboAuthError) {
        const scope = buildAuditRlsScope(claims);
        const riskErr = new RiskGateError({
          statusCode: err.statusCode,
          errorCode: err.reasonCode,
          message: err.message,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName: rawRec.tool_name,
          riskClass: typeof rawRec.risk_class === "number" && (rawRec.risk_class === 0 || rawRec.risk_class === 1 || rawRec.risk_class === 2) ? rawRec.risk_class : null,
          hitlApprovalId: typeof rawRec.hitl_approval_id === "string" ? rawRec.hitl_approval_id : null,
        });
        const receipt = await deps.store.recordStandaloneAudit(
          {
            tenantId: scope.tenantId,
            branchId: scope.branchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: "SECURITY_VIOLATION",
            verdict: "DENY",
            toolName: rawRec.tool_name,
            riskClass: riskErr.riskClass,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: riskErr.hitlApprovalId,
            payload: {
              error_code: riskErr.errorCode,
              message: riskErr.message,
              target_branch_id: rawRec.branch_id,
            },
          },
          scope.rlsCtx,
        );
        riskErr.auditEventId = receipt.eventId;
        throw riskErr;
      }
      throw err;
    }
  }

  const envelopeCheck = validateToolInvocation(rawInvocation);
  if (!envelopeCheck.ok) {
    const scope = buildAuditRlsScope(claims);
    const receipt = await deps.store.recordStandaloneAudit(
      {
        tenantId: scope.tenantId,
        branchId: scope.branchId,
        actorSub: claims.sub,
        actorTier: claims.tier,
        eventType: "SECURITY_VIOLATION",
        verdict: "DENY",
        toolName: null,
        riskClass: null,
        policyDecisionId: null,
        oboTokenJti: claims.jti,
        hitlApprovalId: null,
        payload: {
          error_code: "INVALID_TOOL_INVOCATION",
          errors: envelopeCheck.errors,
        },
      },
      scope.rlsCtx,
    );
    const err = new RiskGateError({
      statusCode: 400,
      errorCode: "INVALID_TOOL_INVOCATION",
      message: `ToolInvocation contract validation failed: ${envelopeCheck.errors.join("; ")}`,
    });
    err.auditEventId = receipt.eventId;
    throw err;
  }

  const invocation = envelopeCheck.value;
  const targetBranchFromArgs = extractTargetBranchFromArgs(
    invocation.tool_name as KnownToolName,
    invocation.arguments,
  );

  let authorizedScope;
  try {
    authorizedScope = authorizeOboScope(claims, {
      toolName: invocation.tool_name,
      tenantId: invocation.tenant_id,
      branchId: invocation.branch_id,
      targetBranchId: targetBranchFromArgs,
      actorSub: invocation.actor_sub,
      actorTier: invocation.actor_tier,
      oboTokenJti: invocation.obo_token_jti,
      riskClass: invocation.risk_class,
    });
  } catch (err) {
    if (err instanceof OboAuthError) {
      const riskErr = new RiskGateError({
        statusCode: err.statusCode,
        errorCode: err.reasonCode,
        message: err.message,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName: invocation.tool_name,
        riskClass: invocation.risk_class,
        hitlApprovalId: invocation.hitl_approval_id,
      });
      riskErr.auditEventId = await recordFailureAudit(deps.store, claims, riskErr, invocation);
      throw riskErr;
    }
    throw err;
  }

  const toolName = authorizedScope.manifest.tool_name as KnownToolName;
  const argsCheck = validateToolArguments(toolName, invocation.arguments);
  if (!argsCheck.ok) {
    const argErr = new RiskGateError({
      statusCode: 400,
      errorCode: "INVALID_TOOL_ARGUMENTS",
      message: `Arguments for '${toolName}' failed strict schema validation: ${argsCheck.errors.join("; ")}`,
      auditEventType: "SECURITY_VIOLATION",
      auditVerdict: "DENY",
      toolName,
      riskClass: authorizedScope.manifest.risk_class,
      hitlApprovalId: invocation.hitl_approval_id,
    });
    argErr.auditEventId = await recordFailureAudit(deps.store, claims, argErr, invocation);
    throw argErr;
  }

  if (toolName === "erp.inventory.transfer_interbranch") {
    const transferArgs = argsCheck.value as TransferInterbranchArgs;
    if (transferArgs.from_branch !== invocation.branch_id) {
      const mismatchErr = new RiskGateError({
        statusCode: 403,
        errorCode: "DENY_CROSS_BRANCH",
        message: `Transfer from_branch '${transferArgs.from_branch}' must match invocation branch_id '${invocation.branch_id}'.`,
        auditEventType: "SECURITY_VIOLATION",
        auditVerdict: "DENY",
        toolName,
        riskClass: 2,
      });
      mismatchErr.auditEventId = await recordFailureAudit(deps.store, claims, mismatchErr, invocation);
      throw mismatchErr;
    }
  }

  const rlsCtx: RlsSessionContext = {
    tenantId: claims.tenant_id,
    tier: claims.tier,
    branchId: claims.tier === 3 ? invocation.branch_id : claims.branch_id,
    authorizedBranches: authorizedScope.effectiveBranches,
  };

  // Token shadow_mode=true always forces Shadow simulation; request shadow_mode=true enables dry-run preview.
  const effectiveShadowMode = claims.shadow_mode || invocation.shadow_mode;
  const auditBranchId = claims.tier === 3 ? invocation.branch_id : claims.branch_id;

  try {
    return await deps.store.withRlsTransaction(rlsCtx, async (client) => {
      // -----------------------------------------------------------------------
      // CLASS 0: Read-Only Tools
      // -----------------------------------------------------------------------
      if (authorizedScope.manifest.risk_class === 0) {
        let data: Record<string, unknown>;
        if (toolName === "erp.inventory.lookup") {
          data = await handleInventoryLookup(client, {
            tenantId: claims.tenant_id,
            branchId: invocation.branch_id,
            args: argsCheck.value as InventoryLookupArgs,
          });
        } else if (toolName === "erp.sales.summary") {
          data = await handleSalesSummary(client, {
            tenantId: claims.tenant_id,
            branchId: invocation.branch_id,
            args: argsCheck.value as SalesSummaryArgs,
          });
        } else {
          data = await handleDocsSearch(client, {
            tenantId: claims.tenant_id,
            actorTier: claims.tier,
            branchId: invocation.branch_id,
            args: argsCheck.value as DocsSearchArgs,
          });
        }

        const auditReceipt = await deps.store.insertAuditInTx(client, {
          tenantId: claims.tenant_id,
          branchId: auditBranchId,
          actorSub: claims.sub,
          actorTier: claims.tier,
          eventType: "TOOL_EXECUTION",
          verdict: "ALLOW",
          toolName,
          riskClass: 0,
          policyDecisionId: null,
          oboTokenJti: claims.jti,
          hitlApprovalId: null,
          payload: {
            invocation_id: invocation.invocation_id,
            target_branch_id: invocation.branch_id,
            arguments: argsCheck.value,
          },
        });

        return {
          statusCode: 200,
          status: "EXECUTED",
          tool_name: toolName,
          risk_class: 0,
          simulated: false,
          audit_event_id: auditReceipt.eventId,
          hitl_approval_id: null,
          data,
        };
      }

      // Class 1 & Class 2 strictly require idempotency_key
      const idempotencyKey = invocation.idempotency_key;
      if (!idempotencyKey || idempotencyKey.trim().length < 8) {
        throw new RiskGateError({
          statusCode: 400,
          errorCode: "MISSING_IDEMPOTENCY_KEY",
          message: `Class ${authorizedScope.manifest.risk_class} tool '${toolName}' requires an idempotency_key.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: authorizedScope.manifest.risk_class,
        });
      }

      // -----------------------------------------------------------------------
      // CLASS 1: Reversible Writes + Idempotency + Pre-Image Rollback
      // -----------------------------------------------------------------------
      if (authorizedScope.manifest.risk_class === 1) {
        const requestHash = sha256CanonicalHex({
          tool_name: toolName,
          tenant_id: claims.tenant_id,
          branch_id: invocation.branch_id,
          arguments: argsCheck.value,
        });

        if (effectiveShadowMode) {
          let shadowDiff;
          if (toolName === "erp.inventory.adjust_stock") {
            shadowDiff = await simulateAdjustStockShadow(deps.store, client, {
              tenantId: claims.tenant_id,
              branchId: invocation.branch_id,
              args: argsCheck.value as AdjustStockArgs,
            });
          } else if (toolName === "erp.docs.ingest") {
            const ingestArgs = argsCheck.value as DocsIngestArgs;
            shadowDiff =
              ingestArgs.action === "rollback"
                ? await simulateDocsRollbackShadow(deps.store, client, {
                    tenantId: claims.tenant_id,
                    branchId: invocation.branch_id,
                    actorTier: claims.tier as 2 | 3,
                    args: ingestArgs as DocsIngestRollbackArgs,
                  })
                : await simulateDocsIngestShadow(deps.store, client, {
                    tenantId: claims.tenant_id,
                    branchId: invocation.branch_id,
                    actorTier: claims.tier as 2 | 3,
                    args: ingestArgs as DocsIngestUploadArgs,
                  });
          } else {
            shadowDiff = await simulateRollbackAdjustmentShadow(deps.store, client, {
              tenantId: claims.tenant_id,
              branchId: invocation.branch_id,
              args: argsCheck.value as RollbackAdjustmentArgs,
            });
          }

          const auditReceipt = await deps.store.insertAuditInTx(client, {
            tenantId: claims.tenant_id,
            branchId: auditBranchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: "SHADOW_PREVIEW",
            verdict: "SHADOW",
            toolName,
            riskClass: 1,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: null,
            payload: {
              invocation_id: invocation.invocation_id,
              idempotency_key: idempotencyKey,
              request_hash: requestHash,
              shadow_diff: shadowDiff,
            },
          });

          return {
            statusCode: 200,
            status: "SHADOW_PREVIEW",
            tool_name: toolName,
            risk_class: 1,
            simulated: true,
            audit_event_id: auditReceipt.eventId,
            hitl_approval_id: null,
            data: { ...shadowDiff },
          };
        }

        // Live Class 1: check idempotency_ledger before mutating
        const existingLedger = await getIdempotencyEntryForUpdate(client, {
          tenantId: claims.tenant_id,
          toolName,
          idempotencyKey,
        });

        if (existingLedger) {
          if (existingLedger.request_hash !== requestHash) {
            throw new RiskGateError({
              statusCode: 409,
              errorCode: "IDEMPOTENCY_CONFLICT",
              message: `idempotency_key '${idempotencyKey}' was already committed with a different request payload.`,
              auditEventType: "SECURITY_VIOLATION",
              auditVerdict: "DENY",
              toolName,
              riskClass: 1,
              details: {
                existing_request_hash: existingLedger.request_hash,
                submitted_request_hash: requestHash,
              },
            });
          }

          const isRollbackAction =
            toolName === "erp.inventory.rollback_adjustment" ||
            (toolName === "erp.docs.ingest" &&
              (argsCheck.value as DocsIngestArgs).action === "rollback");
          const replayAudit = await deps.store.insertAuditInTx(client, {
            tenantId: claims.tenant_id,
            branchId: auditBranchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: isRollbackAction ? "CLASS1_ROLLBACK" : "TOOL_EXECUTION",
            verdict: isRollbackAction ? "ROLLED_BACK" : "ALLOW",
            toolName,
            riskClass: 1,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: null,
            payload: {
              invocation_id: invocation.invocation_id,
              idempotency_key: idempotencyKey,
              replayed: true,
              ledger_status: existingLedger.status,
              post_image: existingLedger.post_image,
            },
          });

          return {
            statusCode: 200,
            status: "REPLAYED",
            tool_name: toolName,
            risk_class: 1,
            simulated: false,
            audit_event_id: replayAudit.eventId,
            hitl_approval_id: null,
            data: {
              simulated: false,
              replayed: true,
              idempotency_key: idempotencyKey,
              ledger_status: existingLedger.status,
              pre_image: existingLedger.pre_image,
              post_image: existingLedger.post_image,
            },
          };
        }

        const actorTier2Or3 = claims.tier as 2 | 3;
        if (toolName === "erp.docs.ingest") {
          const ingestArgs = argsCheck.value as DocsIngestArgs;
          if (ingestArgs.action === "rollback") {
            const rbOutcome = await handleDocsIngestRollbackLive(client, {
              tenantId: claims.tenant_id,
              branchId: invocation.branch_id,
              actorTier: actorTier2Or3,
              idempotencyKey,
              requestHash,
              args: ingestArgs as DocsIngestRollbackArgs,
            });
            const rbAudit = await deps.store.insertAuditInTx(client, {
              tenantId: claims.tenant_id,
              branchId: auditBranchId,
              actorSub: claims.sub,
              actorTier: claims.tier,
              eventType: "CLASS1_ROLLBACK",
              verdict: "ROLLED_BACK",
              toolName,
              riskClass: 1,
              policyDecisionId: null,
              oboTokenJti: claims.jti,
              hitlApprovalId: null,
              payload: {
                invocation_id: invocation.invocation_id,
                idempotency_key: idempotencyKey,
                request_hash: requestHash,
                pre_image: rbOutcome.preImage,
                post_image: rbOutcome.postImage,
              },
            });
            return {
              statusCode: 200,
              status: "EXECUTED",
              tool_name: toolName,
              risk_class: 1,
              simulated: false,
              audit_event_id: rbAudit.eventId,
              hitl_approval_id: null,
              data: rbOutcome.result,
            };
          }

          const ingestOutcome = await handleDocsIngestLive(client, {
            tenantId: claims.tenant_id,
            branchId: invocation.branch_id,
            actorTier: actorTier2Or3,
            idempotencyKey,
            requestHash,
            args: ingestArgs as DocsIngestUploadArgs,
          });
          const auditReceipt = await deps.store.insertAuditInTx(client, {
            tenantId: claims.tenant_id,
            branchId: auditBranchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: "TOOL_EXECUTION",
            verdict: "ALLOW",
            toolName,
            riskClass: 1,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: null,
            payload: {
              invocation_id: invocation.invocation_id,
              idempotency_key: idempotencyKey,
              request_hash: requestHash,
              pre_image: ingestOutcome.preImage,
              post_image: ingestOutcome.postImage,
            },
          });
          return {
            statusCode: 200,
            status: "EXECUTED",
            tool_name: toolName,
            risk_class: 1,
            simulated: false,
            audit_event_id: auditReceipt.eventId,
            hitl_approval_id: null,
            data: ingestOutcome.result,
          };
        }

        if (toolName === "erp.inventory.adjust_stock") {
          const outcome = await handleAdjustStockLive(client, {
            tenantId: claims.tenant_id,
            branchId: invocation.branch_id,
            actorTier: actorTier2Or3,
            idempotencyKey,
            requestHash,
            args: argsCheck.value as AdjustStockArgs,
          });
          const auditReceipt = await deps.store.insertAuditInTx(client, {
            tenantId: claims.tenant_id,
            branchId: auditBranchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: "TOOL_EXECUTION",
            verdict: "ALLOW",
            toolName,
            riskClass: 1,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: null,
            payload: {
              invocation_id: invocation.invocation_id,
              idempotency_key: idempotencyKey,
              request_hash: requestHash,
              pre_image: outcome.preImage,
              post_image: outcome.postImage,
            },
          });
          return {
            statusCode: 200,
            status: "EXECUTED",
            tool_name: toolName,
            risk_class: 1,
            simulated: false,
            audit_event_id: auditReceipt.eventId,
            hitl_approval_id: null,
            data: outcome.result,
          };
        }

        const rollbackOutcome = await handleRollbackAdjustmentLive(client, {
          tenantId: claims.tenant_id,
          branchId: invocation.branch_id,
          actorTier: actorTier2Or3,
          idempotencyKey,
          requestHash,
          args: argsCheck.value as RollbackAdjustmentArgs,
        });
        const rollbackAudit = await deps.store.insertAuditInTx(client, {
          tenantId: claims.tenant_id,
          branchId: auditBranchId,
          actorSub: claims.sub,
          actorTier: claims.tier,
          eventType: "CLASS1_ROLLBACK",
          verdict: "ROLLED_BACK",
          toolName,
          riskClass: 1,
          policyDecisionId: null,
          oboTokenJti: claims.jti,
          hitlApprovalId: null,
          payload: {
            invocation_id: invocation.invocation_id,
            idempotency_key: idempotencyKey,
            request_hash: requestHash,
            pre_image: rollbackOutcome.preImage,
            post_image: rollbackOutcome.postImage,
          },
        });
        return {
          statusCode: 200,
          status: "EXECUTED",
          tool_name: toolName,
          risk_class: 1,
          simulated: false,
          audit_event_id: rollbackAudit.eventId,
          hitl_approval_id: null,
          data: rollbackOutcome.result,
        };
      }

      // -----------------------------------------------------------------------
      // CLASS 2: High-Impact Writes — Staging (max_risk_class = 1) vs Execution (max_risk_class = 2)
      // -----------------------------------------------------------------------
      const requestPayloadHash = sha256CanonicalHex(argsCheck.value);
      const ledgerRequestHash = sha256CanonicalHex({
        tool_name: toolName,
        tenant_id: claims.tenant_id,
        branch_id: invocation.branch_id,
        arguments: argsCheck.value,
      });

      if (claims.max_risk_class === 1) {
        // STAGING MODE ONLY: compute Shadow diff & stage PENDING_HITL; NEVER mutate live ERP tables.
        const existingHitl = await getHitlApprovalByIdempotencyForUpdate(client, {
          tenantId: claims.tenant_id,
          toolName,
          idempotencyKey,
        });

        if (existingHitl) {
          if (existingHitl.request_payload_hash !== requestPayloadHash) {
            throw new RiskGateError({
              statusCode: 409,
              errorCode: "IDEMPOTENCY_CONFLICT",
              message: `HITL staging idempotency_key '${idempotencyKey}' already used with a different payload.`,
              auditEventType: "SECURITY_VIOLATION",
              auditVerdict: "DENY",
              toolName,
              riskClass: 2,
              hitlApprovalId: existingHitl.approval_id,
            });
          }

          const replayAudit = await deps.store.insertAuditInTx(client, {
            tenantId: claims.tenant_id,
            branchId: auditBranchId,
            actorSub: claims.sub,
            actorTier: claims.tier,
            eventType: "HITL_SUBMITTED",
            verdict: "PENDING_HITL",
            toolName,
            riskClass: 2,
            policyDecisionId: null,
            oboTokenJti: claims.jti,
            hitlApprovalId: existingHitl.approval_id,
            payload: {
              invocation_id: invocation.invocation_id,
              replayed: true,
              request_payload_hash: existingHitl.request_payload_hash,
              status: existingHitl.status,
            },
          });

          return {
            statusCode: 202,
            status: "PENDING_HITL",
            tool_name: toolName,
            risk_class: 2,
            simulated: true,
            audit_event_id: replayAudit.eventId,
            hitl_approval_id: existingHitl.approval_id,
            data: {
              replayed: true,
              approval_id: existingHitl.approval_id,
              status: existingHitl.status,
              request_payload_hash: existingHitl.request_payload_hash,
              shadow_diff: existingHitl.shadow_diff,
              expires_at: existingHitl.expires_at,
            },
          };
        }

        const shadowDiff =
          toolName === "erp.pricing.override"
            ? await simulatePricingOverrideShadow(deps.store, client, {
                tenantId: claims.tenant_id,
                branchId: invocation.branch_id,
                args: argsCheck.value as PricingOverrideArgs,
              })
            : await simulateTransferInterbranchShadow(deps.store, client, {
                tenantId: claims.tenant_id,
                actorTier: claims.tier as 2 | 3,
                args: argsCheck.value as TransferInterbranchArgs,
              });

        const expiresAtIso = new Date(now().getTime() + hitlTtlMs).toISOString();
        const stagedRow = await insertHitlApproval(client, {
          tenantId: claims.tenant_id,
          branchId: invocation.branch_id,
          targetBranchId: targetBranchFromArgs,
          toolName,
          requestedBySub: claims.sub,
          requestedByTier: claims.tier as 2 | 3,
          idempotencyKey,
          requestPayloadHash,
          requestPayload: argsCheck.value as Record<string, unknown>,
          shadowDiff: shadowDiff as unknown as Record<string, unknown>,
          expiresAtIso,
        });

        const existingLedger = await getIdempotencyEntryForUpdate(client, {
          tenantId: claims.tenant_id,
          toolName,
          idempotencyKey,
        });
        if (!existingLedger) {
          await insertIdempotencyEntry(client, {
            tenantId: claims.tenant_id,
            branchId: invocation.branch_id,
            idempotencyKey,
            toolName,
            requestHash: ledgerRequestHash,
            status: "PENDING_HITL",
            preImage: shadowDiff.before,
            postImage: shadowDiff.after,
            requiredTier: claims.tier as 2 | 3,
          });
        }

        const auditReceipt = await deps.store.insertAuditInTx(client, {
          tenantId: claims.tenant_id,
          branchId: auditBranchId,
          actorSub: claims.sub,
          actorTier: claims.tier,
          eventType: "HITL_SUBMITTED",
          verdict: "PENDING_HITL",
          toolName,
          riskClass: 2,
          policyDecisionId: null,
          oboTokenJti: claims.jti,
          hitlApprovalId: stagedRow.approval_id,
          payload: {
            invocation_id: invocation.invocation_id,
            idempotency_key: idempotencyKey,
            request_payload_hash: requestPayloadHash,
            target_branch_id: targetBranchFromArgs,
            shadow_diff: shadowDiff,
            expires_at: stagedRow.expires_at,
          },
        });

        return {
          statusCode: 202,
          status: "PENDING_HITL",
          tool_name: toolName,
          risk_class: 2,
          simulated: true,
          audit_event_id: auditReceipt.eventId,
          hitl_approval_id: stagedRow.approval_id,
          data: {
            replayed: false,
            approval_id: stagedRow.approval_id,
            status: stagedRow.status,
            request_payload_hash: stagedRow.request_payload_hash,
            shadow_diff: stagedRow.shadow_diff,
            expires_at: stagedRow.expires_at,
          },
        };
      }

      // -----------------------------------------------------------------------
      // CLASS 2 EXECUTION (`claims.max_risk_class === 2`)
      // -----------------------------------------------------------------------
      if (claims.tier !== 3) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "DENY_TIER_INSUFFICIENT",
          message: `Live Class 2 execution requires Tier 3 authority (got Tier ${claims.tier}).`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: invocation.hitl_approval_id,
        });
      }

      if (!invocation.hitl_approval_id) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "MISSING_HITL_APPROVAL_ID",
          message: `Class 2 execution for '${toolName}' requires a valid hitl_approval_id.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
        });
      }

      const approvalRow = await getHitlApprovalByIdForUpdate(client, invocation.hitl_approval_id);
      if (!approvalRow) {
        throw new RiskGateError({
          statusCode: 404,
          errorCode: "HITL_NOT_FOUND",
          message: `HITL approval '${invocation.hitl_approval_id}' not found in tenant '${claims.tenant_id}'.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: invocation.hitl_approval_id,
        });
      }

      if (approvalRow.tenant_id !== claims.tenant_id) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "DENY_CROSS_TENANT",
          message: "HITL approval belongs to another tenant.",
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
        });
      }

      if (
        approvalRow.tool_name !== toolName ||
        approvalRow.branch_id !== invocation.branch_id ||
        approvalRow.target_branch_id !== targetBranchFromArgs
      ) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "HITL_SCOPE_MISMATCH",
          message: "Submitted tool_name or branch scope does not match staged HITL approval.",
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
        });
      }

      if (approvalRow.status !== "PENDING_HITL") {
        throw new RiskGateError({
          statusCode: 409,
          errorCode: "HITL_INVALID_STATUS",
          message: `HITL approval '${approvalRow.approval_id}' has status '${approvalRow.status}' (must be PENDING_HITL).`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
          details: { current_status: approvalRow.status },
        });
      }

      const expiresAtMs = Date.parse(approvalRow.expires_at);
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now().getTime()) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "HITL_EXPIRED",
          message: `HITL approval '${approvalRow.approval_id}' expired at '${approvalRow.expires_at}'.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
        });
      }

      if (claims.sub === approvalRow.requested_by_sub) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "HITL_SOD_VIOLATION",
          message: `Separation of Duties violation: '${claims.sub}' cannot execute own HITL request '${approvalRow.approval_id}'.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
        });
      }

      const storedPayloadHash = sha256CanonicalHex(approvalRow.request_payload);
      if (
        requestPayloadHash !== approvalRow.request_payload_hash ||
        storedPayloadHash !== approvalRow.request_payload_hash
      ) {
        throw new RiskGateError({
          statusCode: 403,
          errorCode: "HITL_PAYLOAD_HASH_MISMATCH",
          message: `Parameter-swap detected: submitted request_payload_hash '${requestPayloadHash}' !== approved hash '${approvalRow.request_payload_hash}'.`,
          auditEventType: "SECURITY_VIOLATION",
          auditVerdict: "DENY",
          toolName,
          riskClass: 2,
          hitlApprovalId: approvalRow.approval_id,
          details: {
            submitted_hash: requestPayloadHash,
            approved_hash: approvalRow.request_payload_hash,
          },
        });
      }

      // Shadow Mode hard guard: even with max_risk_class=2 HITL token, shadow_mode=true MUST NOT mutate ERP or EXECUTED state.
      if (effectiveShadowMode) {
        const shadowDiff =
          toolName === "erp.pricing.override"
            ? await simulatePricingOverrideShadow(deps.store, client, {
                tenantId: claims.tenant_id,
                branchId: invocation.branch_id,
                args: argsCheck.value as PricingOverrideArgs,
              })
            : await simulateTransferInterbranchShadow(deps.store, client, {
                tenantId: claims.tenant_id,
                actorTier: 3,
                args: argsCheck.value as TransferInterbranchArgs,
              });

        const shadowAudit = await deps.store.insertAuditInTx(client, {
          tenantId: claims.tenant_id,
          branchId: auditBranchId,
          actorSub: claims.sub,
          actorTier: 3,
          eventType: "SHADOW_PREVIEW",
          verdict: "SHADOW",
          toolName,
          riskClass: 2,
          policyDecisionId: null,
          oboTokenJti: claims.jti,
          hitlApprovalId: approvalRow.approval_id,
          payload: {
            invocation_id: invocation.invocation_id,
            hitl_verified: true,
            request_payload_hash: requestPayloadHash,
            shadow_diff: shadowDiff,
          },
        });

        return {
          statusCode: 200,
          status: "SHADOW_PREVIEW",
          tool_name: toolName,
          risk_class: 2,
          simulated: true,
          audit_event_id: shadowAudit.eventId,
          hitl_approval_id: approvalRow.approval_id,
          data: {
            ...shadowDiff,
            approval_id: approvalRow.approval_id,
            hitl_status: approvalRow.status,
            hitl_verified: true,
          },
        };
      }

      // Live Class 2 execution: mutate ERP + transition hitl_approvals -> EXECUTED + audit atomically
      const liveMutation =
        toolName === "erp.pricing.override"
          ? await handlePricingOverrideLive(client, {
              tenantId: claims.tenant_id,
              branchId: invocation.branch_id,
              args: argsCheck.value as PricingOverrideArgs,
            })
          : await handleTransferInterbranchLive(client, {
              tenantId: claims.tenant_id,
              args: argsCheck.value as TransferInterbranchArgs,
            });

      const executedRow = await markHitlApprovalExecuted(client, {
        approvalId: approvalRow.approval_id,
        decidedBySub: claims.sub,
        decisionReason: `Executed by Tier 3 approver '${claims.sub}' via verified Ed25519 HITL token.`,
      });

      await upsertExecutedLedger(client, {
        tenantId: claims.tenant_id,
        branchId: invocation.branch_id,
        idempotencyKey,
        toolName,
        requestHash: ledgerRequestHash,
        preImage: liveMutation.preImage,
        postImage: liveMutation.postImage,
      });

      const liveAudit = await deps.store.insertAuditInTx(client, {
        tenantId: claims.tenant_id,
        branchId: auditBranchId,
        actorSub: claims.sub,
        actorTier: 3,
        eventType: "TOOL_EXECUTION",
        verdict: "ALLOW",
        toolName,
        riskClass: 2,
        policyDecisionId: null,
        oboTokenJti: claims.jti,
        hitlApprovalId: executedRow.approval_id,
        payload: {
          invocation_id: invocation.invocation_id,
          idempotency_key: idempotencyKey,
          request_payload_hash: requestPayloadHash,
          requested_by_sub: executedRow.requested_by_sub,
          decided_by_sub: executedRow.decided_by_sub,
          pre_image: liveMutation.preImage,
          post_image: liveMutation.postImage,
        },
      });

      return {
        statusCode: 200,
        status: "EXECUTED",
        tool_name: toolName,
        risk_class: 2,
        simulated: false,
        audit_event_id: liveAudit.eventId,
        hitl_approval_id: executedRow.approval_id,
        data: {
          simulated: false,
          approval_id: executedRow.approval_id,
          status: executedRow.status,
          decided_by_sub: executedRow.decided_by_sub,
          decided_at: executedRow.decided_at,
          pre_image: liveMutation.preImage,
          post_image: liveMutation.postImage,
        },
      };
    });
  } catch (err) {
    if (err instanceof AuditPersistenceError) {
      throw err;
    }
    if (err instanceof RiskGateError) {
      err.auditEventId = await recordFailureAudit(deps.store, claims, err, invocation);
      throw err;
    }
    throw err;
  }
}
