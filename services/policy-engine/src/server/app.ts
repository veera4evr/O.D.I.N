import { randomUUID } from "node:crypto";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { getToolManifest, validatePolicyDecision, type PolicyDecision } from "@odin/contracts";
import type { AuditWriter } from "../audit/audit-writer.js";
import {
  evaluateHitlApprover,
  evaluatePolicyRequest,
  evaluateShadowModeToggle,
} from "../evaluator/policy-evaluator.js";
import type { TenantPolicyStore } from "../evaluator/tenant-policy.js";
import type {
  EvaluateHttpResponse,
  HitlVerifyHttpResponse,
  ShadowModeToggleHttpResponse,
} from "../evaluator/types.js";
import type { OboTokenIssuer } from "../tokens/obo-issuer.js";

export const MAX_REQUEST_BODY_BYTES = 65_536; // 64 KB strict cap

export interface PolicyEngineServerDeps {
  readonly tenantStore: TenantPolicyStore;
  readonly tokenIssuer: OboTokenIssuer;
  readonly auditWriter: AuditWriter;
  readonly now?: () => Date;
}

class HttpBodyError extends Error {
  readonly statusCode: number;
  readonly errorCode: string;

  constructor(statusCode: number, errorCode: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.writableEnded) {
    return;
  }
  const serialized = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(serialized);
}

function assertJsonContentType(req: IncomingMessage): void {
  const raw = req.headers["content-type"];
  const value = Array.isArray(raw) ? raw[0] : raw;
  const mediaType = value ? value.split(";")[0]?.trim().toLowerCase() : "";
  if (mediaType !== "application/json") {
    throw new HttpBodyError(
      415,
      "UNSUPPORTED_MEDIA_TYPE",
      "Content-Type must be application/json.",
    );
  }
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  assertJsonContentType(req);

  const contentLengthHeader = req.headers["content-length"];
  if (contentLengthHeader !== undefined) {
    const rawLen = Array.isArray(contentLengthHeader)
      ? contentLengthHeader[0]
      : contentLengthHeader;
    const declaredLen = Number(rawLen);
    if (!Number.isFinite(declaredLen) || declaredLen < 0) {
      throw new HttpBodyError(400, "INVALID_CONTENT_LENGTH", "Invalid Content-Length header.");
    }
    if (declaredLen > MAX_REQUEST_BODY_BYTES) {
      throw new HttpBodyError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${MAX_REQUEST_BODY_BYTES} byte limit.`,
      );
    }
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_REQUEST_BODY_BYTES) {
      req.destroy();
      throw new HttpBodyError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${MAX_REQUEST_BODY_BYTES} byte limit.`,
      );
    }
    chunks.push(buf);
  }

  const rawText = Buffer.concat(chunks).toString("utf8").trim();
  if (rawText.length === 0) {
    throw new HttpBodyError(400, "EMPTY_BODY", "Request body must not be empty.");
  }

  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new HttpBodyError(400, "INVALID_JSON", "Malformed JSON request body.");
  }
}

function buildInternalErrorDecision(base: PolicyDecision, reason: string): PolicyDecision {
  const candidate: PolicyDecision = {
    decision_id: randomUUID(),
    timestamp: new Date().toISOString(),
    verdict: "DENY",
    reason_code: "DENY_INTERNAL_ERROR",
    reason: reason.slice(0, 512),
    principal: base.principal,
    requested_action: base.requested_action,
    effective_scope: null,
    obo_token_jti: null,
    hitl_required: false,
  };
  const checked = validatePolicyDecision(candidate);
  return checked.ok ? checked.value : candidate;
}

export function createPolicyEngineServer(deps: PolicyEngineServerDeps): Server {
  const now = deps.now ?? (() => new Date());

  return http.createServer(async (req, res) => {
    try {
      const method = (req.method ?? "GET").toUpperCase();
      const urlPath = new URL(req.url ?? "/", "http://127.0.0.1").pathname;

      if (urlPath === "/health") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY", obo_token: null });
          return;
        }
        try {
          const dbHealth = await deps.auditWriter.verifyHealth();
          const keyMeta = deps.tokenIssuer.getPublicKeyMetadata();
          sendJson(res, 200, {
            ok: dbHealth.ok,
            service: "policy-engine",
            key_id: keyMeta.kid,
            db_role: dbHealth.role,
          });
        } catch {
          sendJson(res, 503, {
            ok: false,
            service: "policy-engine",
            error: "DB_HEALTHCHECK_FAILED",
          });
        }
        return;
      }

      if (urlPath === "/v1/keys") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY", obo_token: null });
          return;
        }
        const meta = deps.tokenIssuer.getPublicKeyMetadata();
        sendJson(res, 200, { keys: [meta] });
        return;
      }

      if (
        urlPath !== "/v1/evaluate" &&
        urlPath !== "/v1/hitl/verify-approver" &&
        urlPath !== "/v1/shadow-mode"
      ) {
        sendJson(res, 404, { error: "NOT_FOUND", verdict: "DENY", obo_token: null });
        return;
      }

      if (method !== "POST") {
        sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY", obo_token: null });
        return;
      }

      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        if (err instanceof HttpBodyError) {
          sendJson(res, err.statusCode, {
            error: err.errorCode,
            message: err.message,
            verdict: "DENY",
            reason_code: "DENY_INVALID_CONTEXT",
            obo_token: null,
            token_claims: null,
          });
          return;
        }
        sendJson(res, 400, {
          error: "INVALID_REQUEST",
          verdict: "DENY",
          reason_code: "DENY_INVALID_CONTEXT",
          obo_token: null,
          token_claims: null,
        });
        return;
      }

      if (urlPath === "/v1/evaluate") {
        const outcome = evaluatePolicyRequest(body, deps.tenantStore, now());

        const requestedManifest = getToolManifest(outcome.decision.requested_action.tool_name);
        // Law 5 Fail-Closed Gate: persist audit row BEFORE signing or returning any OBO token.
        let auditEventId: string;
        try {
          const receipt = await deps.auditWriter.record({
            tenantId: outcome.auditTenantId,
            branchId: outcome.auditBranchId,
            actorSub: outcome.auditActorSub,
            actorTier: outcome.auditActorTier,
            eventType: "POLICY_VERDICT",
            verdict: outcome.decision.verdict,
            toolName: requestedManifest ? requestedManifest.tool_name : null,
            riskClass: requestedManifest ? requestedManifest.risk_class : null,
            policyDecisionId: outcome.decision.decision_id,
            oboTokenJti: outcome.decision.obo_token_jti,
            hitlApprovalId: null,
            payload: {
              reason_code: outcome.decision.reason_code,
              reason: outcome.decision.reason,
              hitl_required: outcome.decision.hitl_required,
              requested_action: outcome.decision.requested_action,
              effective_scope: outcome.decision.effective_scope,
            },
          });
          auditEventId = receipt.eventId;
        } catch {
          const abortDecision = buildInternalErrorDecision(
            outcome.decision,
            "Audit log persistence failed; aborting decision and refusing OBO token issuance (Law 5).",
          );
          const abortPayload: EvaluateHttpResponse = {
            error: "AUDIT_PERSISTENCE_FAILED",
            decision: abortDecision,
            obo_token: null,
            token_claims: null,
            audit_event_id: null,
          };
          sendJson(res, 503, abortPayload);
          return;
        }

        if (
          outcome.decision.verdict === "ALLOW" &&
          outcome.approvedTool !== null &&
          outcome.tokenMaxRiskClass !== null
        ) {
          const minted = deps.tokenIssuer.mintFromDecision({
            decision: outcome.decision,
            allowedTools: [outcome.approvedTool],
            maxRiskClass: outcome.tokenMaxRiskClass,
            nowSeconds: Math.floor(now().getTime() / 1000),
          });
          const okPayload: EvaluateHttpResponse = {
            decision: outcome.decision,
            obo_token: minted.token,
            token_claims: minted.claims,
            audit_event_id: auditEventId,
          };
          sendJson(res, 200, okPayload);
          return;
        }

        const denyPayload: EvaluateHttpResponse = {
          decision: outcome.decision,
          obo_token: null,
          token_claims: null,
          audit_event_id: auditEventId,
        };
        sendJson(res, 403, denyPayload);
        return;
      }

      if (urlPath === "/v1/hitl/verify-approver") {
        const outcome = evaluateHitlApprover(body, deps.tenantStore, now());
        const hitlManifest = getToolManifest(outcome.decision.requested_action.tool_name);

        let auditEventId: string;
        try {
          const receipt = await deps.auditWriter.record({
            tenantId: outcome.auditTenantId,
            branchId: outcome.auditBranchId,
            actorSub: outcome.auditActorSub,
            actorTier: outcome.auditActorTier,
            eventType: "HITL_DECISION",
            verdict: outcome.approverVerified ? "ALLOW" : "DENY",
            toolName: hitlManifest ? hitlManifest.tool_name : null,
            riskClass: hitlManifest ? hitlManifest.risk_class : null,
            policyDecisionId: outcome.decision.decision_id,
            oboTokenJti: outcome.decision.obo_token_jti,
            hitlApprovalId: outcome.approvalId,
            payload: {
              approver_verified: outcome.approverVerified,
              reason_code: outcome.decision.reason_code,
              reason: outcome.decision.reason,
              requested_action: outcome.decision.requested_action,
              effective_scope: outcome.decision.effective_scope,
            },
          });
          auditEventId = receipt.eventId;
        } catch {
          const abortDecision = buildInternalErrorDecision(
            outcome.decision,
            "Audit log persistence failed during HITL approver verification; refusing OBO token issuance (Law 5).",
          );
          const abortPayload: HitlVerifyHttpResponse = {
            error: "AUDIT_PERSISTENCE_FAILED",
            approver_verified: false,
            decision: abortDecision,
            obo_token: null,
            token_claims: null,
            audit_event_id: null,
          };
          sendJson(res, 503, abortPayload);
          return;
        }

        if (
          outcome.approverVerified &&
          outcome.decision.verdict === "ALLOW" &&
          outcome.approvedTool !== null &&
          outcome.tokenMaxRiskClass === 2
        ) {
          const minted = deps.tokenIssuer.mintFromDecision({
            decision: outcome.decision,
            allowedTools: [outcome.approvedTool],
            maxRiskClass: 2,
            nowSeconds: Math.floor(now().getTime() / 1000),
          });
          const okPayload: HitlVerifyHttpResponse = {
            approver_verified: true,
            decision: outcome.decision,
            obo_token: minted.token,
            token_claims: minted.claims,
            audit_event_id: auditEventId,
          };
          sendJson(res, 200, okPayload);
          return;
        }

        const denyPayload: HitlVerifyHttpResponse = {
          approver_verified: false,
          decision: outcome.decision,
          obo_token: null,
          token_claims: null,
          audit_event_id: auditEventId,
        };
        sendJson(res, 403, denyPayload);
        return;
      }

      // POST /v1/shadow-mode
      const outcome = evaluateShadowModeToggle(body, deps.tenantStore, now());
      let auditEventId: string;
      try {
        const receipt = await deps.auditWriter.record({
          tenantId: outcome.auditTenantId,
          branchId: outcome.auditBranchId,
          actorSub: outcome.auditActorSub,
          actorTier: outcome.auditActorTier,
          eventType:
            outcome.decision.reason_code === "DENY_SHADOW_OVERRIDE_FORBIDDEN"
              ? "SECURITY_VIOLATION"
              : "POLICY_VERDICT",
          verdict: outcome.decision.verdict,
          toolName: null,
          riskClass: null,
          policyDecisionId: outcome.decision.decision_id,
          oboTokenJti: outcome.decision.obo_token_jti,
          hitlApprovalId: null,
          payload: {
            action: "shadow_mode_toggle",
            target_tenant_id: outcome.targetTenantId,
            previous_shadow_mode: outcome.previousShadowMode,
            next_shadow_mode: outcome.nextShadowMode,
            reason_code: outcome.decision.reason_code,
            reason: outcome.decision.reason,
          },
        });
        auditEventId = receipt.eventId;
      } catch {
        const abortDecision = buildInternalErrorDecision(
          outcome.decision,
          "Audit log persistence failed during Shadow Mode toggle; tenant state left unchanged (Law 5).",
        );
        const abortPayload: ShadowModeToggleHttpResponse = {
          error: "AUDIT_PERSISTENCE_FAILED",
          tenant_id: outcome.targetTenantId ?? "unknown",
          previous_shadow_mode: outcome.previousShadowMode,
          shadow_mode: null,
          decision: abortDecision,
          audit_event_id: null,
        };
        sendJson(res, 503, abortPayload);
        return;
      }

      if (
        outcome.decision.verdict === "ALLOW" &&
        outcome.targetTenantId !== null &&
        outcome.nextShadowMode !== null
      ) {
        const updated = deps.tenantStore.setShadowMode(
          outcome.targetTenantId,
          outcome.nextShadowMode,
        );
        const okPayload: ShadowModeToggleHttpResponse = {
          tenant_id: outcome.targetTenantId,
          previous_shadow_mode: updated.previous,
          shadow_mode: updated.current,
          decision: outcome.decision,
          audit_event_id: auditEventId,
        };
        sendJson(res, 200, okPayload);
        return;
      }

      const denyPayload: ShadowModeToggleHttpResponse = {
        tenant_id: outcome.targetTenantId ?? "unknown",
        previous_shadow_mode: outcome.previousShadowMode,
        shadow_mode: outcome.targetTenantId
          ? deps.tenantStore.getShadowMode(outcome.targetTenantId)
          : null,
        decision: outcome.decision,
        audit_event_id: auditEventId,
      };
      sendJson(res, 403, denyPayload);
    } catch {
      sendJson(res, 500, {
        error: "INTERNAL_ERROR",
        verdict: "DENY",
        reason_code: "DENY_INTERNAL_ERROR",
        obo_token: null,
      });
    }
  });
}
