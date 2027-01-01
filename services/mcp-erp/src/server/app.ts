import { randomUUID } from "node:crypto";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  TOOL_MANIFESTS,
  getToolManifest,
  type AuditEventType,
  type AuditVerdict,
  type HitlStatus,
  type KnownToolName,
  type OboTokenClaims,
} from "@odin/contracts";
import {
  extractBearerToken,
  resolveSafeAuditBranch,
  verifyOboToken,
  OboAuthError,
  type VerifyOboExpected,
} from "../auth/obo-verifier.js";
import { RiskGateError } from "../risk-gate/errors.js";
import { executeRiskGatedTool } from "../risk-gate/risk-gate.js";
import { listAuditLogsWithIntegrity } from "../store/audit-repository.js";
import { getTenantSectorAndUnitCount, listHitlApprovals } from "../store/erp-repository.js";
import {
  AuditPersistenceError,
  SYSTEM_AUDIT_BRANCH,
  SYSTEM_AUDIT_TENANT,
  type RlsPostgresStore,
} from "../store/rls-db.js";
import {
  TOOL_ARGUMENT_SCHEMAS,
  validateMcpJsonRpcInput,
  validateMcpToolsCallParams,
  validateRollbackEndpointInput,
} from "../tools/schemas.js";

export const MAX_REQUEST_BODY_BYTES = 65_536; // 64 KB strict cap

export interface McpErpServerDeps {
  readonly store: RlsPostgresStore;
  readonly tokenVerifier: VerifyOboExpected;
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

async function auditAuthFailure(
  store: RlsPostgresStore,
  route: string,
  err: OboAuthError,
): Promise<string> {
  const receipt = await store.recordStandaloneAudit({
    tenantId: SYSTEM_AUDIT_TENANT,
    branchId: SYSTEM_AUDIT_BRANCH,
    actorSub: "unauthenticated_caller",
    actorTier: 0,
    eventType: "SECURITY_VIOLATION",
    verdict: "DENY",
    toolName: null,
    riskClass: null,
    policyDecisionId: null,
    oboTokenJti: null,
    hitlApprovalId: null,
    payload: {
      route,
      reason_code: err.reasonCode,
      message: err.message,
    },
  });
  return receipt.eventId;
}

function buildMaskedMcpTools(claims: OboTokenClaims | null) {
  if (!claims) {
    // Fail-closed: unauthenticated tools/list reveals zero tools.
    return [];
  }
  return (Object.keys(TOOL_MANIFESTS) as KnownToolName[])
    .filter((toolName) => {
      if (!claims.allowed_tools.includes(toolName)) {
        return false;
      }
      const manifest = TOOL_MANIFESTS[toolName];
      if (claims.sector && manifest.sector !== "shared" && manifest.sector !== claims.sector) {
        return false;
      }
      if (claims.tier < manifest.min_tier) {
        return false;
      }
      if (manifest.risk_class === 1 && claims.max_risk_class < 1) {
        return false;
      }
      if (manifest.risk_class === 2 && claims.max_risk_class < 1) {
        return false;
      }
      return true;
    })
    .map((toolName) => {
      const manifest = TOOL_MANIFESTS[toolName];
      return {
        name: manifest.tool_name,
        description: manifest.description,
        inputSchema: TOOL_ARGUMENT_SCHEMAS[toolName],
        annotations: {
          sector: manifest.sector,
          risk_class: manifest.risk_class,
          min_tier: manifest.min_tier,
          classification: manifest.classification,
          branch_scope: manifest.branch_scope,
          requires_idempotency_key: manifest.requires_idempotency_key,
          requires_hitl: manifest.requires_hitl,
        },
      };
    });
}

function verifyRequestObo(
  req: IncomingMessage,
  verifier: VerifyOboExpected,
  now: Date,
): OboTokenClaims {
  const token = extractBearerToken(req.headers.authorization);
  const verified = verifyOboToken(token, {
    ...verifier,
    nowSeconds: Math.floor(now.getTime() / 1000),
  });
  return verified.claims;
}

export function createMcpErpServer(deps: McpErpServerDeps): Server {
  const now = deps.now ?? (() => new Date());

  return http.createServer(async (req, res) => {
    try {
      const method = (req.method ?? "GET").toUpperCase();
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const urlPath = parsedUrl.pathname;

      // -----------------------------------------------------------------------
      // GET /health
      // -----------------------------------------------------------------------
      if (urlPath === "/health") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY" });
          return;
        }
        try {
          const dbHealth = await deps.store.verifyHealth();
          sendJson(res, 200, {
            ok: dbHealth.ok,
            service: "mcp-erp",
            key_id: deps.tokenVerifier.kid,
            db_role: dbHealth.role,
          });
        } catch {
          sendJson(res, 503, {
            ok: false,
            service: "mcp-erp",
            error: "DB_HEALTHCHECK_FAILED",
          });
        }
        return;
      }

      // -----------------------------------------------------------------------
      // GET /v1/tools/manifest
      // -----------------------------------------------------------------------
      if (urlPath === "/v1/tools/manifest") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY" });
          return;
        }
        const rawSector = parsedUrl.searchParams.get("sector");
        if (rawSector !== null && rawSector !== "retail" && rawSector !== "healthcare") {
          sendJson(res, 400, {
            error: "INVALID_QUERY_PARAM",
            message: `Invalid sector filter '${rawSector}'.`,
            verdict: "DENY",
          });
          return;
        }
        const tools = (Object.keys(TOOL_MANIFESTS) as KnownToolName[])
          .filter((toolName) => {
            if (!rawSector) return true;
            const m = TOOL_MANIFESTS[toolName];
            return m.sector === "shared" || m.sector === rawSector;
          })
          .map((toolName) => ({
            ...TOOL_MANIFESTS[toolName],
            input_schema: TOOL_ARGUMENT_SCHEMAS[toolName],
          }));
        sendJson(res, 200, {
          service: "mcp-erp",
          sector: rawSector ?? "all",
          tools,
        });
        return;
      }

      // -----------------------------------------------------------------------
      // GET /v1/hitl/approvals (OBO-authenticated + RLS-scoped)
      // -----------------------------------------------------------------------
      if (urlPath === "/v1/hitl/approvals") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY" });
          return;
        }

        let claims: OboTokenClaims;
        try {
          claims = verifyRequestObo(req, deps.tokenVerifier, now());
        } catch (err) {
          if (err instanceof OboAuthError) {
            try {
              const auditId = await auditAuthFailure(deps.store, urlPath, err);
              sendJson(res, err.statusCode, {
                error: err.reasonCode,
                message: err.message,
                verdict: "DENY",
                audit_event_id: auditId,
              });
            } catch {
              sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
            }
            return;
          }
          throw err;
        }

        const rawStatus = parsedUrl.searchParams.get("status");
        const validStatuses = new Set<HitlStatus>([
          "PENDING_HITL",
          "APPROVED",
          "REJECTED",
          "EXECUTED",
          "EXPIRED",
        ]);
        if (rawStatus !== null && !validStatuses.has(rawStatus as HitlStatus)) {
          sendJson(res, 400, {
            error: "INVALID_QUERY_PARAM",
            message: `Invalid status filter '${rawStatus}'.`,
            verdict: "DENY",
          });
          return;
        }

        const rawLimit = parsedUrl.searchParams.get("limit");
        const parsedLimit = rawLimit ? Number(rawLimit) : 50;
        const limit =
          Number.isInteger(parsedLimit) && parsedLimit >= 1 && parsedLimit <= 100
            ? parsedLimit
            : 50;

        try {
          const rlsBranches =
            claims.tier === 3
              ? claims.authorized_branches && claims.authorized_branches.length > 0
                ? claims.authorized_branches
                : [claims.branch_id]
              : [claims.branch_id];

          const safeAuditBranch = resolveSafeAuditBranch(claims);
          const result = await deps.store.withRlsTransaction(
            {
              tenantId: claims.tenant_id,
              tier: claims.tier,
              branchId: safeAuditBranch,
              authorizedBranches: rlsBranches,
            },
            async (client) => {
              const approvals = await listHitlApprovals(client, {
                ...(rawStatus !== null ? { status: rawStatus as HitlStatus } : {}),
                limit,
              });
              const auditReceipt = await deps.store.insertAuditInTx(client, {
                tenantId: claims.tenant_id,
                branchId: safeAuditBranch,
                actorSub: claims.sub,
                actorTier: claims.tier,
                eventType: "RETRIEVAL_QUERY",
                verdict: "ALLOW",
                toolName: null,
                riskClass: null,
                policyDecisionId: null,
                oboTokenJti: claims.jti,
                hitlApprovalId: null,
                payload: {
                  route: "/v1/hitl/approvals",
                  status_filter: rawStatus,
                  count: approvals.length,
                },
              });
              return { approvals, auditEventId: auditReceipt.eventId };
            },
          );

          sendJson(res, 200, {
            tenant_id: claims.tenant_id,
            count: result.approvals.length,
            approvals: result.approvals,
            audit_event_id: result.auditEventId,
          });
        } catch (err) {
          if (err instanceof AuditPersistenceError) {
            sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
            return;
          }
          throw err;
        }
        return;
      }

      // -----------------------------------------------------------------------
      // GET /v1/audit/logs (OBO-authenticated + PostgreSQL odin_app RLS-scoped)
      // -----------------------------------------------------------------------
      if (urlPath === "/v1/audit/logs") {
        if (method !== "GET") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY" });
          return;
        }

        let claims: OboTokenClaims;
        try {
          claims = verifyRequestObo(req, deps.tokenVerifier, now());
        } catch (err) {
          if (err instanceof OboAuthError) {
            try {
              const auditId = await auditAuthFailure(deps.store, urlPath, err);
              sendJson(res, err.statusCode, {
                error: err.reasonCode,
                message: err.message,
                verdict: "DENY",
                audit_event_id: auditId,
              });
            } catch {
              sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
            }
            return;
          }
          throw err;
        }

        const hasReadScope =
          claims.allowed_tools.includes("erp.inventory.lookup") ||
          claims.allowed_tools.includes("erp.docs.search") ||
          claims.allowed_tools.includes("erp.sales.summary") ||
          claims.allowed_tools.includes("health.supplies.lookup") ||
          claims.allowed_tools.includes("health.metrics.summary");
        if (!hasReadScope) {
          try {
            const safeBranch = resolveSafeAuditBranch(claims);
            const denyAudit = await deps.store.recordStandaloneAudit({
              tenantId: claims.tenant_id,
              branchId: safeBranch,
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
                route: "/v1/audit/logs",
                reason_code: "DENY_TOOL_NOT_ALLOWED",
                allowed_tools: claims.allowed_tools,
              },
            });
            sendJson(res, 403, {
              error: "DENY_TOOL_NOT_ALLOWED",
              message: "OBO token lacks Class 0 read scope required to inspect audit logs.",
              verdict: "DENY",
              audit_event_id: denyAudit.eventId,
            });
          } catch {
            sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
          }
          return;
        }

        const rawEventType = parsedUrl.searchParams.get("event_type");
        const validEventTypes = new Set<AuditEventType>([
          "POLICY_VERDICT",
          "RETRIEVAL_QUERY",
          "TOOL_EXECUTION",
          "SHADOW_PREVIEW",
          "CLASS1_ROLLBACK",
          "HITL_SUBMITTED",
          "HITL_DECISION",
          "SECURITY_VIOLATION",
          "AUTH_EVENT",
        ]);
        if (rawEventType !== null && !validEventTypes.has(rawEventType as AuditEventType)) {
          sendJson(res, 400, {
            error: "INVALID_QUERY_PARAM",
            message: `Invalid event_type filter '${rawEventType}'.`,
            verdict: "DENY",
          });
          return;
        }

        const rawVerdict = parsedUrl.searchParams.get("verdict");
        const validVerdicts = new Set<AuditVerdict>([
          "ALLOW",
          "DENY",
          "PENDING_HITL",
          "SHADOW",
          "ROLLED_BACK",
          "ERROR",
        ]);
        if (rawVerdict !== null && !validVerdicts.has(rawVerdict as AuditVerdict)) {
          sendJson(res, 400, {
            error: "INVALID_QUERY_PARAM",
            message: `Invalid verdict filter '${rawVerdict}'.`,
            verdict: "DENY",
          });
          return;
        }

        const rawBranchId = parsedUrl.searchParams.get("branch_id");
        if (rawBranchId !== null && !/^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$/.test(rawBranchId)) {
          sendJson(res, 400, {
            error: "INVALID_QUERY_PARAM",
            message: `Invalid branch_id filter '${rawBranchId}'.`,
            verdict: "DENY",
          });
          return;
        }

        const rawLimit = parsedUrl.searchParams.get("limit");
        let limit = 50;
        if (rawLimit !== null) {
          const parsedLimit = Number(rawLimit);
          if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 200) {
            sendJson(res, 400, {
              error: "INVALID_QUERY_PARAM",
              message: `limit must be an integer between 1 and 200 (got '${rawLimit}').`,
              verdict: "DENY",
            });
            return;
          }
          limit = parsedLimit;
        }

        try {
          const rlsBranches =
            claims.tier === 3
              ? claims.authorized_branches && claims.authorized_branches.length > 0
                ? claims.authorized_branches
                : [claims.branch_id]
              : [claims.branch_id];

          const safeAuditBranch = resolveSafeAuditBranch(claims);

          const result = await deps.store.withRlsTransaction(
            {
              tenantId: claims.tenant_id,
              tier: claims.tier,
              branchId: safeAuditBranch,
              authorizedBranches: rlsBranches,
            },
            async (client) => {
              const orgInfo = await getTenantSectorAndUnitCount(client, claims.tenant_id);
              const requiredUnits = orgInfo && orgInfo.active_unit_count > 0
                ? orgInfo.active_unit_count
                : claims.tenant_id === "tenant_canary_02"
                  ? 1
                  : 2;
              const expectFullTenantChain = claims.tier === 3 && rlsBranches.length >= requiredUnits;

              const auditReceipt = await deps.store.insertAuditInTx(client, {
                tenantId: claims.tenant_id,
                branchId: safeAuditBranch,
                actorSub: claims.sub,
                actorTier: claims.tier,
                eventType: "RETRIEVAL_QUERY",
                verdict: "ALLOW",
                toolName: null,
                riskClass: null,
                policyDecisionId: null,
                oboTokenJti: claims.jti,
                hitlApprovalId: null,
                payload: {
                  route: "/v1/audit/logs",
                  event_type_filter: rawEventType,
                  verdict_filter: rawVerdict,
                  branch_filter: rawBranchId,
                  limit,
                },
              });

              const logsResult = await listAuditLogsWithIntegrity(client, {
                actorTier: claims.tier,
                expectFullTenantChain,
                limit,
                ...(rawEventType !== null ? { eventType: rawEventType as AuditEventType } : {}),
                ...(rawVerdict !== null ? { verdict: rawVerdict as AuditVerdict } : {}),
                ...(rawBranchId !== null ? { branchId: rawBranchId } : {}),
              });

              return {
                ...logsResult,
                auditEventId: auditReceipt.eventId,
              };
            },
          );

          sendJson(res, 200, {
            tenant_id: claims.tenant_id,
            actor_tier: claims.tier,
            branch_scope: rlsBranches,
            total_visible_count: result.total_visible_count,
            count: result.count,
            chain_integrity: result.chain_integrity,
            logs: result.logs,
            audit_event_id: result.auditEventId,
          });
        } catch (err) {
          if (err instanceof AuditPersistenceError) {
            sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
            return;
          }
          throw err;
        }
        return;
      }

      // -----------------------------------------------------------------------
      // POST Routes: /v1/tools/invoke, /v1/tools/rollback, /v1/mcp
      // -----------------------------------------------------------------------
      if (
        urlPath !== "/v1/tools/invoke" &&
        urlPath !== "/v1/tools/rollback" &&
        urlPath !== "/v1/mcp"
      ) {
        sendJson(res, 404, { error: "NOT_FOUND", verdict: "DENY" });
        return;
      }

      if (method !== "POST") {
        sendJson(res, 405, { error: "METHOD_NOT_ALLOWED", verdict: "DENY" });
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
          });
          return;
        }
        sendJson(res, 400, { error: "INVALID_REQUEST", verdict: "DENY" });
        return;
      }

      // -----------------------------------------------------------------------
      // POST /v1/mcp (Hardened JSON-RPC 2.0 + Dynamic Tool Masking)
      // -----------------------------------------------------------------------
      if (urlPath === "/v1/mcp") {
        const rpcCheck = validateMcpJsonRpcInput(body);
        if (!rpcCheck.ok) {
          // Rejects id: null, missing id, invalid jsonrpc version, extra props
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32600,
              message: `Invalid Request: ${rpcCheck.errors.join("; ")}`,
            },
          });
          return;
        }

        const rpc = rpcCheck.value;

        // Stateless discovery & initialize (NEVER trusts clientInfo or _meta for auth/routing)
        if (rpc.method === "server/discover" || rpc.method === "initialize") {
          sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: "2025-03-26",
              serverInfo: {
                name: "odin-mcp-erp",
                version: "0.1.0",
              },
              capabilities: {
                tools: { listChanged: false },
              },
              auth: {
                required: true,
                scheme: "Bearer",
                alg: "EdDSA",
                kid: deps.tokenVerifier.kid,
              },
            },
          });
          return;
        }

        // Dynamic Tool Masking on tools/list
        if (rpc.method === "tools/list") {
          const authHeader = req.headers.authorization;
          let claims: OboTokenClaims | null = null;
          if (authHeader !== undefined) {
            try {
              claims = verifyRequestObo(req, deps.tokenVerifier, now());
            } catch (err) {
              if (err instanceof OboAuthError) {
                try {
                  const auditId = await auditAuthFailure(deps.store, "/v1/mcp#tools/list", err);
                  sendJson(res, err.statusCode, {
                    jsonrpc: "2.0",
                    id: rpc.id,
                    error: {
                      code: -32001,
                      message: err.message,
                      data: { reason_code: err.reasonCode, audit_event_id: auditId },
                    },
                  });
                } catch {
                  sendJson(res, 503, {
                    jsonrpc: "2.0",
                    id: rpc.id,
                    error: { code: -32003, message: "AUDIT_PERSISTENCE_FAILED" },
                  });
                }
                return;
              }
              throw err;
            }
          }

          sendJson(res, 200, {
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              tools: buildMaskedMcpTools(claims),
            },
          });
          return;
        }

        if (rpc.method !== "tools/call") {
          sendJson(res, 404, {
            jsonrpc: "2.0",
            id: rpc.id,
            error: {
              code: -32601,
              message: `Method '${rpc.method}' not found.`,
            },
          });
          return;
        }

        // tools/call: MUST require a valid OBO Bearer token (401 fail-closed otherwise)
        let claims: OboTokenClaims;
        try {
          claims = verifyRequestObo(req, deps.tokenVerifier, now());
        } catch (err) {
          if (err instanceof OboAuthError) {
            try {
              const auditId = await auditAuthFailure(deps.store, "/v1/mcp#tools/call", err);
              sendJson(res, err.statusCode, {
                jsonrpc: "2.0",
                id: rpc.id,
                error: {
                  code: -32001,
                  message: err.message,
                  data: { reason_code: err.reasonCode, audit_event_id: auditId },
                },
              });
            } catch {
              sendJson(res, 503, {
                jsonrpc: "2.0",
                id: rpc.id,
                error: { code: -32003, message: "AUDIT_PERSISTENCE_FAILED" },
              });
            }
            return;
          }
          throw err;
        }

        const paramsCheck = validateMcpToolsCallParams(rpc.params ?? {});
        if (!paramsCheck.ok) {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: rpc.id,
            error: {
              code: -32602,
              message: `Invalid params: ${paramsCheck.errors.join("; ")}`,
            },
          });
          return;
        }

        const callParams = paramsCheck.value;
        // Never trust _meta for authorization or routing; derive identity & tenant strictly from OBO token.
        const manifest = getToolManifest(callParams.name);
        if (!manifest) {
          try {
            const safeBranch = resolveSafeAuditBranch(claims);
            const denyAudit = await deps.store.recordStandaloneAudit({
              tenantId: claims.tenant_id,
              branchId: safeBranch,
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
                route: "/v1/mcp#tools/call",
                reason_code: "DENY_UNKNOWN_TOOL",
                requested_tool_name: callParams.name,
              },
            });
            sendJson(res, 403, {
              jsonrpc: "2.0",
              id: rpc.id,
              error: {
                code: -32003,
                message: `Unknown tool '${callParams.name}'.`,
                data: { reason_code: "DENY_UNKNOWN_TOOL", audit_event_id: denyAudit.eventId },
              },
            });
          } catch {
            sendJson(res, 503, {
              jsonrpc: "2.0",
              id: rpc.id,
              error: { code: -32003, message: "AUDIT_PERSISTENCE_FAILED" },
            });
          }
          return;
        }

        const synthesizedInvocation = {
          invocation_id: randomUUID(),
          tool_name: manifest.tool_name,
          risk_class: manifest.risk_class,
          tenant_id: claims.tenant_id,
          branch_id: callParams.branch_id ?? claims.branch_id,
          actor_sub: claims.sub,
          actor_tier: claims.tier,
          obo_token_jti: claims.jti,
          shadow_mode: claims.shadow_mode || (callParams.shadow_mode ?? false),
          idempotency_key: callParams.idempotency_key ?? null,
          arguments: callParams.arguments,
          hitl_approval_id: callParams.hitl_approval_id ?? null,
          requested_at: now().toISOString(),
        };

        try {
          const receipt = await executeRiskGatedTool(
            { store: deps.store, now },
            claims,
            synthesizedInvocation,
          );
          sendJson(res, receipt.statusCode, {
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              content: [{ type: "text", text: JSON.stringify(receipt) }],
              structuredContent: receipt,
              isError: false,
            },
          });
        } catch (err) {
          if (err instanceof AuditPersistenceError) {
            sendJson(res, 503, {
              jsonrpc: "2.0",
              id: rpc.id,
              error: { code: -32003, message: "AUDIT_PERSISTENCE_FAILED" },
            });
            return;
          }
          if (err instanceof RiskGateError) {
            sendJson(res, err.statusCode, {
              jsonrpc: "2.0",
              id: rpc.id,
              error: {
                code: -32003,
                message: err.message,
                data: {
                  error_code: err.errorCode,
                  audit_event_id: err.auditEventId,
                  hitl_approval_id: err.hitlApprovalId,
                },
              },
            });
            return;
          }
          throw err;
        }
        return;
      }

      // -----------------------------------------------------------------------
      // POST /v1/tools/invoke and POST /v1/tools/rollback require valid OBO Bearer
      // -----------------------------------------------------------------------
      let claims: OboTokenClaims;
      try {
        claims = verifyRequestObo(req, deps.tokenVerifier, now());
      } catch (err) {
        if (err instanceof OboAuthError) {
          try {
            const auditId = await auditAuthFailure(deps.store, urlPath, err);
            sendJson(res, err.statusCode, {
              error: err.reasonCode,
              message: err.message,
              verdict: "DENY",
              audit_event_id: auditId,
            });
          } catch {
            sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
          }
          return;
        }
        throw err;
      }

      let invocationPayload: unknown = body;
      if (urlPath === "/v1/tools/rollback") {
        const rbCheck = validateRollbackEndpointInput(body);
        if (!rbCheck.ok) {
          try {
            const denyAudit = await deps.store.recordStandaloneAudit({
              tenantId: claims.tenant_id,
              branchId: claims.branch_id,
              actorSub: claims.sub,
              actorTier: claims.tier,
              eventType: "SECURITY_VIOLATION",
              verdict: "DENY",
              toolName: "erp.inventory.rollback_adjustment",
              riskClass: 1,
              policyDecisionId: null,
              oboTokenJti: claims.jti,
              hitlApprovalId: null,
              payload: {
                route: "/v1/tools/rollback",
                error_code: "INVALID_ROLLBACK_REQUEST",
                errors: rbCheck.errors,
              },
            });
            sendJson(res, 400, {
              error: "INVALID_ROLLBACK_REQUEST",
              message: `Rollback request validation failed: ${rbCheck.errors.join("; ")}`,
              verdict: "DENY",
              audit_event_id: denyAudit.eventId,
            });
          } catch {
            sendJson(res, 503, { error: "AUDIT_PERSISTENCE_FAILED", verdict: "DENY" });
          }
          return;
        }

        const rb = rbCheck.value;
        const useHealthRollback =
          rb.tool_name === "health.supplies.adjust_stock" ||
          (!rb.tool_name &&
            (claims.sector === "healthcare" ||
              (claims.allowed_tools.includes("health.supplies.adjust_stock") &&
                !claims.allowed_tools.includes("erp.inventory.rollback_adjustment"))));
        invocationPayload = {
          invocation_id: rb.invocation_id ?? randomUUID(),
          tool_name: useHealthRollback
            ? "health.supplies.adjust_stock"
            : "erp.inventory.rollback_adjustment",
          risk_class: 1,
          tenant_id: rb.tenant_id ?? claims.tenant_id,
          branch_id: rb.branch_id,
          actor_sub: claims.sub,
          actor_tier: claims.tier,
          obo_token_jti: claims.jti,
          shadow_mode: claims.shadow_mode || (rb.shadow_mode ?? false),
          idempotency_key: rb.idempotency_key,
          arguments: useHealthRollback
            ? {
                action: "rollback",
                target_idempotency_key: rb.target_idempotency_key,
                reason: rb.reason,
              }
            : {
                target_idempotency_key: rb.target_idempotency_key,
                reason: rb.reason,
              },
          hitl_approval_id: null,
          requested_at: now().toISOString(),
        };
      }

      try {
        const receipt = await executeRiskGatedTool(
          { store: deps.store, now },
          claims,
          invocationPayload,
        );
        sendJson(res, receipt.statusCode, receipt);
      } catch (err) {
        if (err instanceof AuditPersistenceError) {
          sendJson(res, 503, {
            error: "AUDIT_PERSISTENCE_FAILED",
            message: err.message,
            verdict: "DENY",
            audit_event_id: null,
          });
          return;
        }
        if (err instanceof RiskGateError) {
          sendJson(res, err.statusCode, {
            error: err.errorCode,
            message: err.message,
            verdict: "DENY",
            audit_event_id: err.auditEventId,
            hitl_approval_id: err.hitlApprovalId,
            details: err.details,
          });
          return;
        }
        throw err;
      }
    } catch {
      sendJson(res, 500, {
        error: "INTERNAL_ERROR",
        verdict: "DENY",
      });
    }
  });
}
