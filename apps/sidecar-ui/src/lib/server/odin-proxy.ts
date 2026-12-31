import "server-only";
import { NextResponse } from "next/server";
import { resolvePersonaPreset } from "@/lib/personas";
import type { PolicyPrincipal, Tier } from "@/lib/types";
import { getBackendServiceUrls } from "./backend-config";

const DEFAULT_UPSTREAM_TIMEOUT_MS = 15_000;

export const NO_STORE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Cache-Control": "no-store, no-cache, must-revalidate",
  Pragma: "no-cache",
  "X-Content-Type-Options": "nosniff",
});

export function noStoreJson(body: unknown, status = 200): NextResponse {
  return NextResponse.json(body, {
    status,
    headers: { ...NO_STORE_HEADERS },
  });
}

export function isJsonRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export async function parseJsonRequestBody(
  request: Request,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: NextResponse }> {
  const contentType = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (contentType !== "application/json") {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "UNSUPPORTED_MEDIA_TYPE",
          verdict: "DENY",
          message: "Content-Type must be application/json.",
        },
        415,
      ),
    };
  }

  let parsed: unknown;
  try {
    parsed = await request.json();
  } catch {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "INVALID_JSON",
          verdict: "DENY",
          message: "Malformed JSON request body.",
        },
        400,
      ),
    };
  }

  if (!isJsonRecord(parsed)) {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "INVALID_REQUEST",
          verdict: "DENY",
          message: "JSON request body must be an object.",
        },
        400,
      ),
    };
  }

  return { ok: true, data: parsed };
}

function sanitizePrincipalObject(raw: unknown): PolicyPrincipal | null {
  if (!isJsonRecord(raw)) {
    return null;
  }
  const sub = typeof raw.sub === "string" ? raw.sub.trim() : "";
  const tenantId = typeof raw.tenant_id === "string" ? raw.tenant_id.trim() : null;
  const branchId = typeof raw.branch_id === "string" ? raw.branch_id.trim() : null;
  const rawTier = raw.tier;
  const tier: Tier | null = rawTier === 1 || rawTier === 2 || rawTier === 3 ? rawTier : null;

  if (!sub || !tenantId || !branchId || tier === null) {
    return null;
  }

  const principal: PolicyPrincipal = {
    sub,
    tenant_id: tenantId,
    tier,
    branch_id: branchId,
  };

  if (Array.isArray(raw.authorized_branches)) {
    const branches = raw.authorized_branches.filter(
      (item): item is string => typeof item === "string" && item.trim().length > 0,
    );
    if (branches.length > 0) {
      principal.authorized_branches = branches;
    }
  }

  return principal;
}

export function resolvePrincipalFromBody(
  body: Record<string, unknown>,
  fieldName: "principal" | "approver" = "principal",
): { ok: true; principal: PolicyPrincipal; personaId: string | null } | { ok: false; response: NextResponse } {
  if (typeof body.persona_id === "string") {
    const preset = resolvePersonaPreset(body.persona_id);
    if (!preset) {
      return {
        ok: false,
        response: noStoreJson(
          {
            error: "UNKNOWN_PERSONA_ID",
            verdict: "DENY",
            reason_code: "DENY_INVALID_CONTEXT",
            message: `Unknown Phase 1 Dev Identity Harness persona '${body.persona_id}'.`,
          },
          403,
        ),
      };
    }
    return { ok: true, principal: preset.principal, personaId: preset.id };
  }

  const principal = sanitizePrincipalObject(body[fieldName]);
  if (!principal) {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "DENY_MISSING_CONTEXT",
          verdict: "DENY",
          reason_code: "DENY_MISSING_CONTEXT",
          message: `Request must specify a valid persona_id or ${fieldName} context.`,
        },
        400,
      ),
    };
  }
  return { ok: true, principal, personaId: null };
}

export function resolvePersonaFromHeader(
  request: Request,
): { ok: true; principal: PolicyPrincipal; personaId: string } | { ok: false; response: NextResponse } {
  const rawHeader = request.headers.get("x-odin-persona-id");
  if (!rawHeader || rawHeader.trim().length === 0) {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "MISSING_PERSONA_HEADER",
          verdict: "DENY",
          reason_code: "DENY_MISSING_CONTEXT",
          message: "Missing required x-odin-persona-id header.",
        },
        400,
      ),
    };
  }

  const preset = resolvePersonaPreset(rawHeader);
  if (!preset) {
    return {
      ok: false,
      response: noStoreJson(
        {
          error: "UNKNOWN_PERSONA_ID",
          verdict: "DENY",
          reason_code: "DENY_INVALID_CONTEXT",
          message: `Unknown Phase 1 Dev Identity Harness persona '${rawHeader}'.`,
        },
        403,
      ),
    };
  }

  return { ok: true, principal: preset.principal, personaId: preset.id };
}

export interface UpstreamJsonResult {
  readonly ok: boolean;
  readonly status: number;
  readonly data: Record<string, unknown>;
}

async function readUpstreamJsonResponse(
  url: string,
  response: Response,
): Promise<UpstreamJsonResult> {
  const rawText = await response.text();
  let parsed: unknown = {};
  if (rawText.trim().length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return {
        ok: false,
        status: 502,
        data: {
          error: "UPSTREAM_INVALID_JSON",
          verdict: "ERROR",
          message: `Upstream service at ${url} returned non-JSON response (${response.status}).`,
        },
      };
    }
  }

  if (!isJsonRecord(parsed)) {
    return {
      ok: false,
      status: 502,
      data: {
        error: "UPSTREAM_INVALID_SHAPE",
        verdict: "ERROR",
        message: `Upstream service at ${url} returned unexpected JSON shape.`,
      },
    };
  }

  return {
    ok: response.ok,
    status: response.status,
    data: parsed,
  };
}

export async function fetchUpstreamJson(
  url: string,
  options: {
    readonly method?: "GET" | "POST";
    readonly headers?: Record<string, string>;
    readonly body?: unknown;
    readonly timeoutMs?: number;
  } = {},
): Promise<UpstreamJsonResult> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(options.headers ?? {}),
  };

  let serializedBody: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    serializedBody = JSON.stringify(options.body);
  }

  try {
    const response = await fetch(url, {
      method,
      headers,
      cache: "no-store",
      signal: AbortSignal.timeout(options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS),
      ...(serializedBody !== undefined ? { body: serializedBody } : {}),
    });
    return await readUpstreamJsonResponse(url, response);
  } catch (err) {
    return {
      ok: false,
      status: 503,
      data: {
        error: "UPSTREAM_UNREACHABLE",
        verdict: "ERROR",
        message: err instanceof Error ? err.message : "Failed to reach upstream O.D.I.N. service.",
      },
    };
  }
}

export async function fetchUpstreamMultipart(
  url: string,
  formData: FormData,
  timeoutMs = 60_000,
): Promise<UpstreamJsonResult> {
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { Accept: "application/json" },
      body: formData,
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    });
    return await readUpstreamJsonResponse(url, response);
  } catch (err) {
    return {
      ok: false,
      status: 503,
      data: {
        error: "UPSTREAM_UNREACHABLE",
        verdict: "ERROR",
        message: err instanceof Error ? err.message : "Failed to upload document to upstream agent-core.",
      },
    };
  }
}

export interface MintedOboReadSession {
  readonly ok: boolean;
  readonly status: number;
  readonly oboToken: string | null;
  readonly decision: Record<string, unknown> | null;
  readonly auditEventId: string | null;
  readonly shadowMode: boolean;
  readonly rawData: Record<string, unknown>;
}

export async function evaluateOboToolSession(params: {
  readonly principal: PolicyPrincipal;
  readonly toolName: "erp.inventory.lookup" | "erp.sales.summary";
  readonly targetBranchId?: string | null;
  readonly shadowMode?: boolean;
}): Promise<MintedOboReadSession> {
  const { policyEngineUrl } = getBackendServiceUrls();
  const targetBranch = params.targetBranchId ?? params.principal.branch_id;

  const evalRes = await fetchUpstreamJson(`${policyEngineUrl}/v1/evaluate`, {
    method: "POST",
    body: {
      principal: params.principal,
      requested_action: {
        tool_name: params.toolName,
        risk_class: 0,
        target_tenant_id: params.principal.tenant_id,
        target_branch_id: targetBranch,
        shadow_mode: params.shadowMode ?? false,
      },
    },
  });

  const decision = isJsonRecord(evalRes.data.decision) ? evalRes.data.decision : null;
  const effectiveScope =
    decision && isJsonRecord(decision.effective_scope) ? decision.effective_scope : null;
  const shadowMode =
    effectiveScope && typeof effectiveScope.shadow_mode === "boolean"
      ? effectiveScope.shadow_mode
      : true;
  const oboToken = typeof evalRes.data.obo_token === "string" ? evalRes.data.obo_token : null;
  const auditEventId =
    typeof evalRes.data.audit_event_id === "string" ? evalRes.data.audit_event_id : null;

  return {
    ok: evalRes.ok && oboToken !== null && decision?.verdict === "ALLOW",
    status: evalRes.status,
    oboToken,
    decision,
    auditEventId,
    shadowMode,
    rawData: evalRes.data,
  };
}
