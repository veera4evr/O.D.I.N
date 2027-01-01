import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  authenticateBffRequest,
  evaluateOboToolSession,
  fetchUpstreamJson,
  noStoreJson,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

const ALLOWED_EVENT_TYPES = new Set([
  "POLICY_VERDICT",
  "RETRIEVAL_QUERY",
  "TOOL_EXECUTION",
  "SHADOW_PREVIEW",
  "CLASS1_ROLLBACK",
  "HITL_SUBMITTED",
  "HITL_DECISION",
  "AUTH_EVENT",
  "SECURITY_VIOLATION",
]);

const ALLOWED_VERDICTS = new Set([
  "ALLOW",
  "DENY",
  "PENDING_HITL",
  "SHADOW",
  "ROLLED_BACK",
  "ERROR",
]);

export async function GET(request: Request): Promise<Response> {
  const auth = await authenticateBffRequest(request);
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(request.url);
  const eventType = searchParams.get("event_type");
  if (eventType !== null && !ALLOWED_EVENT_TYPES.has(eventType)) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: `Unsupported audit event_type '${eventType}'.`,
      },
      400,
    );
  }

  const verdict = searchParams.get("verdict");
  if (verdict !== null && !ALLOWED_VERDICTS.has(verdict)) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: `Unsupported audit verdict '${verdict}'.`,
      },
      400,
    );
  }

  const branchId = searchParams.get("branch_id");
  if (branchId !== null && !/^[a-z0-9][a-z0-9_-]{1,62}[a-z0-9]$/.test(branchId)) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: `Invalid branch_id '${branchId}'.`,
      },
      400,
    );
  }

  const rawLimit = searchParams.get("limit");
  const limitNum = rawLimit ? Number(rawLimit) : 50;
  if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 200) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: "limit must be an integer between 1 and 200.",
      },
      400,
    );
  }

  const oboSession = await evaluateOboToolSession({
    principal: auth.principal,
    toolName: "erp.docs.search",
    shadowMode: true,
  });
  if (!oboSession.ok || !oboSession.oboToken) {
    return noStoreJson(
      {
        ...oboSession.rawData,
        served_for_persona_id: auth.personaId,
        served_for_tenant_id: auth.principal.tenant_id,
      },
      oboSession.status === 200 ? 403 : oboSession.status,
    );
  }

  const { mcpErpUrl } = getBackendServiceUrls();
  const qs = new URLSearchParams({ limit: String(limitNum) });
  if (eventType) qs.set("event_type", eventType);
  if (verdict) qs.set("verdict", verdict);
  if (branchId) qs.set("branch_id", branchId);

  const upstream = await fetchUpstreamJson(`${mcpErpUrl}/v1/audit/logs?${qs.toString()}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${oboSession.oboToken}` },
    timeoutMs: 45_000,
  });

  return noStoreJson(
    {
      ...upstream.data,
      served_for_persona_id: auth.personaId,
      served_for_tenant_id: auth.principal.tenant_id,
    },
    upstream.status,
  );
}
