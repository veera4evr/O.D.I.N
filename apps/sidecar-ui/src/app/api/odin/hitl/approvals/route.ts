import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  evaluateOboToolSession,
  fetchUpstreamJson,
  noStoreJson,
  resolvePersonaFromHeader,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

const ALLOWED_STATUSES = new Set([
  "PENDING_HITL",
  "APPROVED",
  "REJECTED",
  "EXECUTED",
  "EXPIRED",
]);

export async function GET(request: Request): Promise<Response> {
  const personaRes = resolvePersonaFromHeader(request);
  if (!personaRes.ok) return personaRes.response;

  const { searchParams } = new URL(request.url);
  const statusParam = searchParams.get("status");
  if (statusParam !== null && !ALLOWED_STATUSES.has(statusParam)) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: `Unsupported HITL status '${statusParam}'.`,
      },
      400,
    );
  }

  const rawLimit = searchParams.get("limit");
  const limitNum = rawLimit ? Number(rawLimit) : 50;
  if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 100) {
    return noStoreJson(
      {
        error: "INVALID_QUERY_PARAM",
        verdict: "DENY",
        message: "limit must be an integer between 1 and 100.",
      },
      400,
    );
  }

  const oboSession = await evaluateOboToolSession({
    principal: personaRes.principal,
    toolName: "erp.inventory.lookup",
    shadowMode: true,
  });
  if (!oboSession.ok || !oboSession.oboToken) {
    return noStoreJson(
      {
        ...oboSession.rawData,
        served_for_persona_id: personaRes.personaId,
        served_for_tenant_id: personaRes.principal.tenant_id,
      },
      oboSession.status === 200 ? 403 : oboSession.status,
    );
  }

  const { mcpErpUrl } = getBackendServiceUrls();
  const qs = new URLSearchParams({ limit: String(limitNum) });
  if (statusParam) qs.set("status", statusParam);

  const upstream = await fetchUpstreamJson(`${mcpErpUrl}/v1/hitl/approvals?${qs.toString()}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${oboSession.oboToken}` },
  });

  return noStoreJson(
    {
      ...upstream.data,
      served_for_persona_id: personaRes.personaId,
      served_for_tenant_id: personaRes.principal.tenant_id,
    },
    upstream.status,
  );
}
