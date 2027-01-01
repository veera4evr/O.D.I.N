import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  authenticateBffRequest,
  fetchUpstreamJson,
  noStoreJson,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  const auth = await authenticateBffRequest(request);
  if (!auth.ok) return auth.response;

  const { policyEngineUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamJson(`${policyEngineUrl}/v1/org-chart/resolve`, {
    method: "POST",
    body: { principal: auth.principal },
    timeoutMs: 8_000,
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
