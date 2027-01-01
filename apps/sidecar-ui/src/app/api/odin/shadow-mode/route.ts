import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  authenticateBffRequest,
  fetchUpstreamJson,
  noStoreJson,
  parseJsonRequestBody,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  const parsed = await parseJsonRequestBody(request);
  if (!parsed.ok) return parsed.response;

  const auth = await authenticateBffRequest(request, parsed.data, { fieldName: "principal" });
  if (!auth.ok) return auth.response;

  if (typeof parsed.data.shadow_mode !== "boolean") {
    return noStoreJson(
      {
        error: "INVALID_SHADOW_MODE",
        verdict: "DENY",
        reason_code: "DENY_INVALID_CONTEXT",
        message: "shadow_mode boolean is required.",
      },
      400,
    );
  }

  const tenantId =
    auth.authMode !== "dev_harness"
      ? auth.principal.tenant_id
      : typeof parsed.data.tenant_id === "string" && parsed.data.tenant_id.trim()
        ? parsed.data.tenant_id.trim()
        : auth.principal.tenant_id;

  const { policyEngineUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamJson(`${policyEngineUrl}/v1/shadow-mode`, {
    method: "POST",
    body: {
      principal: auth.principal,
      tenant_id: tenantId,
      shadow_mode: parsed.data.shadow_mode,
    },
  });

  return noStoreJson(upstream.data, upstream.status);
}
