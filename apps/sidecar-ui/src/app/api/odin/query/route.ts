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

  const rawQuery = typeof parsed.data.query === "string" ? parsed.data.query.trim() : "";
  if (!rawQuery || rawQuery.length > 2000) {
    return noStoreJson(
      {
        error: "INVALID_QUERY",
        verdict: "DENY",
        reason_code: "DENY_INVALID_CONTEXT",
        message: "query must be a non-empty string up to 2000 characters.",
      },
      400,
    );
  }

  const payload: Record<string, unknown> = {
    principal: auth.principal,
    query: rawQuery,
    shadow_mode: typeof parsed.data.shadow_mode === "boolean" ? parsed.data.shadow_mode : true,
  };
  if (typeof parsed.data.target_branch_id === "string" && parsed.data.target_branch_id.trim()) {
    payload.target_branch_id = parsed.data.target_branch_id.trim();
  }
  if (typeof parsed.data.idempotency_key === "string" && parsed.data.idempotency_key.trim()) {
    payload.idempotency_key = parsed.data.idempotency_key.trim();
  }
  if (Array.isArray(parsed.data.doc_query_embedding)) {
    payload.doc_query_embedding = parsed.data.doc_query_embedding;
  }

  const { agentCoreUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamJson(`${agentCoreUrl}/v1/agent/query`, {
    method: "POST",
    body: payload,
    timeoutMs: 45_000,
  });

  return noStoreJson(upstream.data, upstream.status);
}
