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

  const branchId =
    typeof parsed.data.branch_id === "string" && parsed.data.branch_id.trim()
      ? parsed.data.branch_id.trim()
      : auth.principal.branch_id;
  const idempotencyKey =
    typeof parsed.data.idempotency_key === "string" ? parsed.data.idempotency_key.trim() : "";
  const targetIdempotencyKey =
    typeof parsed.data.target_idempotency_key === "string"
      ? parsed.data.target_idempotency_key.trim()
      : "";
  const reason = typeof parsed.data.reason === "string" ? parsed.data.reason.trim() : "";

  if (!branchId || !idempotencyKey || !targetIdempotencyKey || !reason) {
    return noStoreJson(
      {
        error: "INVALID_ROLLBACK_REQUEST",
        verdict: "DENY",
        reason_code: "DENY_MISSING_CONTEXT",
        message: "branch_id, idempotency_key, target_idempotency_key, and reason are required.",
      },
      400,
    );
  }

  const reqBody: Record<string, unknown> = {
    principal: auth.principal,
    branch_id: branchId,
    idempotency_key: idempotencyKey,
    target_idempotency_key: targetIdempotencyKey,
    reason,
    shadow_mode: typeof parsed.data.shadow_mode === "boolean" ? parsed.data.shadow_mode : false,
  };
  if (
    parsed.data.tool_name === "erp.inventory.rollback_adjustment" ||
    parsed.data.tool_name === "health.supplies.adjust_stock"
  ) {
    reqBody.tool_name = parsed.data.tool_name;
  }

  const { agentCoreUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamJson(`${agentCoreUrl}/v1/agent/rollback`, {
    method: "POST",
    body: reqBody,
    timeoutMs: 30_000,
  });

  return noStoreJson(upstream.data, upstream.status);
}
