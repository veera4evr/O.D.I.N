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

  const auth = await authenticateBffRequest(request, parsed.data, { fieldName: "approver" });
  if (!auth.ok) return auth.response;

  const approvalId =
    typeof parsed.data.approval_id === "string" ? parsed.data.approval_id.trim() : "";
  if (!approvalId) {
    return noStoreJson(
      {
        error: "INVALID_HITL_RESUME",
        verdict: "DENY",
        reason_code: "DENY_MISSING_CONTEXT",
        message: "approval_id is required.",
      },
      400,
    );
  }

  const bodyPayload: Record<string, unknown> = {
    approver: auth.principal,
    approval_id: approvalId,
    decision: "APPROVE",
    shadow_mode: typeof parsed.data.shadow_mode === "boolean" ? parsed.data.shadow_mode : false,
  };
  if (typeof parsed.data.idempotency_key === "string" && parsed.data.idempotency_key.trim()) {
    bodyPayload.idempotency_key = parsed.data.idempotency_key.trim();
  }
  if (typeof parsed.data.reason === "string" && parsed.data.reason.trim()) {
    bodyPayload.reason = parsed.data.reason.trim();
  }

  const { agentCoreUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamJson(`${agentCoreUrl}/v1/agent/hitl/resume`, {
    method: "POST",
    body: bodyPayload,
    timeoutMs: 30_000,
  });

  return noStoreJson(upstream.data, upstream.status);
}
