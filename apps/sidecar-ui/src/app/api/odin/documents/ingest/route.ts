import { getBackendServiceUrls, isDevHarnessEnabled } from "@/lib/server/backend-config";
import {
  authenticateBffRequest,
  fetchUpstreamMultipart,
  noStoreJson,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

const MAX_UPLOAD_BYTES = 5_242_880;
const MULTIPART_OVERHEAD_BYTES = 65_536;

export async function POST(request: Request): Promise<Response> {
  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!contentType.includes("multipart/form-data")) {
    return noStoreJson(
      {
        error: "UNSUPPORTED_MEDIA_TYPE",
        verdict: "DENY",
        reason_code: "DENY_INVALID_CONTEXT",
        message: "Content-Type must be multipart/form-data.",
      },
      415,
    );
  }

  // Enforce session/Bearer auth BEFORE buffering up to 5 MB multipart payload when Dev Harness is disabled.
  if (!isDevHarnessEnabled()) {
    const preAuth = await authenticateBffRequest(request, undefined, { allowPersonaInBody: false });
    if (!preAuth.ok) return preAuth.response;
  }

  const contentLengthHdr = request.headers.get("content-length");
  if (contentLengthHdr !== null) {
    const declaredBytes = Number(contentLengthHdr);
    if (!Number.isFinite(declaredBytes) || declaredBytes < 0) {
      return noStoreJson(
        {
          error: "INVALID_CONTENT_LENGTH",
          verdict: "DENY",
          reason_code: "DENY_INVALID_CONTEXT",
          message: "Invalid Content-Length header.",
        },
        400,
      );
    }
    if (declaredBytes > MAX_UPLOAD_BYTES + MULTIPART_OVERHEAD_BYTES) {
      return noStoreJson(
        {
          error: "FILE_TOO_LARGE",
          verdict: "DENY",
          reason_code: "FILE_TOO_LARGE",
          message: `Upload exceeds ${MAX_UPLOAD_BYTES} byte limit.`,
        },
        413,
      );
    }
  }

  let incomingForm: FormData;
  try {
    incomingForm = await request.formData();
  } catch {
    return noStoreJson(
      {
        error: "INVALID_MULTIPART",
        verdict: "DENY",
        reason_code: "DENY_INVALID_CONTEXT",
        message: "Malformed multipart/form-data upload payload.",
      },
      400,
    );
  }

  const fileEntry = incomingForm.get("file");
  if (!(fileEntry instanceof File)) {
    return noStoreJson(
      {
        error: "MISSING_FILE",
        verdict: "DENY",
        reason_code: "EMPTY_DOCUMENT",
        message: "Multipart upload must contain a 'file' field.",
      },
      400,
    );
  }

  if (fileEntry.size <= 0) {
    return noStoreJson(
      {
        error: "EMPTY_DOCUMENT",
        verdict: "DENY",
        reason_code: "EMPTY_DOCUMENT",
        message: "Uploaded file is 0 bytes.",
      },
      400,
    );
  }

  if (fileEntry.size > MAX_UPLOAD_BYTES) {
    return noStoreJson(
      {
        error: "FILE_TOO_LARGE",
        verdict: "DENY",
        reason_code: "FILE_TOO_LARGE",
        message: `Uploaded file (${fileEntry.size} bytes) exceeds 5 MB (5,242,880 byte) limit.`,
      },
      413,
    );
  }

  const bodyLike: Record<string, unknown> = {};
  const personaEntry = incomingForm.get("persona_id");
  const principalEntry = incomingForm.get("principal");
  if (typeof personaEntry === "string" && personaEntry.trim()) {
    bodyLike.persona_id = personaEntry.trim();
  } else if (typeof principalEntry === "string" && principalEntry.trim()) {
    try {
      bodyLike.principal = JSON.parse(principalEntry);
    } catch {
      return noStoreJson(
        {
          error: "INVALID_PRINCIPAL_JSON",
          verdict: "DENY",
          reason_code: "DENY_INVALID_CONTEXT",
          message: "principal field must be valid JSON.",
        },
        400,
      );
    }
  }

  const auth = await authenticateBffRequest(request, bodyLike, {
    fieldName: "principal",
    allowPersonaInBody: true,
  });
  if (!auth.ok) return auth.response;

  const rawTier = Number(incomingForm.get("required_tier") ?? "");
  const classification = String(incomingForm.get("classification") ?? "").trim();
  if (![1, 2, 3].includes(rawTier) || !classification) {
    return noStoreJson(
      {
        error: "INVALID_REQUEST",
        verdict: "DENY",
        reason_code: "INVALID_TIER_CLASSIFICATION",
        message: "required_tier (1..3) and classification are required.",
      },
      400,
    );
  }

  const upstreamForm = new FormData();
  upstreamForm.append("file", fileEntry, fileEntry.name || "upload.bin");
  upstreamForm.append("principal", JSON.stringify(auth.principal));
  upstreamForm.append("required_tier", String(rawTier));
  upstreamForm.append("classification", classification);

  const shadowRaw = String(incomingForm.get("shadow_mode") ?? "true").trim().toLowerCase();
  upstreamForm.append("shadow_mode", shadowRaw === "false" ? "false" : "true");

  for (const optionalKey of [
    "target_branch_id",
    "idempotency_key",
    "doc_code_prefix",
    "title",
    "reason",
  ] as const) {
    const val = incomingForm.get(optionalKey);
    if (typeof val === "string" && val.trim()) {
      upstreamForm.append(optionalKey, val.trim());
    }
  }

  const { agentCoreUrl } = getBackendServiceUrls();
  const upstream = await fetchUpstreamMultipart(
    `${agentCoreUrl}/v1/agent/documents/ingest`,
    upstreamForm,
    60_000,
  );

  return noStoreJson(
    {
      ...upstream.data,
      served_for_persona_id: auth.personaId,
      served_for_tenant_id: auth.principal.tenant_id,
    },
    upstream.status,
  );
}
