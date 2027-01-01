import { getBackendServiceUrls, getOidcServerConfig } from "@/lib/server/backend-config";
import {
  buildSessionSetCookieHeader,
  createSignedSessionCookieValue,
  isHttpsRequest,
  verifyOidcIdToken,
} from "@/lib/server/oidc-session";
import {
  fetchUpstreamJson,
  isJsonRecord,
  noStoreJson,
  parseJsonRequestBody,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  const parsed = await parseJsonRequestBody(request);
  if (!parsed.ok) return parsed.response;

  const identifier =
    typeof parsed.data.identifier === "string"
      ? parsed.data.identifier.trim()
      : typeof parsed.data.username === "string"
        ? parsed.data.username.trim()
        : typeof parsed.data.email === "string"
          ? parsed.data.email.trim()
          : "";
  const password = typeof parsed.data.password === "string" ? parsed.data.password : "";

  if (!identifier || !password || identifier.length > 254 || password.length > 256) {
    return noStoreJson(
      {
        error: "INVALID_CREDENTIALS_INPUT",
        verdict: "DENY",
        message: "Valid identifier (email or principal username) and password are required.",
      },
      400,
    );
  }

  const { policyEngineUrl } = getBackendServiceUrls();
  const idpRes = await fetchUpstreamJson(`${policyEngineUrl}/v1/auth/login`, {
    method: "POST",
    body: { identifier, password },
    timeoutMs: 15_000,
  });

  if (!idpRes.ok) {
    return noStoreJson(
      {
        authenticated: false,
        error: typeof idpRes.data.error === "string" ? idpRes.data.error : "AUTH_LOGIN_FAILED",
        message:
          typeof idpRes.data.message === "string"
            ? idpRes.data.message
            : "Authentication failed.",
        audit_event_id:
          typeof idpRes.data.audit_event_id === "string" ? idpRes.data.audit_event_id : null,
      },
      idpRes.status >= 400 ? idpRes.status : 401,
    );
  }

  const rawIdToken = typeof idpRes.data.id_token === "string" ? idpRes.data.id_token : "";
  if (!rawIdToken) {
    return noStoreJson(
      {
        authenticated: false,
        error: "AUTH_MISSING_ID_TOKEN",
        message: "Identity provider returned login success without an id_token.",
      },
      502,
    );
  }

  let verifiedUser;
  try {
    verifiedUser = await verifyOidcIdToken(rawIdToken);
  } catch (err) {
    return noStoreJson(
      {
        authenticated: false,
        error: "AUTH_IDP_TOKEN_INVALID",
        message:
          err instanceof Error
            ? `Failed fail-closed OIDC token verification: ${err.message}`
            : "Invalid OIDC token from identity provider.",
      },
      401,
    );
  }

  let cookieValue: string;
  try {
    cookieValue = createSignedSessionCookieValue(verifiedUser);
  } catch (err) {
    return noStoreJson(
      {
        authenticated: false,
        error: "SESSION_CONFIG_ERROR",
        message: err instanceof Error ? err.message : "Failed to sign BFF session cookie.",
      },
      503,
    );
  }

  const cfg = getOidcServerConfig();
  const maxAge =
    verifiedUser.exp !== undefined
      ? Math.max(60, verifiedUser.exp - Math.floor(Date.now() / 1000))
      : cfg.ttlSeconds;
  const setCookie = buildSessionSetCookieHeader(cookieValue, maxAge, isHttpsRequest(request));
  const orgChart = isJsonRecord(idpRes.data.org_chart) ? idpRes.data.org_chart : null;

  return noStoreJson(
    {
      authenticated: true,
      auth_mode: "oidc_session",
      dev_harness_enabled: false,
      user: verifiedUser,
      org_chart: orgChart,
      audit_event_id:
        typeof idpRes.data.audit_event_id === "string" ? idpRes.data.audit_event_id : null,
    },
    200,
    { "Set-Cookie": setCookie },
  );
}
