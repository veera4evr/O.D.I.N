import { getBackendServiceUrls, isDevHarnessEnabled } from "@/lib/server/backend-config";
import {
  buildClearSessionCookieHeader,
  extractSessionCookie,
  isHttpsRequest,
  toPolicyPrincipal,
  verifySignedSessionCookieValue,
} from "@/lib/server/oidc-session";
import {
  fetchUpstreamJson,
  isJsonRecord,
  noStoreJson,
} from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  const devHarness = isDevHarnessEnabled();
  const rawCookie = extractSessionCookie(request);

  if (rawCookie === null) {
    return noStoreJson(
      {
        authenticated: false,
        auth_mode: "unauthenticated",
        dev_harness_enabled: devHarness,
        user: null,
        org_chart: null,
        error: "UNAUTHENTICATED",
        message: "No active O.D.I.N. OIDC session cookie.",
      },
      401,
    );
  }

  const verifiedUser = verifySignedSessionCookieValue(rawCookie);
  if (!verifiedUser) {
    return noStoreJson(
      {
        authenticated: false,
        auth_mode: "unauthenticated",
        dev_harness_enabled: devHarness,
        user: null,
        org_chart: null,
        error: "AUTH_INVALID_SESSION",
        message: "Invalid or expired O.D.I.N. session cookie.",
      },
      401,
      { "Set-Cookie": buildClearSessionCookieHeader(isHttpsRequest(request)) },
    );
  }

  const { policyEngineUrl } = getBackendServiceUrls();
  const orgRes = await fetchUpstreamJson(`${policyEngineUrl}/v1/org-chart/resolve`, {
    method: "POST",
    body: { principal: toPolicyPrincipal(verifiedUser) },
    timeoutMs: 8_000,
  });

  if (orgRes.status === 403 || orgRes.status === 401) {
    return noStoreJson(
      {
        authenticated: false,
        auth_mode: "unauthenticated",
        dev_harness_enabled: devHarness,
        user: null,
        org_chart: null,
        error: "AUTH_PRINCIPAL_INACTIVE",
        message: "Authenticated principal is no longer active or authorized in org chart.",
      },
      401,
      { "Set-Cookie": buildClearSessionCookieHeader(isHttpsRequest(request)) },
    );
  }

  const orgChart = orgRes.ok && isJsonRecord(orgRes.data.tenant) ? orgRes.data : null;
  return noStoreJson({
    authenticated: true,
    auth_mode: "oidc_session",
    dev_harness_enabled: devHarness,
    user: verifiedUser,
    org_chart: orgChart,
  });
}
