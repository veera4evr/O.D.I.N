import { buildClearSessionCookieHeader, isHttpsRequest } from "@/lib/server/oidc-session";
import { noStoreJson } from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  return noStoreJson(
    {
      ok: true,
      authenticated: false,
      logged_out: true,
    },
    200,
    { "Set-Cookie": buildClearSessionCookieHeader(isHttpsRequest(request)) },
  );
}
