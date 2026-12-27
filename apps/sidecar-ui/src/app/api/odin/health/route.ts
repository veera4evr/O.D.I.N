import { getBackendServiceUrls } from "@/lib/server/backend-config";
import { fetchUpstreamJson, noStoreJson } from "@/lib/server/odin-proxy";

export const dynamic = "force-dynamic";

export async function GET(): Promise<Response> {
  const urls = getBackendServiceUrls();

  const [policyRes, mcpRes, agentRes] = await Promise.all([
    fetchUpstreamJson(`${urls.policyEngineUrl}/health`, { timeoutMs: 5_000 }),
    fetchUpstreamJson(`${urls.mcpErpUrl}/health`, { timeoutMs: 5_000 }),
    fetchUpstreamJson(`${urls.agentCoreUrl}/health`, { timeoutMs: 5_000 }),
  ]);

  const policyOk = policyRes.ok && policyRes.data.ok === true;
  const mcpOk = mcpRes.ok && mcpRes.data.ok === true;
  const agentOk = agentRes.ok && agentRes.data.ok === true;
  const allOk = policyOk && mcpOk && agentOk;

  return noStoreJson(
    {
      ok: allOk,
      checked_at: new Date().toISOString(),
      services: {
        policy_engine: {
          ok: policyOk,
          service: "policy-engine",
          url: urls.policyEngineUrl,
          status: policyRes.status,
          detail: policyRes.data,
        },
        mcp_erp: {
          ok: mcpOk,
          service: "mcp-erp",
          url: urls.mcpErpUrl,
          status: mcpRes.status,
          detail: mcpRes.data,
        },
        agent_core: {
          ok: agentOk,
          service: "agent-core",
          url: urls.agentCoreUrl,
          status: agentRes.status,
          detail: agentRes.data,
        },
      },
    },
    allOk ? 200 : 503,
  );
}
