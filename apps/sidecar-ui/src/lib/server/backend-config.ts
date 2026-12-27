import "server-only";

export interface BackendServiceUrls {
  readonly policyEngineUrl: string;
  readonly mcpErpUrl: string;
  readonly agentCoreUrl: string;
}

function validateHttpServiceUrl(raw: string | undefined, fallback: string, label: string): string {
  const candidate = (raw && raw.trim().length > 0 ? raw.trim() : fallback).replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`FAIL_CLOSED: invalid ${label} URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`FAIL_CLOSED: ${label} must use http or https`);
  }
  if (!parsed.host) {
    throw new Error(`FAIL_CLOSED: ${label} requires a valid host`);
  }
  return candidate;
}

export function getBackendServiceUrls(): BackendServiceUrls {
  return {
    policyEngineUrl: validateHttpServiceUrl(
      process.env.POLICY_ENGINE_URL,
      "http://127.0.0.1:4001",
      "POLICY_ENGINE_URL",
    ),
    mcpErpUrl: validateHttpServiceUrl(
      process.env.MCP_ERP_URL,
      "http://127.0.0.1:4002",
      "MCP_ERP_URL",
    ),
    agentCoreUrl: validateHttpServiceUrl(
      process.env.AGENT_CORE_URL,
      "http://127.0.0.1:4003",
      "AGENT_CORE_URL",
    ),
  };
}
