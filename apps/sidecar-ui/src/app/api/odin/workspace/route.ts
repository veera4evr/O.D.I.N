import { randomUUID } from "node:crypto";
import { PHASE1_PERSONAS } from "@/lib/personas";
import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  evaluateOboToolSession,
  fetchUpstreamJson,
  isJsonRecord,
  noStoreJson,
  parseJsonRequestBody,
  resolvePrincipalFromBody,
} from "@/lib/server/odin-proxy";
import type {
  BranchSalesSummary,
  InventoryItem,
  PersonaPreset,
  PolicyPrincipal,
  ToolManifestItem,
} from "@/lib/types";

export const dynamic = "force-dynamic";

function fallbackPersona(principal: {
  sub: string;
  tenant_id: string | null;
  tier: 1 | 2 | 3 | null;
  branch_id: string | null;
  authorized_branches?: string[];
}): PersonaPreset {
  const matched = PHASE1_PERSONAS.find(
    (p) =>
      p.principal.sub === principal.sub &&
      p.principal.tenant_id === principal.tenant_id &&
      p.principal.tier === principal.tier &&
      p.principal.branch_id === principal.branch_id,
  );
  if (matched) return matched;
  return {
    id: "tier_1_north",
    shortLabel: principal.sub,
    roleTitle: `Tier ${String(principal.tier ?? 1)}`,
    tierBadge: `T${String(principal.tier ?? 1)}`,
    summary: "Custom dev principal",
    principal,
    availableBranches:
      principal.authorized_branches ?? (principal.branch_id ? [principal.branch_id] : []),
    defaultInspectBranch: principal.branch_id ?? "branch_north",
  };
}

async function runInventoryPipeline(params: {
  readonly mcpErpUrl: string;
  readonly principal: PolicyPrincipal;
  readonly inspectBranch: string;
}): Promise<{
  readonly inventoryResult: {
    ok: boolean;
    status: number;
    items: InventoryItem[];
    error?: string;
    reason_code?: string;
  };
  readonly shadowMode: boolean;
  readonly auditIds: string[];
}> {
  const auditIds: string[] = [];
  const invEval = await evaluateOboToolSession({
    principal: params.principal,
    toolName: "erp.inventory.lookup",
    targetBranchId: params.inspectBranch,
    shadowMode: false,
  });
  if (invEval.auditEventId) {
    auditIds.push(invEval.auditEventId);
  }

  if (!invEval.ok || !invEval.oboToken) {
    return {
      inventoryResult: {
        ok: false,
        status: invEval.status === 200 ? 403 : invEval.status,
        items: [],
        error:
          typeof invEval.decision?.reason === "string"
            ? invEval.decision.reason
            : "Inventory access denied by Policy Engine.",
        reason_code:
          typeof invEval.decision?.reason_code === "string"
            ? invEval.decision.reason_code
            : "DENY_FORBIDDEN",
      },
      shadowMode: invEval.shadowMode,
      auditIds,
    };
  }

  const claims = isJsonRecord(invEval.rawData.token_claims) ? invEval.rawData.token_claims : null;
  const invCall = await fetchUpstreamJson(`${params.mcpErpUrl}/v1/tools/invoke`, {
    method: "POST",
    headers: { Authorization: `Bearer ${invEval.oboToken}` },
    body: {
      invocation_id: randomUUID(),
      tool_name: "erp.inventory.lookup",
      risk_class: 0,
      tenant_id: params.principal.tenant_id,
      branch_id: params.inspectBranch,
      actor_sub: params.principal.sub,
      actor_tier: params.principal.tier,
      obo_token_jti: typeof claims?.jti === "string" ? claims.jti : randomUUID(),
      shadow_mode: true,
      idempotency_key: null,
      arguments: { limit: 50 },
      hitl_approval_id: null,
      requested_at: new Date().toISOString(),
    },
  });
  if (typeof invCall.data.audit_event_id === "string") {
    auditIds.push(invCall.data.audit_event_id);
  }
  if (!invCall.ok) {
    return {
      inventoryResult: {
        ok: false,
        status: invCall.status,
        items: [],
        error:
          typeof invCall.data.message === "string"
            ? invCall.data.message
            : "Inventory lookup failed.",
        reason_code: typeof invCall.data.error === "string" ? invCall.data.error : "MCP_ERROR",
      },
      shadowMode: invEval.shadowMode,
      auditIds,
    };
  }

  const dataObj = isJsonRecord(invCall.data.data) ? invCall.data.data : {};
  const items = Array.isArray(dataObj.items) ? (dataObj.items as InventoryItem[]) : [];
  return {
    inventoryResult: { ok: true, status: 200, items },
    shadowMode: invEval.shadowMode,
    auditIds,
  };
}

async function runSalesPipeline(params: {
  readonly mcpErpUrl: string;
  readonly principal: PolicyPrincipal;
  readonly inspectBranch: string;
}): Promise<{
  readonly salesResult: {
    ok: boolean;
    status: number;
    summaries: BranchSalesSummary[];
    error?: string;
    reason_code?: string;
  };
  readonly auditIds: string[];
}> {
  const auditIds: string[] = [];
  const salesEval = await evaluateOboToolSession({
    principal: params.principal,
    toolName: "erp.sales.summary",
    targetBranchId: params.inspectBranch,
    shadowMode: true,
  });
  if (salesEval.auditEventId) {
    auditIds.push(salesEval.auditEventId);
  }

  if (!salesEval.ok || !salesEval.oboToken) {
    return {
      salesResult: {
        ok: false,
        status: salesEval.status === 200 ? 403 : salesEval.status,
        summaries: [],
        error:
          typeof salesEval.decision?.reason === "string"
            ? salesEval.decision.reason
            : "Branch confidential sales summary denied.",
        reason_code:
          typeof salesEval.decision?.reason_code === "string"
            ? salesEval.decision.reason_code
            : "DENY_TIER_INSUFFICIENT",
      },
      auditIds,
    };
  }

  const claims = isJsonRecord(salesEval.rawData.token_claims)
    ? salesEval.rawData.token_claims
    : null;
  const salesCall = await fetchUpstreamJson(`${params.mcpErpUrl}/v1/tools/invoke`, {
    method: "POST",
    headers: { Authorization: `Bearer ${salesEval.oboToken}` },
    body: {
      invocation_id: randomUUID(),
      tool_name: "erp.sales.summary",
      risk_class: 0,
      tenant_id: params.principal.tenant_id,
      branch_id: params.inspectBranch,
      actor_sub: params.principal.sub,
      actor_tier: params.principal.tier,
      obo_token_jti: typeof claims?.jti === "string" ? claims.jti : randomUUID(),
      shadow_mode: true,
      idempotency_key: null,
      arguments: { limit: 30 },
      hitl_approval_id: null,
      requested_at: new Date().toISOString(),
    },
  });
  if (typeof salesCall.data.audit_event_id === "string") {
    auditIds.push(salesCall.data.audit_event_id);
  }
  if (!salesCall.ok) {
    return {
      salesResult: {
        ok: false,
        status: salesCall.status,
        summaries: [],
        error:
          typeof salesCall.data.message === "string"
            ? salesCall.data.message
            : "Sales lookup failed.",
        reason_code: typeof salesCall.data.error === "string" ? salesCall.data.error : "MCP_ERROR",
      },
      auditIds,
    };
  }

  const dataObj = isJsonRecord(salesCall.data.data) ? salesCall.data.data : {};
  return {
    salesResult: {
      ok: true,
      status: 200,
      summaries: [dataObj as unknown as BranchSalesSummary],
    },
    auditIds,
  };
}

export async function POST(request: Request): Promise<Response> {
  const parsed = await parseJsonRequestBody(request);
  if (!parsed.ok) return parsed.response;

  const resolved = resolvePrincipalFromBody(parsed.data, "principal");
  if (!resolved.ok) return resolved.response;

  const { principal } = resolved;
  const inspectBranch =
    typeof parsed.data.inspect_branch_id === "string" &&
    parsed.data.inspect_branch_id.trim().length > 0
      ? parsed.data.inspect_branch_id.trim()
      : (principal.branch_id ?? "branch_north");

  const urls = getBackendServiceUrls();

  // Parallelize manifest fetch, inventory pipeline, sales pipeline, and (when inspecting a
  // different branch) home-branch Shadow Mode lookup to minimize Neon round-trips.
  const [manifestRes, inventoryOutcome, salesOutcome, homeEvalOutcome] = await Promise.all([
    fetchUpstreamJson(`${urls.mcpErpUrl}/v1/tools/manifest`, { timeoutMs: 8_000 }),
    runInventoryPipeline({
      mcpErpUrl: urls.mcpErpUrl,
      principal,
      inspectBranch,
    }),
    runSalesPipeline({
      mcpErpUrl: urls.mcpErpUrl,
      principal,
      inspectBranch,
    }),
    inspectBranch === principal.branch_id
      ? Promise.resolve(null)
      : evaluateOboToolSession({
          principal,
          toolName: "erp.inventory.lookup",
          targetBranchId: principal.branch_id,
          shadowMode: false,
        }),
  ]);

  const auditEventIds = [
    ...inventoryOutcome.auditIds,
    ...salesOutcome.auditIds,
    ...(homeEvalOutcome?.auditEventId ? [homeEvalOutcome.auditEventId] : []),
  ];

  const tenantShadowMode = homeEvalOutcome ? homeEvalOutcome.shadowMode : inventoryOutcome.shadowMode;

  const toolsManifest = Array.isArray(manifestRes.data.tools)
    ? (manifestRes.data.tools as ToolManifestItem[])
    : [];

  return noStoreJson({
    served_for_persona_id: resolved.personaId ?? principal.sub,
    served_for_tenant_id: principal.tenant_id,
    persona: fallbackPersona(principal),
    inspect_branch_id: inspectBranch,
    tenant_shadow_mode: tenantShadowMode,
    inventory: inventoryOutcome.inventoryResult,
    sales: salesOutcome.salesResult,
    tools_manifest: toolsManifest,
    audit_event_ids: auditEventIds,
  });
}
