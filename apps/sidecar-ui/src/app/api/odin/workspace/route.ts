import { randomUUID } from "node:crypto";
import { PHASE1_PERSONAS, buildPersonaPresetFromSession } from "@/lib/personas";
import { getBackendServiceUrls } from "@/lib/server/backend-config";
import {
  authenticateBffRequest,
  evaluateOboToolSession,
  fetchUpstreamJson,
  isJsonRecord,
  noStoreJson,
  parseJsonRequestBody,
} from "@/lib/server/odin-proxy";
import type {
  AuthSessionUser,
  BranchSalesSummary,
  HealthMetricsSummary,
  HealthSupplyItem,
  InventoryItem,
  OrgChartResolution,
  PersonaPreset,
  PolicyPrincipal,
  Sector,
  ToolManifestItem,
} from "@/lib/types";

export const dynamic = "force-dynamic";

function buildWorkspacePersona(
  principal: PolicyPrincipal,
  user: AuthSessionUser | null,
  orgChart: OrgChartResolution | null,
): PersonaPreset {
  if (user) {
    return buildPersonaPresetFromSession(user, orgChart);
  }
  const matched = PHASE1_PERSONAS.find(
    (p) =>
      p.principal.sub === principal.sub &&
      p.principal.tenant_id === principal.tenant_id &&
      p.principal.tier === principal.tier &&
      p.principal.branch_id === principal.branch_id,
  );
  if (matched) return matched;
  return {
    id: principal.sub,
    shortLabel: principal.sub,
    roleTitle: `Tier ${String(principal.tier ?? 1)}`,
    tierBadge: `T${String(principal.tier ?? 1)}`,
    sector: orgChart?.tenant.sector ?? "retail",
    summary: "Verified Principal",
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

async function runHealthSuppliesPipeline(params: {
  readonly mcpErpUrl: string;
  readonly principal: PolicyPrincipal;
  readonly inspectBranch: string;
}): Promise<{
  readonly suppliesResult: {
    ok: boolean;
    status: number;
    items: HealthSupplyItem[];
    error?: string;
    reason_code?: string;
  };
  readonly shadowMode: boolean;
  readonly auditIds: string[];
}> {
  const auditIds: string[] = [];
  const supEval = await evaluateOboToolSession({
    principal: params.principal,
    toolName: "health.supplies.lookup",
    targetBranchId: params.inspectBranch,
    shadowMode: false,
  });
  if (supEval.auditEventId) {
    auditIds.push(supEval.auditEventId);
  }

  if (!supEval.ok || !supEval.oboToken) {
    return {
      suppliesResult: {
        ok: false,
        status: supEval.status === 200 ? 403 : supEval.status,
        items: [],
        error:
          typeof supEval.decision?.reason === "string"
            ? supEval.decision.reason
            : "Healthcare ward supplies access denied by Policy Engine.",
        reason_code:
          typeof supEval.decision?.reason_code === "string"
            ? supEval.decision.reason_code
            : "DENY_FORBIDDEN",
      },
      shadowMode: supEval.shadowMode,
      auditIds,
    };
  }

  const claims = isJsonRecord(supEval.rawData.token_claims) ? supEval.rawData.token_claims : null;
  const supCall = await fetchUpstreamJson(`${params.mcpErpUrl}/v1/tools/invoke`, {
    method: "POST",
    headers: { Authorization: `Bearer ${supEval.oboToken}` },
    body: {
      invocation_id: randomUUID(),
      tool_name: "health.supplies.lookup",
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
  if (typeof supCall.data.audit_event_id === "string") {
    auditIds.push(supCall.data.audit_event_id);
  }
  if (!supCall.ok) {
    return {
      suppliesResult: {
        ok: false,
        status: supCall.status,
        items: [],
        error:
          typeof supCall.data.message === "string"
            ? supCall.data.message
            : "Healthcare supplies lookup failed.",
        reason_code: typeof supCall.data.error === "string" ? supCall.data.error : "MCP_ERROR",
      },
      shadowMode: supEval.shadowMode,
      auditIds,
    };
  }

  const dataObj = isJsonRecord(supCall.data.data) ? supCall.data.data : {};
  const items = Array.isArray(dataObj.supplies) ? (dataObj.supplies as HealthSupplyItem[]) : [];
  return {
    suppliesResult: { ok: true, status: 200, items },
    shadowMode: supEval.shadowMode,
    auditIds,
  };
}

async function runHealthMetricsPipeline(params: {
  readonly mcpErpUrl: string;
  readonly principal: PolicyPrincipal;
  readonly inspectBranch: string;
}): Promise<{
  readonly metricsResult: {
    ok: boolean;
    status: number;
    summary: HealthMetricsSummary | null;
    error?: string;
    reason_code?: string;
  };
  readonly auditIds: string[];
}> {
  const auditIds: string[] = [];
  const metEval = await evaluateOboToolSession({
    principal: params.principal,
    toolName: "health.metrics.summary",
    targetBranchId: params.inspectBranch,
    shadowMode: true,
  });
  if (metEval.auditEventId) {
    auditIds.push(metEval.auditEventId);
  }

  if (!metEval.ok || !metEval.oboToken) {
    return {
      metricsResult: {
        ok: false,
        status: metEval.status === 200 ? 403 : metEval.status,
        summary: null,
        error:
          typeof metEval.decision?.reason === "string"
            ? metEval.decision.reason
            : "Department confidential clinical metrics denied.",
        reason_code:
          typeof metEval.decision?.reason_code === "string"
            ? metEval.decision.reason_code
            : "DENY_TIER_INSUFFICIENT",
      },
      auditIds,
    };
  }

  const claims = isJsonRecord(metEval.rawData.token_claims) ? metEval.rawData.token_claims : null;
  const metCall = await fetchUpstreamJson(`${params.mcpErpUrl}/v1/tools/invoke`, {
    method: "POST",
    headers: { Authorization: `Bearer ${metEval.oboToken}` },
    body: {
      invocation_id: randomUUID(),
      tool_name: "health.metrics.summary",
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
  if (typeof metCall.data.audit_event_id === "string") {
    auditIds.push(metCall.data.audit_event_id);
  }
  if (!metCall.ok) {
    return {
      metricsResult: {
        ok: false,
        status: metCall.status,
        summary: null,
        error:
          typeof metCall.data.message === "string"
            ? metCall.data.message
            : "Clinical metrics lookup failed.",
        reason_code: typeof metCall.data.error === "string" ? metCall.data.error : "MCP_ERROR",
      },
      auditIds,
    };
  }

  const dataObj = isJsonRecord(metCall.data.data) ? metCall.data.data : {};
  return {
    metricsResult: {
      ok: true,
      status: 200,
      summary: dataObj as unknown as HealthMetricsSummary,
    },
    auditIds,
  };
}

export async function POST(request: Request): Promise<Response> {
  const parsed = await parseJsonRequestBody(request);
  if (!parsed.ok) return parsed.response;

  const auth = await authenticateBffRequest(request, parsed.data, {
    fieldName: "principal",
    allowPersonaInBody: true,
  });
  if (!auth.ok) return auth.response;

  const { principal } = auth;
  const inspectBranch =
    typeof parsed.data.inspect_branch_id === "string" &&
    parsed.data.inspect_branch_id.trim().length > 0
      ? parsed.data.inspect_branch_id.trim()
      : (principal.branch_id ?? "branch_north");

  const urls = getBackendServiceUrls();

  // Resolve authoritative DB Org-Chart + Sector from policy-engine BEFORE dispatching sector pipelines.
  const orgRes = await fetchUpstreamJson(`${urls.policyEngineUrl}/v1/org-chart/resolve`, {
    method: "POST",
    body: { principal },
    timeoutMs: 8_000,
  });

  if (!orgRes.ok && !(auth.authMode === "dev_harness" && orgRes.status === 404)) {
    return noStoreJson(
      {
        ...orgRes.data,
        served_for_persona_id: auth.personaId,
        served_for_tenant_id: principal.tenant_id,
      },
      orgRes.status,
    );
  }

  const orgChart: OrgChartResolution | null =
    orgRes.ok && isJsonRecord(orgRes.data.tenant)
      ? (orgRes.data as unknown as OrgChartResolution)
      : null;

  const sector: Sector = orgChart?.tenant.sector ?? auth.user?.sector ?? "retail";

  const homeTool =
    sector === "healthcare" ? "health.supplies.lookup" : "erp.inventory.lookup";

  if (sector === "healthcare") {
    const [manifestRes, suppliesOutcome, metricsOutcome, homeEvalOutcome] = await Promise.all([
      fetchUpstreamJson(`${urls.mcpErpUrl}/v1/tools/manifest?sector=healthcare`, { timeoutMs: 8_000 }),
      runHealthSuppliesPipeline({
        mcpErpUrl: urls.mcpErpUrl,
        principal,
        inspectBranch,
      }),
      runHealthMetricsPipeline({
        mcpErpUrl: urls.mcpErpUrl,
        principal,
        inspectBranch,
      }),
      inspectBranch === principal.branch_id
        ? Promise.resolve(null)
        : evaluateOboToolSession({
            principal,
            toolName: homeTool,
            targetBranchId: principal.branch_id,
            shadowMode: false,
          }),
    ]);

    const auditEventIds = [
      ...suppliesOutcome.auditIds,
      ...metricsOutcome.auditIds,
      ...(homeEvalOutcome?.auditEventId ? [homeEvalOutcome.auditEventId] : []),
    ];
    const tenantShadowMode = homeEvalOutcome
      ? homeEvalOutcome.shadowMode
      : suppliesOutcome.shadowMode;
    const toolsManifest = Array.isArray(manifestRes.data.tools)
      ? (manifestRes.data.tools as ToolManifestItem[])
      : [];

    return noStoreJson({
      served_for_persona_id: auth.personaId,
      served_for_tenant_id: principal.tenant_id,
      sector,
      org_chart: orgChart,
      persona: buildWorkspacePersona(principal, auth.user, orgChart),
      inspect_branch_id: inspectBranch,
      tenant_shadow_mode: tenantShadowMode,
      inventory: { ok: true, status: 200, items: [] },
      sales: { ok: true, status: 200, summaries: [] },
      supplies: suppliesOutcome.suppliesResult,
      metrics: metricsOutcome.metricsResult,
      tools_manifest: toolsManifest,
      audit_event_ids: auditEventIds,
    });
  }

  // Parallelize Retail manifest fetch, inventory pipeline, sales pipeline, and home-branch Shadow Mode lookup.
  const [manifestRes, inventoryOutcome, salesOutcome, homeEvalOutcome] = await Promise.all([
    fetchUpstreamJson(`${urls.mcpErpUrl}/v1/tools/manifest?sector=retail`, { timeoutMs: 8_000 }),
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
    served_for_persona_id: auth.personaId,
    served_for_tenant_id: principal.tenant_id,
    sector,
    org_chart: orgChart,
    persona: buildWorkspacePersona(principal, auth.user, orgChart),
    inspect_branch_id: inspectBranch,
    tenant_shadow_mode: tenantShadowMode,
    inventory: inventoryOutcome.inventoryResult,
    sales: salesOutcome.salesResult,
    tools_manifest: toolsManifest,
    audit_event_ids: auditEventIds,
  });
}
