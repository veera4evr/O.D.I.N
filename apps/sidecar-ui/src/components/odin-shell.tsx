"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { PHASE1_PERSONAS, resolvePersonaPreset } from "@/lib/personas";
import {
  type ChannelFetchTicket,
  ScopedFetchManager,
  selectSafePayload,
} from "@/lib/state-guard";
import type {
  AgentQueryResponse,
  AuditLogsResponse,
  DocumentsIngestResponse,
  HitlApprovalsResponse,
  HitlResumeResponse,
  LlmTelemetry,
  PersonaId,
  RollbackResponse,
  ServicesHealthResponse,
  WorkspaceSnapshot,
} from "@/lib/types";
import { HostErpWorkspace } from "./host-erp-workspace";
import { PersonaAuthBar } from "./persona-auth-bar";
import { SidecarDrawer, type SidecarTab } from "./sidecar-drawer";

interface ActiveIdentityScope {
  readonly personaId: PersonaId;
  readonly tenantId: string | null;
  readonly inspectBranch: string;
}

async function fetchHealthPayload(signal: AbortSignal): Promise<ServicesHealthResponse | null> {
  try {
    const res = await fetch("/api/odin/health", { cache: "no-store", signal });
    return (await res.json().catch(() => null)) as ServicesHealthResponse | null;
  } catch {
    return null;
  }
}

async function fetchWorkspacePayload(
  targetPersonaId: PersonaId,
  branchId: string,
  signal: AbortSignal,
): Promise<WorkspaceSnapshot | null> {
  try {
    const res = await fetch("/api/odin/workspace", {
      method: "POST",
      cache: "no-store",
      signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        persona_id: targetPersonaId,
        inspect_branch_id: branchId,
      }),
    });
    return (await res.json().catch(() => null)) as WorkspaceSnapshot | null;
  } catch {
    return null;
  }
}

async function fetchHitlPayload(
  targetPersonaId: PersonaId,
  statusFilter: string,
  signal: AbortSignal,
): Promise<HitlApprovalsResponse | null> {
  try {
    const qs = new URLSearchParams({ limit: "50" });
    if (statusFilter && statusFilter !== "ALL") {
      qs.set("status", statusFilter);
    }
    const res = await fetch(`/api/odin/hitl/approvals?${qs.toString()}`, {
      method: "GET",
      cache: "no-store",
      signal,
      headers: { "x-odin-persona-id": targetPersonaId },
    });
    if (!res.ok) return null;
    return (await res.json().catch(() => null)) as HitlApprovalsResponse | null;
  } catch {
    return null;
  }
}

async function fetchAuditPayload(
  targetPersonaId: PersonaId,
  eventType: string,
  verdict: string,
  signal: AbortSignal,
): Promise<AuditLogsResponse | null> {
  try {
    const qs = new URLSearchParams({ limit: "60" });
    if (eventType) qs.set("event_type", eventType);
    if (verdict) qs.set("verdict", verdict);
    const res = await fetch(`/api/odin/audit/logs?${qs.toString()}`, {
      method: "GET",
      cache: "no-store",
      signal,
      headers: { "x-odin-persona-id": targetPersonaId },
    });
    if (!res.ok) return null;
    return (await res.json().catch(() => null)) as AuditLogsResponse | null;
  } catch {
    return null;
  }
}

export function OdinShell() {
  const initialPersona = PHASE1_PERSONAS[0]!;
  const [personaId, setPersonaId] = useState<PersonaId>(initialPersona.id);
  const activePersona = resolvePersonaPreset(personaId) ?? initialPersona;

  const [inspectBranch, setInspectBranch] = useState<string>(activePersona.defaultInspectBranch);
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [drawerExpanded, setDrawerExpanded] = useState(false);
  const [activeTab, setActiveTab] = useState<SidecarTab>("copilot");

  const [fetchManager] = useState<ScopedFetchManager>(() => new ScopedFetchManager());
  const latestIdentityRef = useRef<ActiveIdentityScope>({
    personaId: initialPersona.id,
    tenantId: initialPersona.principal.tenant_id,
    inspectBranch: initialPersona.defaultInspectBranch,
  });

  const [health, setHealth] = useState<ServicesHealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);

  const [workspace, setWorkspace] = useState<WorkspaceSnapshot | null>(null);
  const [workspaceLoading, setWorkspaceLoading] = useState(true);

  const [lastQueryResult, setLastQueryResult] = useState<AgentQueryResponse | null>(null);
  const [lastIngestResult, setLastIngestResult] = useState<DocumentsIngestResponse | null>(null);
  const [shadowDiff, setShadowDiff] = useState<Record<string, unknown> | null>(null);
  const [shadowSourceLabel, setShadowSourceLabel] = useState<string | null>(null);

  const [approvalsResponse, setApprovalsResponse] = useState<HitlApprovalsResponse | null>(null);
  const [approvalsLoading, setApprovalsLoading] = useState(true);
  const [hitlStatusFilter, setHitlStatusFilter] = useState("PENDING_HITL");

  const [auditData, setAuditData] = useState<AuditLogsResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditEventTypeFilter, setAuditEventTypeFilter] = useState("");
  const [auditVerdictFilter, setAuditVerdictFilter] = useState("");

  useEffect(() => {
    latestIdentityRef.current = {
      personaId,
      tenantId: activePersona.principal.tenant_id,
      inspectBranch,
    };
  }, [personaId, activePersona.principal.tenant_id, inspectBranch]);

  useEffect(() => {
    return () => {
      fetchManager.abortAll();
    };
  }, [fetchManager]);

  useEffect(() => {
    const healthTicket = fetchManager.startChannelFetch("health");
    const wsTicket = fetchManager.startChannelFetch("workspace");

    async function hydrateHealth() {
      const json = await fetchHealthPayload(healthTicket.signal);
      if (
        !healthTicket.signal.aborted &&
        fetchManager.getLatestSeq("health") === healthTicket.seq
      ) {
        setHealth(json);
      }
      if (fetchManager.getLatestSeq("health") === healthTicket.seq) {
        setHealthLoading(false);
      }
    }

    async function hydrateWorkspace() {
      const json = await fetchWorkspacePayload(personaId, inspectBranch, wsTicket.signal);
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "workspace",
          ticket: wsTicket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
            inspectBranchId: current.inspectBranch,
          },
          payload: json,
          checkBranch: true,
        })
      ) {
        setWorkspace(json);
      } else if (
        !wsTicket.signal.aborted &&
        fetchManager.getLatestSeq("workspace") === wsTicket.seq
      ) {
        setWorkspace(null);
      }
      if (fetchManager.getLatestSeq("workspace") === wsTicket.seq) {
        setWorkspaceLoading(false);
      }
    }

    void hydrateHealth();
    void hydrateWorkspace();
    return () => {
      fetchManager.abortChannel("health");
      fetchManager.abortChannel("workspace");
    };
  }, [fetchManager, personaId, inspectBranch]);

  useEffect(() => {
    const ticket = fetchManager.startChannelFetch("hitl");

    async function hydrateHitl() {
      const json = await fetchHitlPayload(personaId, hitlStatusFilter, ticket.signal);
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "hitl",
          ticket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
          },
          payload: json,
        })
      ) {
        setApprovalsResponse(json);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("hitl") === ticket.seq) {
        setApprovalsResponse(null);
      }
      if (fetchManager.getLatestSeq("hitl") === ticket.seq) {
        setApprovalsLoading(false);
      }
    }

    void hydrateHitl();
    return () => {
      fetchManager.abortChannel("hitl");
    };
  }, [fetchManager, personaId, hitlStatusFilter]);

  useEffect(() => {
    const ticket = fetchManager.startChannelFetch("audit");

    async function hydrateAudit() {
      const json = await fetchAuditPayload(
        personaId,
        auditEventTypeFilter,
        auditVerdictFilter,
        ticket.signal,
      );
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "audit",
          ticket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
          },
          payload: json,
        })
      ) {
        setAuditData(json);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("audit") === ticket.seq) {
        setAuditData(null);
      }
      if (fetchManager.getLatestSeq("audit") === ticket.seq) {
        setAuditLoading(false);
      }
    }

    void hydrateAudit();
    return () => {
      fetchManager.abortChannel("audit");
    };
  }, [fetchManager, personaId, auditEventTypeFilter, auditVerdictFilter]);

  const refreshHealth = useCallback(async () => {
    const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("health");
    setHealthLoading(true);
    const json = await fetchHealthPayload(ticket.signal);
    if (!ticket.signal.aborted && fetchManager.getLatestSeq("health") === ticket.seq) {
      setHealth(json);
    }
    if (fetchManager.getLatestSeq("health") === ticket.seq) {
      setHealthLoading(false);
    }
  }, [fetchManager]);

  const refreshWorkspace = useCallback(
    async (targetPersonaId: PersonaId, branchId: string) => {
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("workspace");
      setWorkspaceLoading(true);
      const json = await fetchWorkspacePayload(targetPersonaId, branchId, ticket.signal);
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "workspace",
          ticket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
            inspectBranchId: current.inspectBranch,
          },
          payload: json,
          checkBranch: true,
        })
      ) {
        setWorkspace(json);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("workspace") === ticket.seq) {
        setWorkspace(null);
      }
      if (fetchManager.getLatestSeq("workspace") === ticket.seq) {
        setWorkspaceLoading(false);
      }
    },
    [fetchManager],
  );

  const refreshHitl = useCallback(
    async (targetPersonaId: PersonaId, statusFilter: string) => {
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("hitl");
      setApprovalsLoading(true);
      const json = await fetchHitlPayload(targetPersonaId, statusFilter, ticket.signal);
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "hitl",
          ticket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
          },
          payload: json,
        })
      ) {
        setApprovalsResponse(json);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("hitl") === ticket.seq) {
        setApprovalsResponse(null);
      }
      if (fetchManager.getLatestSeq("hitl") === ticket.seq) {
        setApprovalsLoading(false);
      }
    },
    [fetchManager],
  );

  const refreshAudit = useCallback(
    async (targetPersonaId: PersonaId, eventType: string, verdict: string) => {
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("audit");
      setAuditLoading(true);
      const json = await fetchAuditPayload(targetPersonaId, eventType, verdict, ticket.signal);
      const current = latestIdentityRef.current;
      if (
        fetchManager.canCommit({
          channel: "audit",
          ticket,
          expected: {
            personaId: current.personaId,
            tenantId: current.tenantId,
          },
          payload: json,
        })
      ) {
        setAuditData(json);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("audit") === ticket.seq) {
        setAuditData(null);
      }
      if (fetchManager.getLatestSeq("audit") === ticket.seq) {
        setAuditLoading(false);
      }
    },
    [fetchManager],
  );

  const syncAll = useCallback(() => {
    const current = latestIdentityRef.current;
    void refreshHealth();
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshHitl(current.personaId, hitlStatusFilter);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  }, [
    refreshHealth,
    refreshWorkspace,
    refreshHitl,
    refreshAudit,
    hitlStatusFilter,
    auditEventTypeFilter,
    auditVerdictFilter,
  ]);

  const handleSelectPersona = (nextId: PersonaId) => {
    const nextPreset = resolvePersonaPreset(nextId) ?? PHASE1_PERSONAS[0]!;

    // Invariants 1 & 2: Abort all in-flight fetches & synchronously wipe prior tenant/tier state
    fetchManager.beginScopeReset(["health", "workspace", "hitl", "audit"]);
    latestIdentityRef.current = {
      personaId: nextId,
      tenantId: nextPreset.principal.tenant_id,
      inspectBranch: nextPreset.defaultInspectBranch,
    };

    setPersonaId(nextId);
    setInspectBranch(nextPreset.defaultInspectBranch);
    setWorkspace(null);
    setWorkspaceLoading(true);
    setApprovalsResponse(null);
    setApprovalsLoading(true);
    setAuditData(null);
    setAuditLoading(true);
    setLastQueryResult(null);
    setLastIngestResult(null);
    setShadowDiff(null);
    setShadowSourceLabel(null);
  };

  const handleChangeInspectBranch = (nextBranch: string) => {
    if (nextBranch === inspectBranch) return;
    fetchManager.beginScopeReset(["workspace"]);
    latestIdentityRef.current = {
      ...latestIdentityRef.current,
      inspectBranch: nextBranch,
    };
    setInspectBranch(nextBranch);
    setWorkspace(null);
    setWorkspaceLoading(true);
  };

  const handleChangeHitlStatusFilter = (nextStatus: string) => {
    if (nextStatus === hitlStatusFilter) return;
    fetchManager.beginScopeReset(["hitl"]);
    setHitlStatusFilter(nextStatus);
    setApprovalsResponse(null);
    setApprovalsLoading(true);
  };

  const handleChangeAuditEventTypeFilter = (nextEventType: string) => {
    if (nextEventType === auditEventTypeFilter) return;
    fetchManager.beginScopeReset(["audit"]);
    setAuditEventTypeFilter(nextEventType);
    setAuditData(null);
    setAuditLoading(true);
  };

  const handleChangeAuditVerdictFilter = (nextVerdict: string) => {
    if (nextVerdict === auditVerdictFilter) return;
    fetchManager.beginScopeReset(["audit"]);
    setAuditVerdictFilter(nextVerdict);
    setAuditData(null);
    setAuditLoading(true);
  };

  const handleQueryCompleted = (res: AgentQueryResponse, sourcePersonaId: PersonaId) => {
    const current = latestIdentityRef.current;
    if (sourcePersonaId !== current.personaId) return;
    setLastQueryResult(res);
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`Copilot (${res.status})`);
    }
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshHitl(current.personaId, hitlStatusFilter);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleIngestCompleted = (res: DocumentsIngestResponse, sourcePersonaId: PersonaId) => {
    const current = latestIdentityRef.current;
    if (sourcePersonaId !== current.personaId) return;
    setLastIngestResult(res);
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`Docs Ingest (${res.status})`);
    }
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleRollbackCompleted = (res: RollbackResponse, sourcePersonaId: PersonaId) => {
    const current = latestIdentityRef.current;
    if (sourcePersonaId !== current.personaId) return;
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`Rollback (${res.status})`);
    }
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleHitlResumed = (res: HitlResumeResponse, sourcePersonaId: PersonaId) => {
    const current = latestIdentityRef.current;
    if (sourcePersonaId !== current.personaId) return;
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`HITL Resume (${res.status})`);
    }
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshHitl(current.personaId, hitlStatusFilter);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleShadowModeChanged = (sourcePersonaId: PersonaId) => {
    const current = latestIdentityRef.current;
    if (sourcePersonaId !== current.personaId) return;
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  // Invariant 3: Render-time Principal Binding verification
  const safeWorkspace = selectSafePayload(workspace, activePersona, inspectBranch);
  const safeApprovalsResponse = selectSafePayload(approvalsResponse, activePersona);
  const safeAuditData = selectSafePayload(auditData, activePersona);
  const tenantShadowMode = safeWorkspace ? safeWorkspace.tenant_shadow_mode : null;
  const agentDetail = health?.services?.agent_core?.detail;
  const llmTelemetry: LlmTelemetry | null =
    agentDetail && typeof agentDetail.llm_provider === "string"
      ? {
          llm_provider: String(agentDetail.llm_provider),
          planner_model: String(agentDetail.planner_model ?? "deterministic-planner-v1"),
          verifier_model: String(agentDetail.verifier_model ?? "deterministic-verifier-v1"),
          embedding_provider: String(agentDetail.embedding_provider ?? "deterministic"),
          embedding_model: String(agentDetail.embedding_model ?? "deterministic-384-v1"),
          circuit_breaker_state: String(agentDetail.circuit_breaker_state ?? "CLOSED"),
        }
      : null;

  return (
    <div className="min-h-screen text-slate-100">
      <PersonaAuthBar
        activePersona={activePersona}
        onSelectPersona={handleSelectPersona}
        tenantShadowMode={tenantShadowMode}
        health={health}
        healthLoading={healthLoading}
        onRefreshAll={syncAll}
        drawerOpen={drawerOpen}
        onToggleDrawer={() => setDrawerOpen((v) => !v)}
      />

      <main className="mx-auto max-w-[1680px] p-4 sm:p-6">
        <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-12">
          <div
            className={
              drawerOpen
                ? drawerExpanded
                  ? "lg:col-span-5 xl:col-span-5"
                  : "lg:col-span-7 xl:col-span-7"
                : "lg:col-span-12"
            }
          >
            <HostErpWorkspace
              activePersona={activePersona}
              inspectBranch={inspectBranch}
              onChangeInspectBranch={handleChangeInspectBranch}
              workspace={safeWorkspace}
              loading={workspaceLoading}
              maskedToolsOverride={lastQueryResult?.security_flags?.masked_tools ?? null}
            />
          </div>

          <SidecarDrawer
            open={drawerOpen}
            expanded={drawerExpanded}
            onToggleExpand={() => setDrawerExpanded((v) => !v)}
            activeTab={activeTab}
            onChangeTab={setActiveTab}
            activePersona={activePersona}
            tenantShadowMode={tenantShadowMode}
            llmTelemetry={llmTelemetry}
            lastQueryResult={lastQueryResult}
            lastIngestResult={lastIngestResult}
            shadowDiff={shadowDiff}
            shadowSourceLabel={shadowSourceLabel}
            approvals={safeApprovalsResponse ? safeApprovalsResponse.approvals : null}
            approvalsLoading={approvalsLoading}
            hitlStatusFilter={hitlStatusFilter}
            onChangeHitlStatusFilter={handleChangeHitlStatusFilter}
            auditData={safeAuditData}
            auditLoading={auditLoading}
            auditEventTypeFilter={auditEventTypeFilter}
            auditVerdictFilter={auditVerdictFilter}
            onChangeAuditEventTypeFilter={handleChangeAuditEventTypeFilter}
            onChangeAuditVerdictFilter={handleChangeAuditVerdictFilter}
            onQueryCompleted={handleQueryCompleted}
            onIngestCompleted={handleIngestCompleted}
            onRollbackCompleted={handleRollbackCompleted}
            onShadowModeChanged={handleShadowModeChanged}
            onRefreshHitl={() => void refreshHitl(personaId, hitlStatusFilter)}
            onHitlResumed={handleHitlResumed}
            onInspectDiff={(diff, label) => {
              setShadowDiff(diff);
              setShadowSourceLabel(label);
              setActiveTab("shadow");
            }}
            onRefreshAudit={() =>
              void refreshAudit(personaId, auditEventTypeFilter, auditVerdictFilter)
            }
          />
        </div>
      </main>
    </div>
  );
}
