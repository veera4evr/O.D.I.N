"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  PHASE1_PERSONAS,
  buildPersonaPresetFromSession,
  resolvePersonaPreset,
} from "@/lib/personas";
import {
  type ChannelFetchTicket,
  ScopedFetchManager,
  selectSafePayload,
} from "@/lib/state-guard";
import type {
  AgentQueryResponse,
  AuditLogsResponse,
  AuthSessionResponse,
  AuthSessionUser,
  DocumentsIngestResponse,
  HitlApprovalsResponse,
  HitlResumeResponse,
  LlmTelemetry,
  OrgChartResolution,
  PersonaId,
  RollbackResponse,
  ServicesHealthResponse,
  WorkspaceSnapshot,
} from "@/lib/types";
import { HostErpWorkspace } from "./host-erp-workspace";
import { PersonaAuthBar } from "./persona-auth-bar";
import { SidecarDrawer, type SidecarTab } from "./sidecar-drawer";
import { SignInModal } from "./sign-in-modal";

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

async function fetchAuthSession(signal: AbortSignal): Promise<AuthSessionResponse | null> {
  try {
    const res = await fetch("/api/odin/auth/session", { cache: "no-store", signal });
    return (await res.json().catch(() => null)) as AuthSessionResponse | null;
  } catch {
    return null;
  }
}

async function fetchWorkspacePayload(
  targetPersonaId: PersonaId,
  branchId: string,
  authMode: "oidc_session" | "dev_harness",
  signal: AbortSignal,
): Promise<{ status: number; data: WorkspaceSnapshot | null }> {
  try {
    const res = await fetch("/api/odin/workspace", {
      method: "POST",
      cache: "no-store",
      signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...(authMode === "dev_harness" ? { persona_id: targetPersonaId } : {}),
        inspect_branch_id: branchId,
      }),
    });
    if (res.status === 401) {
      return { status: 401, data: null };
    }
    return {
      status: res.status,
      data: (await res.json().catch(() => null)) as WorkspaceSnapshot | null,
    };
  } catch {
    return { status: 0, data: null };
  }
}

async function fetchHitlPayload(
  targetPersonaId: PersonaId,
  statusFilter: string,
  authMode: "oidc_session" | "dev_harness",
  signal: AbortSignal,
): Promise<{ status: number; data: HitlApprovalsResponse | null }> {
  try {
    const qs = new URLSearchParams({ limit: "50" });
    if (statusFilter && statusFilter !== "ALL") {
      qs.set("status", statusFilter);
    }
    const headers: Record<string, string> = {};
    if (authMode === "dev_harness") {
      headers["x-odin-persona-id"] = targetPersonaId;
    }
    const res = await fetch(`/api/odin/hitl/approvals?${qs.toString()}`, {
      method: "GET",
      cache: "no-store",
      signal,
      headers,
    });
    if (res.status === 401) return { status: 401, data: null };
    if (!res.ok) return { status: res.status, data: null };
    return {
      status: res.status,
      data: (await res.json().catch(() => null)) as HitlApprovalsResponse | null,
    };
  } catch {
    return { status: 0, data: null };
  }
}

async function fetchAuditPayload(
  targetPersonaId: PersonaId,
  eventType: string,
  verdict: string,
  authMode: "oidc_session" | "dev_harness",
  signal: AbortSignal,
): Promise<{ status: number; data: AuditLogsResponse | null }> {
  try {
    const qs = new URLSearchParams({ limit: "60" });
    if (eventType) qs.set("event_type", eventType);
    if (verdict) qs.set("verdict", verdict);
    const headers: Record<string, string> = {};
    if (authMode === "dev_harness") {
      headers["x-odin-persona-id"] = targetPersonaId;
    }
    const res = await fetch(`/api/odin/audit/logs?${qs.toString()}`, {
      method: "GET",
      cache: "no-store",
      signal,
      headers,
    });
    if (res.status === 401) return { status: 401, data: null };
    if (!res.ok) return { status: res.status, data: null };
    return {
      status: res.status,
      data: (await res.json().catch(() => null)) as AuditLogsResponse | null,
    };
  } catch {
    return { status: 0, data: null };
  }
}

export function OdinShell() {
  const initialPersona = PHASE1_PERSONAS[0]!;
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [authMode, setAuthMode] = useState<"oidc_session" | "dev_harness">("oidc_session");
  const [devHarnessEnabled, setDevHarnessEnabled] = useState(false);
  const [showSignInModal, setShowSignInModal] = useState(false);
  const [authUser, setAuthUser] = useState<AuthSessionUser | null>(null);
  const [orgChart, setOrgChart] = useState<OrgChartResolution | null>(null);

  const [personaId, setPersonaId] = useState<PersonaId>(initialPersona.id);
  const activePersona = authUser
    ? buildPersonaPresetFromSession(authUser, orgChart)
    : (resolvePersonaPreset(personaId) ?? initialPersona);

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
  const [workspaceLoading, setWorkspaceLoading] = useState(false);

  const [lastQueryResult, setLastQueryResult] = useState<AgentQueryResponse | null>(null);
  const [lastIngestResult, setLastIngestResult] = useState<DocumentsIngestResponse | null>(null);
  const [shadowDiff, setShadowDiff] = useState<Record<string, unknown> | null>(null);
  const [shadowSourceLabel, setShadowSourceLabel] = useState<string | null>(null);

  const [approvalsResponse, setApprovalsResponse] = useState<HitlApprovalsResponse | null>(null);
  const [approvalsLoading, setApprovalsLoading] = useState(false);
  const [hitlStatusFilter, setHitlStatusFilter] = useState("PENDING_HITL");

  const [auditData, setAuditData] = useState<AuditLogsResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditEventTypeFilter, setAuditEventTypeFilter] = useState("");
  const [auditVerdictFilter, setAuditVerdictFilter] = useState("");

  const clearAllScopedClientState = useCallback(() => {
    fetchManager.beginScopeReset(["health", "workspace", "hitl", "audit"]);
    setWorkspace(null);
    setWorkspaceLoading(false);
    setApprovalsResponse(null);
    setApprovalsLoading(false);
    setAuditData(null);
    setAuditLoading(false);
    setLastQueryResult(null);
    setLastIngestResult(null);
    setShadowDiff(null);
    setShadowSourceLabel(null);
  }, [fetchManager]);

  const handleSessionExpired = useCallback(() => {
    clearAllScopedClientState();
    setAuthenticated(false);
    setAuthUser(null);
    setOrgChart(null);
    setShowSignInModal(true);
  }, [clearAllScopedClientState]);

  useEffect(() => {
    latestIdentityRef.current = {
      personaId: activePersona.id,
      tenantId: activePersona.principal.tenant_id,
      inspectBranch,
    };
  }, [activePersona.id, activePersona.principal.tenant_id, inspectBranch]);

  useEffect(() => {
    return () => {
      fetchManager.abortAll();
    };
  }, [fetchManager]);

  // Initial OIDC Session + Health bootstrap
  useEffect(() => {
    const controller = new AbortController();
    async function initAuthAndHealth() {
      const [sessionRes, healthRes] = await Promise.all([
        fetchAuthSession(controller.signal),
        fetchHealthPayload(controller.signal),
      ]);
      if (controller.signal.aborted) return;

      setHealth(healthRes);
      setHealthLoading(false);

      const harnessAllowed = Boolean(sessionRes?.dev_harness_enabled);
      setDevHarnessEnabled(harnessAllowed);

      if (sessionRes?.authenticated && sessionRes.user) {
        setAuthUser(sessionRes.user);
        setOrgChart(sessionRes.org_chart ?? null);
        setAuthMode("oidc_session");
        setAuthenticated(true);
        setShowSignInModal(false);
        setPersonaId(sessionRes.user.sub);
        setInspectBranch(sessionRes.user.branch_id);
        latestIdentityRef.current = {
          personaId: sessionRes.user.sub,
          tenantId: sessionRes.user.tenant_id,
          inspectBranch: sessionRes.user.branch_id,
        };
      } else {
        setAuthenticated(false);
        setShowSignInModal(true);
      }
      setAuthChecked(true);
    }
    void initAuthAndHealth();
    return () => {
      controller.abort();
    };
  }, []);

  useEffect(() => {
    if (!authChecked || !authenticated) return;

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
      setWorkspaceLoading(true);
      const { status, data: json } = await fetchWorkspacePayload(
        activePersona.id,
        inspectBranch,
        authMode,
        wsTicket.signal,
      );
      if (status === 401 && !wsTicket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
        if (json?.org_chart) {
          setOrgChart(json.org_chart);
        }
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
  }, [
    authChecked,
    authenticated,
    authMode,
    fetchManager,
    activePersona.id,
    inspectBranch,
    handleSessionExpired,
  ]);

  useEffect(() => {
    if (!authChecked || !authenticated) return;

    const ticket = fetchManager.startChannelFetch("hitl");

    async function hydrateHitl() {
      setApprovalsLoading(true);
      const { status, data: json } = await fetchHitlPayload(
        activePersona.id,
        hitlStatusFilter,
        authMode,
        ticket.signal,
      );
      if (status === 401 && !ticket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
  }, [
    authChecked,
    authenticated,
    authMode,
    fetchManager,
    activePersona.id,
    hitlStatusFilter,
    handleSessionExpired,
  ]);

  useEffect(() => {
    if (!authChecked || !authenticated) return;

    const ticket = fetchManager.startChannelFetch("audit");

    async function hydrateAudit() {
      setAuditLoading(true);
      const { status, data: json } = await fetchAuditPayload(
        activePersona.id,
        auditEventTypeFilter,
        auditVerdictFilter,
        authMode,
        ticket.signal,
      );
      if (status === 401 && !ticket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
  }, [
    authChecked,
    authenticated,
    authMode,
    fetchManager,
    activePersona.id,
    auditEventTypeFilter,
    auditVerdictFilter,
    handleSessionExpired,
  ]);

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
      if (!authenticated) return;
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("workspace");
      setWorkspaceLoading(true);
      const { status, data: json } = await fetchWorkspacePayload(
        targetPersonaId,
        branchId,
        authMode,
        ticket.signal,
      );
      if (status === 401 && !ticket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
        if (json?.org_chart) setOrgChart(json.org_chart);
      } else if (!ticket.signal.aborted && fetchManager.getLatestSeq("workspace") === ticket.seq) {
        setWorkspace(null);
      }
      if (fetchManager.getLatestSeq("workspace") === ticket.seq) {
        setWorkspaceLoading(false);
      }
    },
    [authenticated, authMode, fetchManager, handleSessionExpired],
  );

  const refreshHitl = useCallback(
    async (targetPersonaId: PersonaId, statusFilter: string) => {
      if (!authenticated) return;
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("hitl");
      setApprovalsLoading(true);
      const { status, data: json } = await fetchHitlPayload(
        targetPersonaId,
        statusFilter,
        authMode,
        ticket.signal,
      );
      if (status === 401 && !ticket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
    [authenticated, authMode, fetchManager, handleSessionExpired],
  );

  const refreshAudit = useCallback(
    async (targetPersonaId: PersonaId, eventType: string, verdict: string) => {
      if (!authenticated) return;
      const ticket: ChannelFetchTicket = fetchManager.startChannelFetch("audit");
      setAuditLoading(true);
      const { status, data: json } = await fetchAuditPayload(
        targetPersonaId,
        eventType,
        verdict,
        authMode,
        ticket.signal,
      );
      if (status === 401 && !ticket.signal.aborted) {
        handleSessionExpired();
        return;
      }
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
    [authenticated, authMode, fetchManager, handleSessionExpired],
  );

  const syncAll = useCallback(() => {
    const current = latestIdentityRef.current;
    void refreshHealth();
    if (!authenticated) return;
    void refreshWorkspace(current.personaId, current.inspectBranch);
    void refreshHitl(current.personaId, hitlStatusFilter);
    void refreshAudit(current.personaId, auditEventTypeFilter, auditVerdictFilter);
  }, [
    authenticated,
    refreshHealth,
    refreshWorkspace,
    refreshHitl,
    refreshAudit,
    hitlStatusFilter,
    auditEventTypeFilter,
    auditVerdictFilter,
  ]);

  const handleAuthenticated = (session: AuthSessionResponse) => {
    if (!session.user) return;
    clearAllScopedClientState();
    setAuthUser(session.user);
    setOrgChart(session.org_chart ?? null);
    setAuthMode("oidc_session");
    setAuthenticated(true);
    setShowSignInModal(false);
    setPersonaId(session.user.sub);
    setInspectBranch(session.user.branch_id);
    setWorkspaceLoading(true);
    setApprovalsLoading(true);
    setAuditLoading(true);
    latestIdentityRef.current = {
      personaId: session.user.sub,
      tenantId: session.user.tenant_id,
      inspectBranch: session.user.branch_id,
    };
  };

  const handleLogout = async () => {
    clearAllScopedClientState();
    try {
      await fetch("/api/odin/auth/logout", { method: "POST", cache: "no-store" });
    } catch {
      // Clear client state even if offline
    }
    setAuthenticated(false);
    setAuthUser(null);
    setOrgChart(null);
    setShowSignInModal(true);
  };

  const handleUseDevHarness = () => {
    if (!devHarnessEnabled) return;
    clearAllScopedClientState();
    const first = PHASE1_PERSONAS[0]!;
    setAuthUser(null);
    setOrgChart(null);
    setAuthMode("dev_harness");
    setAuthenticated(true);
    setShowSignInModal(false);
    setPersonaId(first.id);
    setInspectBranch(first.defaultInspectBranch);
    setWorkspaceLoading(true);
    setApprovalsLoading(true);
    setAuditLoading(true);
    latestIdentityRef.current = {
      personaId: first.id,
      tenantId: first.principal.tenant_id,
      inspectBranch: first.defaultInspectBranch,
    };
  };

  const handleSelectPersona = (nextId: PersonaId) => {
    if (!devHarnessEnabled) return;
    const nextPreset = resolvePersonaPreset(nextId) ?? PHASE1_PERSONAS[0]!;

    clearAllScopedClientState();
    latestIdentityRef.current = {
      personaId: nextId,
      tenantId: nextPreset.principal.tenant_id,
      inspectBranch: nextPreset.defaultInspectBranch,
    };

    setPersonaId(nextId);
    setInspectBranch(nextPreset.defaultInspectBranch);
    setWorkspaceLoading(true);
    setApprovalsLoading(true);
    setAuditLoading(true);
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

  // Render-time Principal Binding verification (never renders prior tenant/principal payload)
  const safeWorkspace = authenticated ? selectSafePayload(workspace, activePersona, inspectBranch) : null;
  const safeApprovalsResponse = authenticated ? selectSafePayload(approvalsResponse, activePersona) : null;
  const safeAuditData = authenticated ? selectSafePayload(auditData, activePersona) : null;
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

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-200">
        <div className="odin-glass rounded-2xl px-6 py-4 font-mono text-xs">
          Verifying O.D.I.N. OIDC Session Boundary...
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen text-slate-100">
      {(!authenticated || showSignInModal) && (
        <SignInModal
          devHarnessEnabled={devHarnessEnabled}
          onAuthenticated={handleAuthenticated}
          onUseDevHarness={devHarnessEnabled ? handleUseDevHarness : undefined}
        />
      )}

      {authenticated && (
        <>
          <PersonaAuthBar
            activePersona={activePersona}
            authMode={authMode}
            devHarnessEnabled={devHarnessEnabled}
            authUser={authUser}
            orgChart={orgChart}
            onSelectPersona={handleSelectPersona}
            onLogout={() => void handleLogout()}
            onOpenSignIn={() => setShowSignInModal(true)}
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
                  orgChart={orgChart}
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
                onRefreshHitl={() => void refreshHitl(activePersona.id, hitlStatusFilter)}
                onHitlResumed={handleHitlResumed}
                onInspectDiff={(diff, label) => {
                  setShadowDiff(diff);
                  setShadowSourceLabel(label);
                  setActiveTab("shadow");
                }}
                onRefreshAudit={() =>
                  void refreshAudit(activePersona.id, auditEventTypeFilter, auditVerdictFilter)
                }
              />
            </div>
          </main>
        </>
      )}
    </div>
  );
}
