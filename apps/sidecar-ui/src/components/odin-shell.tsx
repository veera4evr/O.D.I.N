"use client";

import { useCallback, useEffect, useState } from "react";
import { PHASE1_PERSONAS, resolvePersonaPreset } from "@/lib/personas";
import type {
  AgentQueryResponse,
  AuditLogsResponse,
  HitlApprovalRow,
  HitlApprovalsResponse,
  HitlResumeResponse,
  PersonaId,
  RollbackResponse,
  ServicesHealthResponse,
  WorkspaceSnapshot,
} from "@/lib/types";
import { HostErpWorkspace } from "./host-erp-workspace";
import { PersonaAuthBar } from "./persona-auth-bar";
import { SidecarDrawer, type SidecarTab } from "./sidecar-drawer";

export function OdinShell() {
  const [personaId, setPersonaId] = useState<PersonaId>("tier_1_north");
  const activePersona = resolvePersonaPreset(personaId) ?? PHASE1_PERSONAS[0]!;

  const [inspectBranch, setInspectBranch] = useState<string>(activePersona.defaultInspectBranch);
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [drawerExpanded, setDrawerExpanded] = useState(false);
  const [activeTab, setActiveTab] = useState<SidecarTab>("copilot");

  const [health, setHealth] = useState<ServicesHealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);

  const [workspace, setWorkspace] = useState<WorkspaceSnapshot | null>(null);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);

  const [lastQueryResult, setLastQueryResult] = useState<AgentQueryResponse | null>(null);
  const [shadowDiff, setShadowDiff] = useState<Record<string, unknown> | null>(null);
  const [shadowSourceLabel, setShadowSourceLabel] = useState<string | null>(null);

  const [approvals, setApprovals] = useState<HitlApprovalRow[]>([]);
  const [approvalsLoading, setApprovalsLoading] = useState(false);
  const [hitlStatusFilter, setHitlStatusFilter] = useState("PENDING_HITL");

  const [auditData, setAuditData] = useState<AuditLogsResponse | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditEventTypeFilter, setAuditEventTypeFilter] = useState("");
  const [auditVerdictFilter, setAuditVerdictFilter] = useState("");

  const fetchHealth = useCallback(async () => {
    setHealthLoading(true);
    try {
      const res = await fetch("/api/odin/health", { cache: "no-store" });
      const json = (await res.json()) as ServicesHealthResponse;
      setHealth(json);
    } catch {
      setHealth(null);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const fetchWorkspace = useCallback(async (targetPersonaId: PersonaId, branchId: string) => {
    setWorkspaceLoading(true);
    try {
      const res = await fetch("/api/odin/workspace", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          persona_id: targetPersonaId,
          inspect_branch_id: branchId,
        }),
      });
      const json = (await res.json()) as WorkspaceSnapshot;
      setWorkspace(json);
    } finally {
      setWorkspaceLoading(false);
    }
  }, []);

  const fetchHitlApprovals = useCallback(
    async (targetPersonaId: PersonaId, statusFilter: string) => {
      setApprovalsLoading(true);
      try {
        const qs = new URLSearchParams({ limit: "50" });
        if (statusFilter && statusFilter !== "ALL") {
          qs.set("status", statusFilter);
        }
        const res = await fetch(`/api/odin/hitl/approvals?${qs.toString()}`, {
          method: "GET",
          cache: "no-store",
          headers: { "x-odin-persona-id": targetPersonaId },
        });
        if (res.ok) {
          const json = (await res.json()) as HitlApprovalsResponse;
          setApprovals(json.approvals ?? []);
        } else {
          setApprovals([]);
        }
      } finally {
        setApprovalsLoading(false);
      }
    },
    [],
  );

  const fetchAuditLogs = useCallback(
    async (targetPersonaId: PersonaId, eventType: string, verdict: string) => {
      setAuditLoading(true);
      try {
        const qs = new URLSearchParams({ limit: "60" });
        if (eventType) qs.set("event_type", eventType);
        if (verdict) qs.set("verdict", verdict);
        const res = await fetch(`/api/odin/audit/logs?${qs.toString()}`, {
          method: "GET",
          cache: "no-store",
          headers: { "x-odin-persona-id": targetPersonaId },
        });
        if (res.ok) {
          const json = (await res.json()) as AuditLogsResponse;
          setAuditData(json);
        } else {
          setAuditData(null);
        }
      } finally {
        setAuditLoading(false);
      }
    },
    [],
  );

  const syncAll = useCallback(
    (targetPersonaId: PersonaId, branchId: string) => {
      void fetchHealth();
      void fetchWorkspace(targetPersonaId, branchId);
      void fetchHitlApprovals(targetPersonaId, hitlStatusFilter);
      void fetchAuditLogs(targetPersonaId, auditEventTypeFilter, auditVerdictFilter);
    },
    [
      fetchHealth,
      fetchWorkspace,
      fetchHitlApprovals,
      fetchAuditLogs,
      hitlStatusFilter,
      auditEventTypeFilter,
      auditVerdictFilter,
    ],
  );

  useEffect(() => {
    let cancelled = false;
    async function hydrateWorkspace() {
      try {
        const [healthRes, wsRes] = await Promise.all([
          fetch("/api/odin/health", { cache: "no-store" }),
          fetch("/api/odin/workspace", {
            method: "POST",
            cache: "no-store",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              persona_id: personaId,
              inspect_branch_id: inspectBranch,
            }),
          }),
        ]);
        if (cancelled) return;
        const healthJson = (await healthRes.json().catch(() => null)) as ServicesHealthResponse | null;
        if (!cancelled) setHealth(healthJson);
        const wsJson = (await wsRes.json().catch(() => null)) as WorkspaceSnapshot | null;
        if (!cancelled) setWorkspace(wsJson);
      } catch {
        // Retain current state on transient disconnect
      }
    }
    void hydrateWorkspace();
    return () => {
      cancelled = true;
    };
  }, [personaId, inspectBranch]);

  useEffect(() => {
    let cancelled = false;
    async function hydrateHitl() {
      try {
        const qs = new URLSearchParams({ limit: "50" });
        if (hitlStatusFilter && hitlStatusFilter !== "ALL") {
          qs.set("status", hitlStatusFilter);
        }
        const res = await fetch(`/api/odin/hitl/approvals?${qs.toString()}`, {
          method: "GET",
          cache: "no-store",
          headers: { "x-odin-persona-id": personaId },
        });
        if (cancelled) return;
        if (res.ok) {
          const json = (await res.json()) as HitlApprovalsResponse;
          if (!cancelled) setApprovals(json.approvals ?? []);
        } else if (!cancelled) {
          setApprovals([]);
        }
      } catch {
        if (!cancelled) setApprovals([]);
      }
    }
    void hydrateHitl();
    return () => {
      cancelled = true;
    };
  }, [personaId, hitlStatusFilter]);

  useEffect(() => {
    let cancelled = false;
    async function hydrateAudit() {
      try {
        const qs = new URLSearchParams({ limit: "60" });
        if (auditEventTypeFilter) qs.set("event_type", auditEventTypeFilter);
        if (auditVerdictFilter) qs.set("verdict", auditVerdictFilter);
        const res = await fetch(`/api/odin/audit/logs?${qs.toString()}`, {
          method: "GET",
          cache: "no-store",
          headers: { "x-odin-persona-id": personaId },
        });
        if (cancelled) return;
        if (res.ok) {
          const json = (await res.json()) as AuditLogsResponse;
          if (!cancelled) setAuditData(json);
        } else if (!cancelled) {
          setAuditData(null);
        }
      } catch {
        if (!cancelled) setAuditData(null);
      }
    }
    void hydrateAudit();
    return () => {
      cancelled = true;
    };
  }, [personaId, auditEventTypeFilter, auditVerdictFilter]);

  const handleSelectPersona = (nextId: PersonaId) => {
    const nextPreset = resolvePersonaPreset(nextId) ?? PHASE1_PERSONAS[0]!;
    setPersonaId(nextId);
    setInspectBranch(nextPreset.defaultInspectBranch);
    setLastQueryResult(null);
    setShadowDiff(null);
    setShadowSourceLabel(null);
  };

  const handleQueryCompleted = (res: AgentQueryResponse) => {
    setLastQueryResult(res);
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`Copilot (${res.status})`);
    }
    void fetchWorkspace(personaId, inspectBranch);
    void fetchHitlApprovals(personaId, hitlStatusFilter);
    void fetchAuditLogs(personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleRollbackCompleted = (res: RollbackResponse) => {
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`Rollback (${res.status})`);
    }
    void fetchWorkspace(personaId, inspectBranch);
    void fetchAuditLogs(personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleHitlResumed = (res: HitlResumeResponse) => {
    if (res.shadow_diff) {
      setShadowDiff(res.shadow_diff);
      setShadowSourceLabel(`HITL Resume (${res.status})`);
    }
    void fetchWorkspace(personaId, inspectBranch);
    void fetchHitlApprovals(personaId, hitlStatusFilter);
    void fetchAuditLogs(personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const handleShadowModeChanged = () => {
    void fetchWorkspace(personaId, inspectBranch);
    void fetchAuditLogs(personaId, auditEventTypeFilter, auditVerdictFilter);
  };

  const tenantShadowMode = workspace?.tenant_shadow_mode ?? true;

  return (
    <div className="min-h-screen text-slate-100">
      <PersonaAuthBar
        activePersona={activePersona}
        onSelectPersona={handleSelectPersona}
        tenantShadowMode={workspace ? workspace.tenant_shadow_mode : null}
        health={health}
        healthLoading={healthLoading}
        onRefreshAll={() => syncAll(personaId, inspectBranch)}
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
              onChangeInspectBranch={setInspectBranch}
              workspace={workspace}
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
            lastQueryResult={lastQueryResult}
            shadowDiff={shadowDiff}
            shadowSourceLabel={shadowSourceLabel}
            approvals={approvals}
            approvalsLoading={approvalsLoading}
            hitlStatusFilter={hitlStatusFilter}
            onChangeHitlStatusFilter={setHitlStatusFilter}
            auditData={auditData}
            auditLoading={auditLoading}
            auditEventTypeFilter={auditEventTypeFilter}
            auditVerdictFilter={auditVerdictFilter}
            onChangeAuditEventTypeFilter={setAuditEventTypeFilter}
            onChangeAuditVerdictFilter={setAuditVerdictFilter}
            onQueryCompleted={handleQueryCompleted}
            onRollbackCompleted={handleRollbackCompleted}
            onShadowModeChanged={handleShadowModeChanged}
            onRefreshHitl={() => void fetchHitlApprovals(personaId, hitlStatusFilter)}
            onHitlResumed={handleHitlResumed}
            onInspectDiff={(diff, label) => {
              setShadowDiff(diff);
              setShadowSourceLabel(label);
              setActiveTab("shadow");
            }}
            onRefreshAudit={() =>
              void fetchAuditLogs(personaId, auditEventTypeFilter, auditVerdictFilter)
            }
          />
        </div>
      </main>
    </div>
  );
}
