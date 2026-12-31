"use client";

import { Bot, Clock, Eye, FileUp, Maximize2, Minimize2, ShieldCheck } from "lucide-react";
import type {
  AgentQueryResponse,
  AuditLogsResponse,
  DocumentsIngestResponse,
  HitlApprovalRow,
  HitlResumeResponse,
  LlmTelemetry,
  PersonaId,
  PersonaPreset,
  RollbackResponse,
} from "@/lib/types";
import { AuditInspectorPanel } from "./audit-inspector-panel";
import { CopilotPanel } from "./copilot-panel";
import { DocumentsIngestPanel } from "./documents-ingest-panel";
import { HitlQueuePanel } from "./hitl-queue-panel";
import { ShadowDiffPanel } from "./shadow-diff-panel";

export type SidecarTab = "copilot" | "documents" | "shadow" | "hitl" | "audit";

interface SidecarDrawerProps {
  readonly open: boolean;
  readonly expanded: boolean;
  readonly onToggleExpand: () => void;
  readonly activeTab: SidecarTab;
  readonly onChangeTab: (tab: SidecarTab) => void;
  readonly activePersona: PersonaPreset;
  readonly tenantShadowMode: boolean | null;
  readonly llmTelemetry: LlmTelemetry | null;
  readonly lastQueryResult: AgentQueryResponse | null;
  readonly lastIngestResult: DocumentsIngestResponse | null;
  readonly shadowDiff: Record<string, unknown> | null;
  readonly shadowSourceLabel: string | null;
  readonly approvals: HitlApprovalRow[] | null;
  readonly approvalsLoading: boolean;
  readonly hitlStatusFilter: string;
  readonly onChangeHitlStatusFilter: (status: string) => void;
  readonly auditData: AuditLogsResponse | null;
  readonly auditLoading: boolean;
  readonly auditEventTypeFilter: string;
  readonly auditVerdictFilter: string;
  readonly onChangeAuditEventTypeFilter: (val: string) => void;
  readonly onChangeAuditVerdictFilter: (val: string) => void;
  readonly onQueryCompleted: (res: AgentQueryResponse, sourcePersonaId: PersonaId) => void;
  readonly onIngestCompleted: (res: DocumentsIngestResponse, sourcePersonaId: PersonaId) => void;
  readonly onRollbackCompleted: (res: RollbackResponse, sourcePersonaId: PersonaId) => void;
  readonly onShadowModeChanged: (sourcePersonaId: PersonaId) => void;
  readonly onRefreshHitl: () => void;
  readonly onHitlResumed: (res: HitlResumeResponse, sourcePersonaId: PersonaId) => void;
  readonly onInspectDiff: (diff: Record<string, unknown>, label: string) => void;
  readonly onRefreshAudit: () => void;
}

export function SidecarDrawer(props: SidecarDrawerProps) {
  if (!props.open) {
    return null;
  }

  const pendingCount = (props.approvals ?? []).filter((a) => a.status === "PENDING_HITL").length;

  const tabs: ReadonlyArray<{
    readonly id: SidecarTab;
    readonly label: string;
    readonly icon: typeof Bot;
    readonly badge?: string;
  }> = [
    { id: "copilot", label: "Copilot", icon: Bot },
    { id: "documents", label: "Docs", icon: FileUp },
    {
      id: "shadow",
      label: "Shadow",
      icon: Eye,
      ...(props.shadowDiff ? { badge: "DIFF" } : {}),
    },
    {
      id: "hitl",
      label: "HITL",
      icon: Clock,
      ...(pendingCount > 0 ? { badge: String(pendingCount) } : {}),
    },
    { id: "audit", label: "Audit", icon: ShieldCheck },
  ];

  const llmBadgeLabel = (() => {
    const provider = props.llmTelemetry?.llm_provider?.toLowerCase();
    if (provider === "gemini") return "GEMINI LIVE";
    if (provider === "local_openai") return "LOCAL OLLAMA";
    return "DETERMINISTIC";
  })();

  const llmBadgeTone =
    props.llmTelemetry?.llm_provider === "gemini"
      ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-200"
      : props.llmTelemetry?.llm_provider === "local_openai"
        ? "border-violet-400/40 bg-violet-500/15 text-violet-200"
        : "border-cyan-400/35 bg-cyan-500/15 text-cyan-200";

  return (
    <aside
      aria-label="O.D.I.N. Attachable Sidecar Overlay"
      className={`odin-glass odin-sidecar-seam flex flex-col rounded-2xl transition-all ${
        props.expanded
          ? "lg:col-span-7 xl:col-span-7"
          : "lg:col-span-5 xl:col-span-5"
      }`}
    >
      {/* Sidecar Overlay Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 px-4 py-3">
        <div className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-cyan-400 shadow-[0_0_12px_rgba(34,211,238,0.95)]" />
          <div>
            <div className="text-xs font-bold tracking-wider text-white uppercase">
              O.D.I.N. Sidecar Overlay
            </div>
            <div className="font-mono text-[10px] text-cyan-200/80">
              Attached · {props.activePersona.tierBadge}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span
            data-testid="llm-provider-pill"
            title={
              props.llmTelemetry
                ? `Planner: ${props.llmTelemetry.planner_model} | Verifier: ${props.llmTelemetry.verifier_model} | Embeddings: ${props.llmTelemetry.embedding_provider} (${props.llmTelemetry.embedding_model})`
                : "Checking agent-core telemetry"
            }
            className={`rounded-full border px-2 py-0.5 font-mono text-[9px] font-semibold tracking-wide ${llmBadgeTone}`}
          >
            {llmBadgeLabel}
            {props.llmTelemetry?.planner_model ? ` · ${props.llmTelemetry.planner_model}` : ""}
          </span>

          <button
            type="button"
            onClick={props.onToggleExpand}
            title={props.expanded ? "Standard drawer width" : "Expand drawer width"}
            className="rounded-lg border border-white/10 bg-white/5 p-1.5 text-slate-300 transition hover:border-cyan-400/40 hover:text-white"
          >
            {props.expanded ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>

      {/* Bento Tab Strip */}
      <div className="grid grid-cols-5 gap-1 border-b border-white/10 bg-slate-950/45 p-1.5">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = props.activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => props.onChangeTab(tab.id)}
              data-testid={`tab-${tab.id}`}
              className={`flex items-center justify-center gap-1.5 rounded-xl px-2 py-2 text-[11px] font-semibold transition ${
                active
                  ? "border border-cyan-400/45 bg-cyan-500/20 text-white shadow-[0_0_18px_-8px_rgba(34,211,238,0.8)]"
                  : "border border-transparent text-slate-400 hover:bg-white/5 hover:text-slate-200"
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">{tab.label}</span>
              {tab.badge && (
                <span className="rounded-full bg-violet-500/30 px-1.5 py-0.2 font-mono text-[9px] text-violet-100">
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Active Sidecar Module Body */}
      <div className="max-h-[calc(100vh-220px)] overflow-y-auto p-4">
        {props.activeTab === "copilot" && (
          <CopilotPanel
            key={props.activePersona.id}
            activePersona={props.activePersona}
            tenantShadowMode={props.tenantShadowMode}
            lastQueryResult={props.lastQueryResult}
            onQueryCompleted={props.onQueryCompleted}
            onRollbackCompleted={props.onRollbackCompleted}
            onOpenShadowTab={() => props.onChangeTab("shadow")}
            onOpenHitlTab={() => props.onChangeTab("hitl")}
          />
        )}

        {props.activeTab === "documents" && (
          <DocumentsIngestPanel
            key={props.activePersona.id}
            activePersona={props.activePersona}
            tenantShadowMode={props.tenantShadowMode}
            lastIngestResult={props.lastIngestResult}
            onIngestCompleted={props.onIngestCompleted}
            onInspectDiff={props.onInspectDiff}
          />
        )}

        {props.activeTab === "shadow" && (
          <ShadowDiffPanel
            key={props.activePersona.id}
            activePersona={props.activePersona}
            tenantShadowMode={props.tenantShadowMode}
            shadowDiff={props.shadowDiff}
            shadowSourceLabel={props.shadowSourceLabel}
            onShadowModeChanged={props.onShadowModeChanged}
          />
        )}

        {props.activeTab === "hitl" && (
          <HitlQueuePanel
            key={props.activePersona.id}
            activePersona={props.activePersona}
            tenantShadowMode={props.tenantShadowMode}
            approvals={props.approvals}
            loading={props.approvalsLoading}
            statusFilter={props.hitlStatusFilter}
            onChangeStatusFilter={props.onChangeHitlStatusFilter}
            onRefresh={props.onRefreshHitl}
            onInspectDiff={props.onInspectDiff}
            onHitlResumed={props.onHitlResumed}
          />
        )}

        {props.activeTab === "audit" && (
          <AuditInspectorPanel
            key={props.activePersona.id}
            activePersona={props.activePersona}
            auditData={props.auditData}
            loading={props.auditLoading}
            eventTypeFilter={props.auditEventTypeFilter}
            verdictFilter={props.auditVerdictFilter}
            onChangeEventTypeFilter={props.onChangeAuditEventTypeFilter}
            onChangeVerdictFilter={props.onChangeAuditVerdictFilter}
            onRefresh={props.onRefreshAudit}
          />
        )}
      </div>
    </aside>
  );
}
