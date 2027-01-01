"use client";

import {
  Activity,
  Building2,
  Eye,
  LogIn,
  LogOut,
  PanelRightClose,
  PanelRightOpen,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import { PHASE1_PERSONAS } from "@/lib/personas";
import type {
  AuthSessionUser,
  OrgChartResolution,
  PersonaId,
  PersonaPreset,
  ServicesHealthResponse,
} from "@/lib/types";

interface PersonaAuthBarProps {
  readonly activePersona: PersonaPreset;
  readonly authMode: "oidc_session" | "dev_harness";
  readonly devHarnessEnabled: boolean;
  readonly authUser: AuthSessionUser | null;
  readonly orgChart: OrgChartResolution | null;
  readonly onSelectPersona?: (id: PersonaId) => void;
  readonly onLogout: () => void;
  readonly onOpenSignIn: () => void;
  readonly tenantShadowMode: boolean | null;
  readonly health: ServicesHealthResponse | null;
  readonly healthLoading: boolean;
  readonly onRefreshAll: () => void;
  readonly drawerOpen: boolean;
  readonly onToggleDrawer: () => void;
}

export function PersonaAuthBar({
  activePersona,
  authMode,
  devHarnessEnabled,
  authUser,
  orgChart,
  onSelectPersona,
  onLogout,
  onOpenSignIn,
  tenantShadowMode,
  health,
  healthLoading,
  onRefreshAll,
  drawerOpen,
  onToggleDrawer,
}: PersonaAuthBarProps) {
  const serviceList = health
    ? [
        { label: "PDP :4001", ok: health.services.policy_engine.ok },
        { label: "MCP :4002", ok: health.services.mcp_erp.ok },
        { label: "CORE :4003", ok: health.services.agent_core.ok },
      ]
    : [
        { label: "PDP :4001", ok: false },
        { label: "MCP :4002", ok: false },
        { label: "CORE :4003", ok: false },
      ];

  return (
    <header className="odin-glass sticky top-0 z-30 border-b border-white/10 px-4 py-3 sm:px-6">
      <div className="mx-auto flex max-w-[1680px] flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/40 bg-cyan-500/15 text-cyan-300 shadow-[0_0_24px_-6px_rgba(34,211,238,0.65)]">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-bold tracking-wide text-white">O.D.I.N.</span>
                  {authMode === "oidc_session" ? (
                    <span
                      data-testid="auth-mode-badge"
                      className="rounded-md border border-emerald-400/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-emerald-200 uppercase"
                    >
                      OIDC Ed25519 Session
                    </span>
                  ) : (
                    <span
                      data-testid="auth-mode-badge"
                      className="rounded-md border border-amber-400/35 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-amber-200 uppercase"
                    >
                      Dev Identity Harness (Opt-In)
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-slate-400">
                  Zero-Trust BFF Proxy · Ed25519 OBO + PostgreSQL FORCE RLS enforced strictly server-side
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Backend Health LEDs */}
            <div className="odin-glass-subtle flex items-center gap-2 rounded-xl px-2.5 py-1.5">
              <Activity className="h-3.5 w-3.5 text-slate-400" />
              {serviceList.map((svc) => (
                <span
                  key={svc.label}
                  className="inline-flex items-center gap-1.5 font-mono text-[10px] text-slate-300"
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      svc.ok
                        ? "bg-emerald-400 shadow-[0_0_10px_rgba(52,211,153,0.9)]"
                        : "bg-rose-500 shadow-[0_0_10px_rgba(244,63,94,0.85)]"
                    }`}
                  />
                  {svc.label}
                </span>
              ))}
            </div>

            {/* Tenant Shadow Mode Status Pill */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-xl border px-2.5 py-1.5 font-mono text-[11px] font-semibold ${
                tenantShadowMode === null
                  ? "border-white/15 bg-white/5 text-slate-300"
                  : tenantShadowMode === false
                    ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-200"
                    : "border-cyan-400/40 bg-cyan-500/15 text-cyan-200"
              }`}
            >
              {tenantShadowMode === null ? (
                <>
                  <Eye className="h-3.5 w-3.5 animate-pulse text-slate-400" />
                  <span>SYNCING SHADOW...</span>
                </>
              ) : tenantShadowMode === false ? (
                <>
                  <ShieldOff className="h-3.5 w-3.5 text-emerald-300" />
                  <span>LIVE COMMIT MODE</span>
                </>
              ) : (
                <>
                  <Eye className="h-3.5 w-3.5 text-cyan-300" />
                  <span>SHADOW LOCK ON</span>
                </>
              )}
            </div>

            <button
              type="button"
              onClick={onRefreshAll}
              disabled={healthLoading}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-400/40 hover:bg-cyan-500/10 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${healthLoading ? "animate-spin" : ""}`} />
              Sync
            </button>

            <button
              type="button"
              onClick={onToggleDrawer}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                drawerOpen
                  ? "border-cyan-400/50 bg-cyan-500/20 text-cyan-100 shadow-[0_0_24px_-8px_rgba(34,211,238,0.65)]"
                  : "border-emerald-400/45 bg-emerald-500/15 text-emerald-100 hover:bg-emerald-500/25"
              }`}
            >
              {drawerOpen ? (
                <>
                  <PanelRightClose className="h-4 w-4" />
                  Collapse O.D.I.N. Sidecar
                </>
              ) : (
                <>
                  <PanelRightOpen className="h-4 w-4" />
                  Attach O.D.I.N. Sidecar
                </>
              )}
            </button>

            {authMode === "oidc_session" ? (
              <button
                type="button"
                onClick={onLogout}
                data-testid="logout-btn"
                className="inline-flex items-center gap-1.5 rounded-xl border border-rose-400/35 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-100 transition hover:bg-rose-500/20"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            ) : (
              <button
                type="button"
                onClick={onOpenSignIn}
                data-testid="open-signin-btn"
                className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-400/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-100 transition hover:bg-emerald-500/25"
              >
                <LogIn className="h-3.5 w-3.5" />
                Sign In (OIDC)
              </button>
            )}
          </div>
        </div>

        {/* Dynamic Org-Chart Claim & Optional Dev Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] pt-2.5">
          {devHarnessEnabled && authMode === "dev_harness" && onSelectPersona ? (
            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Opt-In Dev Identity Switcher">
              {PHASE1_PERSONAS.map((preset) => {
                const isSelected = preset.id === activePersona.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => onSelectPersona(preset.id)}
                    data-testid={`persona-${preset.id}`}
                    className={`rounded-lg border px-2.5 py-1.5 text-left transition ${
                      isSelected
                        ? "border-cyan-400/60 bg-cyan-500/20 text-white shadow-[0_0_22px_-8px_rgba(34,211,238,0.75)]"
                        : "border-white/10 bg-white/[0.03] text-slate-300 hover:border-white/25 hover:bg-white/[0.07]"
                    }`}
                  >
                    <div className="flex items-center gap-1.5 text-xs font-semibold">
                      <span>{preset.shortLabel}</span>
                      {preset.principal.tenant_id === "tenant_canary_02" && (
                        <span className="rounded bg-amber-500/20 px-1 py-0.2 font-mono text-[9px] text-amber-200">
                          CANARY
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[10px] text-slate-400">{preset.principal.sub}</div>
                  </button>
                );
              })}
            </div>
          ) : (
            <div
              data-testid="org-chart-hierarchy-badge"
              className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-300"
            >
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.04] px-2.5 py-1 text-white">
                <Building2 className="h-3.5 w-3.5 text-cyan-300" />
                {orgChart?.tenant.display_name ?? activePersona.principal.tenant_id}
              </span>
              <span className="rounded-md border border-indigo-400/35 bg-indigo-500/15 px-2 py-1 text-[10px] font-semibold text-indigo-200 uppercase">
                Sector: {orgChart?.tenant.sector ?? activePersona.sector ?? "retail"}
              </span>
              <span className="text-slate-300">
                {authUser ? `${authUser.display_name} · ${authUser.role_title}` : activePersona.roleTitle}
              </span>
              {orgChart?.units && orgChart.units.length > 0 && (
                <span className="text-[10px] text-slate-400">
                  ({orgChart.units.length} active org unit{orgChart.units.length === 1 ? "" : "s"})
                </span>
              )}
            </div>
          )}

          <div className="odin-glass-subtle flex flex-wrap items-center gap-2 rounded-lg px-3 py-1.5 font-mono text-[11px] text-slate-300">
            <span className="text-slate-400">VERIFIED SCOPE:</span>
            <span className="text-cyan-200">{activePersona.principal.tenant_id}</span>
            <span className="text-slate-600">/</span>
            <span className="text-emerald-200">{activePersona.principal.branch_id}</span>
            <span className="text-slate-600">/</span>
            <span className="rounded bg-white/10 px-1.5 py-0.5 text-[10px] text-white">
              tier_{activePersona.principal.tier}
            </span>
          </div>
        </div>
      </div>
    </header>
  );
}
