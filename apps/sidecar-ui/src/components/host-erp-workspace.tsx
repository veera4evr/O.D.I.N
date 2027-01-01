"use client";

import {
  Activity,
  AlertOctagon,
  Building2,
  Database,
  DollarSign,
  Lock,
  Package,
  Pill,
  Shield,
  Stethoscope,
  TrendingUp,
} from "lucide-react";
import type { OrgChartResolution, PersonaPreset, Sector, WorkspaceSnapshot } from "@/lib/types";
import { StatusBadge } from "./status-badge";

interface HostErpWorkspaceProps {
  readonly activePersona: PersonaPreset;
  readonly orgChart?: OrgChartResolution | null;
  readonly inspectBranch: string;
  readonly onChangeInspectBranch: (branchId: string) => void;
  readonly workspace: WorkspaceSnapshot | null;
  readonly loading: boolean;
  readonly maskedToolsOverride: string[] | null;
}

function formatCents(rawCents: string | number): string {
  const num = Number(rawCents);
  if (!Number.isFinite(num)) return "$0.00";
  return `$${(num / 100).toLocaleString("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

function formatDollars(rawAmount: string | number): string {
  const num = Number(rawAmount);
  if (!Number.isFinite(num)) return "$0.00";
  return `$${num.toLocaleString("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

export function HostErpWorkspace({
  activePersona,
  orgChart,
  inspectBranch,
  onChangeInspectBranch,
  workspace,
  loading,
  maskedToolsOverride,
}: HostErpWorkspaceProps) {
  const boundWorkspace =
    workspace &&
    workspace.served_for_persona_id === activePersona.id &&
    workspace.served_for_tenant_id === activePersona.principal.tenant_id
      ? workspace
      : null;
  const sector: Sector =
    boundWorkspace?.sector ?? orgChart?.tenant.sector ?? activePersona.sector ?? "retail";
  const salesSummary = boundWorkspace?.sales.summaries[0] ?? null;
  const inventoryItems = boundWorkspace?.inventory.items ?? [];
  const supplyItems = boundWorkspace?.supplies?.items ?? [];
  const healthMetrics = boundWorkspace?.metrics?.summary ?? null;
  const tools = boundWorkspace?.tools_manifest ?? [];

  const inspectUnits =
    orgChart?.units && orgChart.units.length > 0
      ? orgChart.units.filter((u) => u.is_active).map((u) => u.unit_id)
      : activePersona.availableBranches;

  return (
    <section
      className="flex flex-col gap-4"
      aria-label={sector === "healthcare" ? "Host Clinical & Pharmacy ERP Workspace" : "Host Retail ERP Workspace"}
      data-testid="host-erp-workspace"
      data-sector={sector}
    >
      {/* Host Application Banner */}
      <div className="odin-glass rounded-2xl p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                  sector === "healthcare"
                    ? "border-emerald-400/35 bg-emerald-500/15 text-emerald-200"
                    : "border-indigo-400/35 bg-indigo-500/15 text-indigo-200"
                }`}
              >
                {sector === "healthcare" ? (
                  <Stethoscope className="h-3 w-3" />
                ) : (
                  <Building2 className="h-3 w-3" />
                )}
                {sector === "healthcare"
                  ? "Hospital Clinical & Pharmacy ERP"
                  : "Host Retail ERP Surface"}
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                {orgChart?.tenant.display_name ??
                  (sector === "healthcare"
                    ? "St. Jude Clinical & Pharmacy Network"
                    : "Aurelia Retail Operations v4.2")}{" "}
                · Zero Direct DB Creds in UI
              </span>
            </div>
            <h1 className="text-xl font-bold tracking-tight text-white sm:text-2xl">
              {activePersona.roleTitle} —{" "}
              {sector === "healthcare" ? "Clinical & Formulary Console" : "Store Operations Console"}
            </h1>
            <p className="text-xs text-slate-400">{activePersona.summary}</p>
          </div>

          <div className="flex flex-col items-end gap-1.5">
            <span className="font-mono text-[10px] tracking-wider text-slate-400 uppercase">
              Inspect {sector === "healthcare" ? "Department" : "Branch"} (RLS Boundary Probe)
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              {inspectUnits.map((branch) => {
                const selected = branch === inspectBranch;
                return (
                  <button
                    key={branch}
                    type="button"
                    data-testid={`inspect-unit-${branch}`}
                    onClick={() => onChangeInspectBranch(branch)}
                    className={`rounded-lg border px-2.5 py-1 font-mono text-xs transition ${
                      selected
                        ? "border-emerald-400/50 bg-emerald-500/20 text-emerald-100"
                        : "border-white/10 bg-white/[0.04] text-slate-300 hover:border-rose-400/40 hover:bg-rose-500/10"
                    }`}
                  >
                    {branch}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Bento Row 1: Confidential Department KPIs (Tier 2+ only — proves live 403 redaction for Tier 1) */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        {boundWorkspace === null ? (
          <>
            {(sector === "healthcare"
              ? ["Patient Encounters", "Formulary Spend", "Billing Variance & Compliance"]
              : ["Daily Gross Revenue", "Gross Margin", "Transactions"]
            ).map((label) => (
              <div
                key={label}
                data-testid="workspace-kpi-skeleton"
                className="odin-glass animate-pulse rounded-2xl p-4"
              >
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <span>{label}</span>
                  <div className="h-4 w-4 rounded bg-white/10" />
                </div>
                <div className="mt-3 h-7 w-28 rounded-lg bg-white/10" />
                <div className="mt-2 h-3.5 w-36 rounded bg-white/[0.06]" />
              </div>
            ))}
          </>
        ) : sector === "healthcare" ? (
          !boundWorkspace.metrics?.ok ? (
            <div className="odin-glass col-span-1 rounded-2xl border-rose-500/35 p-4 md:col-span-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-start gap-3">
                  <div className="rounded-xl border border-rose-400/40 bg-rose-500/15 p-2.5 text-rose-300">
                    <Lock className="h-5 w-5" />
                  </div>
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-white">
                        Department Confidential Clinical &amp; Billing Metrics
                      </span>
                      <StatusBadge
                        label={`HTTP ${boundWorkspace.metrics?.status ?? 403} · ${boundWorkspace.metrics?.reason_code ?? "DENY"}`}
                        tone="deny"
                        compact
                      />
                    </div>
                    <p className="text-xs text-rose-200/90">
                      {boundWorkspace.metrics?.error ??
                        "Access blocked deterministically by Policy Engine / PostgreSQL RLS."}
                    </p>
                  </div>
                </div>
                <span className="font-mono text-[10px] text-slate-400">
                  classification: branch_confidential (required_tier &gt;= 2)
                </span>
              </div>
            </div>
          ) : (
            <>
              <div className="odin-glass rounded-2xl p-4">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Patient Encounters</span>
                  <Activity className="h-4 w-4 text-emerald-300" />
                </div>
                <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                  {loading
                    ? "Syncing..."
                    : healthMetrics
                      ? healthMetrics.total_patient_encounters
                      : "—"}
                </div>
                <div className="mt-1 font-mono text-[11px] text-emerald-300">
                  {healthMetrics ? `${healthMetrics.unit_id} · branch_confidential` : "Awaiting sync"}
                </div>
              </div>

              <div className="odin-glass rounded-2xl p-4">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Formulary Spend</span>
                  <DollarSign className="h-4 w-4 text-cyan-300" />
                </div>
                <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                  {loading
                    ? "Syncing..."
                    : healthMetrics
                      ? formatDollars(healthMetrics.total_formulary_spend)
                      : "—"}
                </div>
                <div className="mt-1 font-mono text-[11px] text-cyan-300">
                  {healthMetrics ? `${healthMetrics.days_count} metric window(s)` : "—"}
                </div>
              </div>

              <div className="odin-glass rounded-2xl p-4">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>Billing Variance &amp; Compliance</span>
                  <Database className="h-4 w-4 text-indigo-300" />
                </div>
                <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                  {loading
                    ? "Syncing..."
                    : healthMetrics
                      ? formatDollars(healthMetrics.total_billing_variance)
                      : "—"}
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
                  {healthMetrics
                    ? `${healthMetrics.total_compliance_incidents} compliance incident(s)`
                    : "RLS-verified clinical ledger"}
                </div>
              </div>
            </>
          )
        ) : !boundWorkspace.sales.ok ? (
          <div className="odin-glass col-span-1 rounded-2xl border-rose-500/35 p-4 md:col-span-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="rounded-xl border border-rose-400/40 bg-rose-500/15 p-2.5 text-rose-300">
                  <Lock className="h-5 w-5" />
                </div>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-white">
                      Branch Confidential Revenue &amp; Margin Ledger
                    </span>
                    <StatusBadge
                      label={`HTTP ${boundWorkspace.sales.status} · ${boundWorkspace.sales.reason_code ?? "DENY"}`}
                      tone="deny"
                      compact
                    />
                  </div>
                  <p className="text-xs text-rose-200/90">
                    {boundWorkspace.sales.error ??
                      "Access blocked deterministically by Policy Engine / PostgreSQL RLS."}
                  </p>
                </div>
              </div>
              <span className="font-mono text-[10px] text-slate-400">
                classification: branch_confidential (required_tier &gt;= 2)
              </span>
            </div>
          </div>
        ) : (
          <>
            <div className="odin-glass rounded-2xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Daily Gross Revenue</span>
                <DollarSign className="h-4 w-4 text-emerald-300" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                {loading
                  ? "Syncing..."
                  : salesSummary
                    ? formatCents(salesSummary.total_gross_revenue_cents)
                    : "—"}
              </div>
              <div className="mt-1 font-mono text-[11px] text-emerald-300">
                {salesSummary ? `${salesSummary.branch_id} · branch_confidential` : "Awaiting sync"}
              </div>
            </div>

            <div className="odin-glass rounded-2xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Gross Margin</span>
                <TrendingUp className="h-4 w-4 text-cyan-300" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                {loading
                  ? "Syncing..."
                  : salesSummary
                    ? `${(salesSummary.avg_gross_margin_bps / 100).toFixed(2)}%`
                    : "—"}
              </div>
              <div className="mt-1 font-mono text-[11px] text-cyan-300">
                {salesSummary ? `${salesSummary.avg_gross_margin_bps} bps` : "—"}
              </div>
            </div>

            <div className="odin-glass rounded-2xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Transactions</span>
                <Database className="h-4 w-4 text-indigo-300" />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">
                {loading ? "Syncing..." : salesSummary ? salesSummary.total_transactions : "—"}
              </div>
              <div className="mt-1 truncate text-[11px] text-slate-400">
                {salesSummary?.daily_records[0]?.notes ?? "RLS-verified daily ledger"}
              </div>
            </div>
          </>
        )}
      </div>

      {/* Bento Row 2: Live RLS-Scoped Inventory / Ward Supplies Ledger */}
      {sector === "healthcare" ? (
        <div className="odin-glass rounded-2xl p-4 sm:p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Pill className="h-4 w-4 text-emerald-300" />
              <h2 className="text-sm font-semibold text-white">
                Live Department Formulary &amp; Supplies (`health_ward_supplies`)
              </h2>
              <span className="rounded-md border border-white/10 bg-white/5 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                {inspectBranch}
              </span>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {boundWorkspace === null
                ? "Syncing RLS scope..."
                : boundWorkspace.supplies?.ok
                  ? `${supplyItems.length} supplies in RLS scope`
                  : "RLS Denied"}
            </span>
          </div>

          {boundWorkspace !== null && !boundWorkspace.supplies?.ok ? (
            <div className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4">
              <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" />
              <div className="space-y-1">
                <span className="font-mono text-xs font-bold text-rose-200">
                  HTTP {boundWorkspace.supplies?.status ?? 403} ·{" "}
                  {boundWorkspace.supplies?.reason_code ?? "DENY"}
                </span>
                <p className="text-xs text-rose-100/90">{boundWorkspace.supplies?.error}</p>
              </div>
            </div>
          ) : boundWorkspace === null ? (
            <div className="h-32 animate-pulse rounded-xl bg-white/[0.04]" />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 font-mono text-[10px] tracking-wider text-slate-400 uppercase">
                    <th className="py-2 pr-3">Code</th>
                    <th className="py-2 pr-3">Supply Item</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3 text-right">Qty</th>
                    <th className="py-2 pr-3 text-right">Par</th>
                    <th className="py-2 pr-3 text-right">Unit Cost</th>
                    <th className="py-2 pr-3">Schedule</th>
                    <th className="py-2 text-right">Scope</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {supplyItems.map((item) => {
                    const lowStock = item.quantity <= item.par_level;
                    return (
                      <tr key={item.id} className="transition hover:bg-white/[0.03]">
                        <td className="py-2.5 pr-3 font-mono font-semibold text-emerald-200">
                          {item.supply_code}
                        </td>
                        <td className="py-2.5 pr-3 text-slate-200">{item.supply_name}</td>
                        <td className="py-2.5 pr-3 text-slate-400">{item.category}</td>
                        <td
                          className={`py-2.5 pr-3 text-right font-mono font-bold tabular-nums ${
                            lowStock ? "text-amber-300" : "text-emerald-200"
                          }`}
                        >
                          {item.quantity}
                        </td>
                        <td className="py-2.5 pr-3 text-right font-mono text-slate-400 tabular-nums">
                          {item.par_level}
                        </td>
                        <td className="py-2.5 pr-3 text-right font-mono text-white tabular-nums">
                          {formatDollars(item.unit_cost)}
                        </td>
                        <td className="py-2.5 pr-3">
                          {item.controlled_substance ? (
                            <span className="rounded border border-amber-400/35 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                              Schedule II
                            </span>
                          ) : (
                            <span className="font-mono text-[10px] text-slate-500">Standard</span>
                          )}
                        </td>
                        <td className="py-2.5 text-right">
                          <span className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                            T{item.required_tier} · {item.classification}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                  {!loading && supplyItems.length === 0 && (
                    <tr>
                      <td colSpan={8} className="py-6 text-center text-xs text-slate-400">
                        No supply rows visible in current department RLS scope.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
      <div className="odin-glass rounded-2xl p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Package className="h-4 w-4 text-cyan-300" />
            <h2 className="text-sm font-semibold text-white">
              Live Branch Inventory (`erp_inventory`)
            </h2>
            <span className="rounded-md border border-white/10 bg-white/5 px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {inspectBranch}
            </span>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            {boundWorkspace === null
              ? "Syncing RLS scope..."
              : boundWorkspace.inventory.ok
                ? `${inventoryItems.length} SKUs in RLS scope`
                : "RLS Denied"}
          </span>
        </div>

        {boundWorkspace !== null && !boundWorkspace.inventory.ok ? (
          <div className="flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4">
            <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" />
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs font-bold text-rose-200">
                  HTTP {boundWorkspace.inventory.status} · {boundWorkspace.inventory.reason_code ?? "DENY"}
                </span>
              </div>
              <p className="text-xs text-rose-100/90">{boundWorkspace.inventory.error}</p>
            </div>
          </div>
        ) : boundWorkspace === null ? (
          <div className="overflow-x-auto" data-testid="workspace-inventory-skeleton">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 font-mono text-[10px] tracking-wider text-slate-400 uppercase">
                  <th className="py-2 pr-3">SKU</th>
                  <th className="py-2 pr-3">Product</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3 text-right">Qty</th>
                  <th className="py-2 pr-3 text-right">Reorder</th>
                  <th className="py-2 pr-3 text-right">Unit Price</th>
                  <th className="py-2 text-right">Scope</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {[0, 1, 2].map((rowIdx) => (
                  <tr key={rowIdx} className="animate-pulse">
                    <td className="py-3 pr-3"><div className="h-3.5 w-24 rounded bg-white/10" /></td>
                    <td className="py-3 pr-3"><div className="h-3.5 w-36 rounded bg-white/10" /></td>
                    <td className="py-3 pr-3"><div className="h-3.5 w-20 rounded bg-white/[0.07]" /></td>
                    <td className="py-3 pr-3"><div className="ml-auto h-3.5 w-10 rounded bg-white/10" /></td>
                    <td className="py-3 pr-3"><div className="ml-auto h-3.5 w-10 rounded bg-white/[0.07]" /></td>
                    <td className="py-3 pr-3"><div className="ml-auto h-3.5 w-14 rounded bg-white/10" /></td>
                    <td className="py-3"><div className="ml-auto h-4 w-24 rounded bg-white/[0.07]" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 font-mono text-[10px] tracking-wider text-slate-400 uppercase">
                  <th className="py-2 pr-3">SKU</th>
                  <th className="py-2 pr-3">Product</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3 text-right">Qty</th>
                  <th className="py-2 pr-3 text-right">Reorder</th>
                  <th className="py-2 pr-3 text-right">Unit Price</th>
                  <th className="py-2 text-right">Scope</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {inventoryItems.map((item) => {
                  const lowStock = item.quantity <= item.reorder_point;
                  return (
                    <tr key={item.id} className="transition hover:bg-white/[0.03]">
                      <td className="py-2.5 pr-3 font-mono font-semibold text-cyan-200">
                        {item.sku}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-200">{item.product_name}</td>
                      <td className="py-2.5 pr-3 text-slate-400">{item.category}</td>
                      <td
                        className={`py-2.5 pr-3 text-right font-mono font-bold tabular-nums ${
                          lowStock ? "text-amber-300" : "text-emerald-200"
                        }`}
                      >
                        {item.quantity}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono text-slate-400 tabular-nums">
                        {item.reorder_point}
                      </td>
                      <td className="py-2.5 pr-3 text-right font-mono text-white tabular-nums">
                        {formatCents(item.unit_price_cents)}
                      </td>
                      <td className="py-2.5 text-right">
                        <span className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          T{item.required_tier} · {item.classification}
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {!loading && inventoryItems.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-xs text-slate-400">
                      No inventory rows visible in current scope.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
      )}
      <div className="odin-glass rounded-2xl p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-emerald-300" />
            <h2 className="text-sm font-semibold text-white">
              MCP-ERP 3-Class Tool Risk Manifest &amp; Dynamic Masking
            </h2>
          </div>
          <span className="font-mono text-[10px] text-slate-400">
            Authoritative schema from mcp-erp :4002/v1/tools/manifest
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
          {boundWorkspace === null && tools.length === 0
            ? [0, 1, 2, 3, 4, 5].map((idx) => (
                <div
                  key={idx}
                  data-testid="workspace-tools-skeleton"
                  className="odin-glass-subtle animate-pulse rounded-xl p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="h-3.5 w-32 rounded bg-white/10" />
                    <div className="h-4 w-20 rounded bg-white/[0.08]" />
                  </div>
                  <div className="mt-2 h-3 w-full rounded bg-white/[0.06]" />
                  <div className="mt-3 h-3 w-28 rounded bg-white/[0.06]" />
                </div>
              ))
            : tools.map((tool) => {
            const actorTier = activePersona.principal.tier ?? 1;
            const tierEligible =
              actorTier >= tool.min_tier && (actorTier > 1 || tool.risk_class === 0);
            const maskedActive = maskedToolsOverride
              ? maskedToolsOverride.includes(tool.tool_name)
              : tierEligible;
            const riskLabel =
              tool.risk_class === 0
                ? "CLASS 0 · READ"
                : tool.risk_class === 1
                  ? "CLASS 1 · REVERSIBLE"
                  : "CLASS 2 · HITL GATE";
            const riskColor =
              tool.risk_class === 0
                ? "border-emerald-400/30 bg-emerald-500/10 text-emerald-200"
                : tool.risk_class === 1
                  ? "border-cyan-400/30 bg-cyan-500/10 text-cyan-200"
                  : "border-violet-400/35 bg-violet-500/10 text-violet-200";

            return (
              <div
                key={tool.tool_name}
                className={`odin-glass-subtle rounded-xl p-3 transition ${
                  maskedActive ? "border-white/15" : "border-white/[0.05] opacity-55"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-[11px] font-semibold text-white">
                    {tool.tool_name}
                  </span>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] ${riskColor}`}>
                    {riskLabel}
                  </span>
                </div>
                <p className="mt-1.5 line-clamp-2 text-[11px] text-slate-400">{tool.description}</p>
                <div className="mt-2 flex items-center justify-between font-mono text-[10px]">
                  <span className="text-slate-400">
                    min_tier: T{tool.min_tier} · {tool.branch_scope}
                  </span>
                  <span className={maskedActive ? "text-emerald-300" : "text-rose-300"}>
                    {maskedActive ? "MASKED IN" : "MASKED OUT"}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
