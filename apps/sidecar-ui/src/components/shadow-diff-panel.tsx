"use client";

import { Eye, Lock, ShieldAlert, ShieldCheck, ToggleLeft, ToggleRight } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { PersonaId, PersonaPreset, ShadowModeToggleResponse } from "@/lib/types";
import { StatusBadge } from "./status-badge";

interface ShadowDiffPanelProps {
  readonly activePersona: PersonaPreset;
  readonly tenantShadowMode: boolean | null;
  readonly shadowDiff: Record<string, unknown> | null;
  readonly shadowSourceLabel: string | null;
  readonly onShadowModeChanged: (sourcePersonaId: PersonaId) => void;
}

interface DiffFlatRow {
  readonly field: string;
  readonly beforeVal: string;
  readonly afterVal: string;
  readonly deltaVal: string;
}

function formatCell(val: unknown): string {
  if (val === undefined) return "—";
  if (val === null) return "null";
  if (typeof val === "object") return JSON.stringify(val);
  return String(val);
}

function extractDiffRows(diff: Record<string, unknown>): DiffFlatRow[] {
  const before =
    diff.before && typeof diff.before === "object" && !Array.isArray(diff.before)
      ? (diff.before as Record<string, unknown>)
      : null;
  const after =
    diff.after && typeof diff.after === "object" && !Array.isArray(diff.after)
      ? (diff.after as Record<string, unknown>)
      : null;
  const delta =
    diff.delta && typeof diff.delta === "object" && !Array.isArray(diff.delta)
      ? (diff.delta as Record<string, unknown>)
      : null;

  if (before && after) {
    const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
    const rows: DiffFlatRow[] = [];
    for (const key of keys) {
      const b = before[key];
      const a = after[key];
      if (
        b &&
        a &&
        typeof b === "object" &&
        typeof a === "object" &&
        !Array.isArray(b) &&
        !Array.isArray(a)
      ) {
        const subBefore = b as Record<string, unknown>;
        const subAfter = a as Record<string, unknown>;
        const subKeys = new Set([...Object.keys(subBefore), ...Object.keys(subAfter)]);
        for (const subKey of subKeys) {
          rows.push({
            field: `${key}.${subKey}`,
            beforeVal: formatCell(subBefore[subKey]),
            afterVal: formatCell(subAfter[subKey]),
            deltaVal:
              delta && delta[`${key}_${subKey}`] !== undefined
                ? formatCell(delta[`${key}_${subKey}`])
                : "—",
          });
        }
      } else {
        rows.push({
          field: key,
          beforeVal: formatCell(b),
          afterVal: formatCell(a),
          deltaVal: delta && delta[key] !== undefined ? formatCell(delta[key]) : "—",
        });
      }
    }
    return rows;
  }

  // Fallback for seed diff formats like {"branch_north":{"before":120,"after":105}} or {"old_price_cents":9999,"new_price_cents":4999}
  const rows: DiffFlatRow[] = [];
  for (const [k, v] of Object.entries(diff)) {
    if (v && typeof v === "object" && !Array.isArray(v) && "before" in v && "after" in v) {
      const rec = v as Record<string, unknown>;
      const numDelta =
        typeof rec.before === "number" && typeof rec.after === "number"
          ? String(rec.after - rec.before)
          : "—";
      rows.push({
        field: k,
        beforeVal: formatCell(rec.before),
        afterVal: formatCell(rec.after),
        deltaVal: numDelta,
      });
    } else {
      rows.push({
        field: k,
        beforeVal: "—",
        afterVal: formatCell(v),
        deltaVal: "—",
      });
    }
  }
  return rows;
}

export function ShadowDiffPanel({
  activePersona,
  tenantShadowMode,
  shadowDiff,
  shadowSourceLabel,
  onShadowModeChanged,
}: ShadowDiffPanelProps) {
  const [toggling, setToggling] = useState(false);
  const [toggleResult, setToggleResult] = useState<ShadowModeToggleResponse | null>(null);
  const [toggleStatus, setToggleStatus] = useState<number | null>(null);
  const toggleAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      toggleAbortRef.current?.abort();
    };
  }, []);

  const handleToggleShadowMode = async () => {
    if (tenantShadowMode === null) return;
    const submittedPersonaId = activePersona.id;
    toggleAbortRef.current?.abort();
    const controller = new AbortController();
    toggleAbortRef.current = controller;

    setToggling(true);
    try {
      const nextShadow = !tenantShadowMode;
      const res = await fetch("/api/odin/shadow-mode", {
        method: "POST",
        cache: "no-store",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          persona_id: submittedPersonaId,
          tenant_id: activePersona.principal.tenant_id,
          shadow_mode: nextShadow,
        }),
      });
      const json = (await res.json()) as ShadowModeToggleResponse;
      if (controller.signal.aborted) return;
      setToggleStatus(res.status);
      setToggleResult(json);
      if (res.ok) {
        onShadowModeChanged(submittedPersonaId);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      throw err;
    } finally {
      if (!controller.signal.aborted) {
        setToggling(false);
      }
    }
  };

  const diffRows = shadowDiff ? extractDiffRows(shadowDiff) : [];

  return (
    <div className="flex flex-col gap-3.5">
      {/* Tier 3 Shadow-to-Live Switch Card */}
      <div className="odin-glass-subtle rounded-xl p-3.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-bold text-white">
                Shadow-to-Live Tenant Control
              </span>
              <span className="rounded border border-violet-400/35 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[9px] text-violet-200">
                TIER 3 HQ ONLY
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              Switching as Tier 1 or Tier 2 intentionally submits to{" "}
              <code className="text-slate-300">policy-engine /v1/shadow-mode</code> to demonstrate
              live <code className="text-rose-300">403 DENY_SHADOW_OVERRIDE_FORBIDDEN</code>.
            </p>
          </div>

          <button
            type="button"
            disabled={toggling || tenantShadowMode === null}
            onClick={() => void handleToggleShadowMode()}
            data-testid="shadow-mode-toggle-btn"
            className={`inline-flex items-center gap-2 rounded-xl border px-3 py-2 text-xs font-semibold transition disabled:opacity-50 ${
              tenantShadowMode === null
                ? "border-white/15 bg-white/5 text-slate-300"
                : tenantShadowMode
                  ? "border-emerald-400/45 bg-emerald-500/15 text-emerald-100 hover:bg-emerald-500/25"
                  : "border-cyan-400/45 bg-cyan-500/15 text-cyan-100 hover:bg-cyan-500/25"
            }`}
          >
            {tenantShadowMode === null ? (
              <>
                <Eye className="h-4 w-4 animate-pulse text-slate-400" />
                Syncing shadow state...
              </>
            ) : tenantShadowMode ? (
              <>
                <ToggleLeft className="h-4 w-4 text-cyan-300" />
                {toggling ? "Switching..." : "Switch to LIVE COMMIT"}
              </>
            ) : (
              <>
                <ToggleRight className="h-4 w-4 text-emerald-300" />
                {toggling ? "Switching..." : "Enable SHADOW LOCK"}
              </>
            )}
          </button>
        </div>

        {/* Live Status Banner */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-slate-950/65 px-3 py-2">
          <div className="flex items-center gap-2">
            {tenantShadowMode === null ? (
              <Eye className="h-4 w-4 animate-pulse text-slate-400" />
            ) : tenantShadowMode ? (
              <Eye className="h-4 w-4 text-cyan-300" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-emerald-300" />
            )}
            <span className="font-mono text-[11px] font-semibold text-white">
              {tenantShadowMode === null
                ? "SYNCING TENANT SHADOW LOCK STATE..."
                : tenantShadowMode
                  ? "SIMULATED — ZERO LIVE MUTATION (SAVEPOINT LOCK ACTIVE)"
                  : "LIVE MUTATION PERMITTED FOR AUTHORIZED TIERS"}
            </span>
          </div>
          <span className="font-mono text-[10px] text-slate-400">
            tenant: {activePersona.principal.tenant_id}
          </span>
        </div>

        {toggleResult && (
          <div
            data-testid="shadow-toggle-feedback"
            className={`mt-2.5 rounded-lg border p-2.5 text-xs ${
              toggleResult.decision.verdict === "ALLOW"
                ? "border-emerald-400/40 bg-emerald-500/10 text-emerald-100"
                : "border-rose-400/45 bg-rose-500/15 text-rose-100"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <StatusBadge
                label={
                  toggleResult.decision.verdict === "ALLOW"
                    ? `HTTP ${toggleStatus ?? 200} · ALLOWED`
                    : `HTTP ${toggleStatus ?? 403} · FAIL-CLOSED DENY`
                }
                tone={toggleResult.decision.verdict === "ALLOW" ? "allow" : "deny"}
                compact
              />
              <span className="font-mono text-[10px]">
                {toggleResult.decision.reason_code}
              </span>
            </div>
            <p className="mt-1.5 text-[11px]">{toggleResult.decision.reason}</p>
            {toggleResult.audit_event_id && (
              <div className="mt-1 font-mono text-[10px] opacity-80">
                audit_event_id: {toggleResult.audit_event_id}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Shadow Diff Preview Table */}
      <div className="odin-glass-subtle rounded-xl p-3.5">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <StatusBadge label="SIMULATED — ZERO LIVE MUTATION" tone="shadow" compact />
            {shadowSourceLabel && (
              <span className="font-mono text-[10px] text-slate-400">{shadowSourceLabel}</span>
            )}
          </div>
          {shadowDiff?.operation ? (
            <span className="font-mono text-[10px] text-cyan-200">
              op: {String(shadowDiff.operation)}
            </span>
          ) : null}
        </div>

        {diffRows.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 font-mono text-[10px] text-slate-400 uppercase">
                  <th className="py-1.5 pr-3">Field</th>
                  <th className="py-1.5 pr-3">Before</th>
                  <th className="py-1.5 pr-3">After (Shadow)</th>
                  <th className="py-1.5 text-right">Delta</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] font-mono text-[11px]">
                {diffRows.map((row) => (
                  <tr key={row.field}>
                    <td className="py-2 pr-3 text-slate-300">{row.field}</td>
                    <td className="py-2 pr-3 text-slate-400">{row.beforeVal}</td>
                    <td className="py-2 pr-3 font-semibold text-cyan-200">{row.afterVal}</td>
                    <td className="py-2 text-right font-semibold text-amber-200">
                      {row.deltaVal}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-lg border border-dashed border-white/10 bg-slate-950/40 p-4 text-xs text-slate-400">
            {activePersona.principal.tier === 1 ? (
              <>
                <Lock className="h-4 w-4 text-slate-500" />
                <span>
                  Tier 1 Store Associate is restricted to Class 0 read-only queries. Switch to Tier
                  2 and run a Class 1/2 mutation to inspect a Shadow Mode SAVEPOINT diff.
                </span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-4 w-4 text-cyan-400/70" />
                <span>
                  No Shadow Diff selected yet. Trigger a Class 1 adjustment or select a Class 2
                  PENDING_HITL card to preview its `before / after / delta` diff.
                </span>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
