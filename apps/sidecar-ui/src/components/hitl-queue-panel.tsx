"use client";

import { CheckCircle2, Clock, Eye, Lock, RefreshCw, ShieldAlert, UserCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { HitlApprovalRow, HitlResumeResponse, PersonaId, PersonaPreset } from "@/lib/types";
import { resolveQueryBadgeMeta, StatusBadge } from "./status-badge";

interface HitlQueuePanelProps {
  readonly activePersona: PersonaPreset;
  readonly tenantShadowMode: boolean | null;
  readonly approvals: HitlApprovalRow[] | null;
  readonly loading: boolean;
  readonly statusFilter: string;
  readonly onChangeStatusFilter: (status: string) => void;
  readonly onRefresh: () => void;
  readonly onInspectDiff: (diff: Record<string, unknown>, label: string) => void;
  readonly onHitlResumed: (res: HitlResumeResponse, sourcePersonaId: PersonaId) => void;
}

function makeHitlIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `ui-hitl-${crypto.randomUUID()}`;
  }
  return `ui-hitl-${Date.now()}`;
}

export function HitlQueuePanel({
  activePersona,
  tenantShadowMode,
  approvals,
  loading,
  statusFilter,
  onChangeStatusFilter,
  onRefresh,
  onInspectDiff,
  onHitlResumed,
}: HitlQueuePanelProps) {
  const [resumingId, setResumingId] = useState<string | null>(null);
  const [reasonByApproval, setReasonByApproval] = useState<Record<string, string>>({});
  const [lastOutcome, setLastOutcome] = useState<{
    readonly status: number;
    readonly body: HitlResumeResponse;
  } | null>(null);
  const resumeAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      resumeAbortRef.current?.abort();
    };
  }, []);

  const handleApproveAndExecute = async (row: HitlApprovalRow) => {
    if (tenantShadowMode === null) return;
    const submittedPersonaId = activePersona.id;
    resumeAbortRef.current?.abort();
    const controller = new AbortController();
    resumeAbortRef.current = controller;

    setResumingId(row.approval_id);
    try {
      const reasonText =
        (reasonByApproval[row.approval_id] ?? "").trim() ||
        `Approved by ${activePersona.principal.sub} via O.D.I.N. Sidecar HITL Gate`;
      const res = await fetch("/api/odin/hitl/resume", {
        method: "POST",
        cache: "no-store",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          persona_id: submittedPersonaId,
          approval_id: row.approval_id,
          decision: "APPROVE",
          idempotency_key: makeHitlIdempotencyKey(),
          shadow_mode: tenantShadowMode,
          reason: reasonText,
        }),
      });
      const json = (await res.json()) as HitlResumeResponse;
      if (controller.signal.aborted) return;
      setLastOutcome({ status: res.status, body: json });
      onHitlResumed(json, submittedPersonaId);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      throw err;
    } finally {
      if (!controller.signal.aborted) {
        setResumingId(null);
      }
    }
  };

  return (
    <div className="flex flex-col gap-3.5">
      <div className="odin-glass-subtle flex flex-wrap items-center justify-between gap-2 rounded-xl p-3">
        <div className="flex items-center gap-2">
          <Clock className="h-4 w-4 text-violet-300" />
          <span className="font-mono text-xs font-semibold text-white">
            Class 2 HITL Queue ({approvals === null ? "Syncing..." : approvals.length})
          </span>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="HITL status filter"
            value={statusFilter}
            onChange={(e) => onChangeStatusFilter(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-950/80 px-2 py-1 font-mono text-[11px] text-slate-300 focus:outline-none"
          >
            <option value="PENDING_HITL">PENDING_HITL</option>
            <option value="EXECUTED">EXECUTED</option>
            <option value="ALL">ALL STATUSES</option>
          </select>

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/5 px-2.5 py-1 font-mono text-[11px] text-slate-200 hover:border-violet-400/40 disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {lastOutcome && (
        <div
          data-testid="hitl-resume-outcome"
          className={`rounded-xl border p-3 text-xs ${
            lastOutcome.status === 200 && lastOutcome.body.status === "EXECUTED"
              ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-100"
              : lastOutcome.body.status === "SHADOW_PREVIEW"
                ? "border-cyan-400/40 bg-cyan-500/15 text-cyan-100"
                : "border-rose-400/45 bg-rose-500/15 text-rose-100"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <StatusBadge
              {...resolveQueryBadgeMeta(lastOutcome.body.status, lastOutcome.body.verdict)}
              compact
            />
            <span className="font-mono text-[10px]">
              HTTP {lastOutcome.status} · {lastOutcome.body.reason_code}
            </span>
          </div>
          <p className="mt-1.5 text-[11px]">{lastOutcome.body.answer}</p>
        </div>
      )}

      {approvals === null ? (
        <div className="flex flex-col gap-2.5" data-testid="hitl-skeleton">
          {[0, 1].map((idx) => (
            <div key={idx} className="odin-glass-subtle animate-pulse rounded-xl p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="h-4 w-40 rounded bg-white/10" />
                <div className="h-4 w-24 rounded bg-white/[0.08]" />
              </div>
              <div className="mt-2.5 h-3 w-full rounded bg-white/[0.06]" />
              <div className="mt-2 h-3 w-2/3 rounded bg-white/[0.06]" />
            </div>
          ))}
        </div>
      ) : (
        <>
          {activePersona.principal.tier === 1 && (
            <div className="flex items-start gap-2.5 rounded-xl border border-white/10 bg-slate-950/60 p-3.5 text-xs text-slate-300">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />
              <div>
                <div className="font-mono text-[11px] font-semibold text-white">
                  PostgreSQL RLS: 0 HITL rows visible to Tier 1
                </div>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  <code className="text-slate-300">p_hitl_approvals_select</code> requires{" "}
                  <code>odin_ctx_tier() &gt;= 2</code>.
                </p>
              </div>
            </div>
          )}

          {approvals.map((row) => {
        const sodPassed = activePersona.principal.sub !== row.requested_by_sub;
        const isPending = row.status === "PENDING_HITL";
        return (
          <div
            key={row.approval_id}
            data-testid={`hitl-card-${row.approval_id}`}
            className="odin-glass-subtle flex flex-col gap-2.5 rounded-xl p-3.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-bold text-white">{row.tool_name}</span>
                <StatusBadge
                  label={row.status}
                  tone={row.status === "PENDING_HITL" ? "hitl" : "allow"}
                  compact
                />
              </div>
              <span className="font-mono text-[10px] text-slate-400">
                {row.branch_id}
                {row.target_branch_id ? ` -> ${row.target_branch_id}` : ""}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-1.5 rounded-lg border border-white/[0.08] bg-slate-950/60 p-2.5 font-mono text-[10px] text-slate-300">
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-slate-400">approval_id:</span>
                <span className="text-cyan-200">{row.approval_id}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-slate-400">requested_by:</span>
                <span>
                  {row.requested_by_sub} (Tier {row.requested_by_tier})
                </span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-slate-400">request_payload_hash:</span>
                <span className="truncate text-emerald-200" title={row.request_payload_hash}>
                  {row.request_payload_hash.slice(0, 24)}...{row.request_payload_hash.slice(-12)}
                </span>
              </div>
              <div className="flex flex-wrap justify-between gap-2">
                <span className="text-slate-400">SoD Check (approver !== requester):</span>
                <span
                  className={`inline-flex items-center gap-1 font-semibold ${
                    sodPassed ? "text-emerald-300" : "text-rose-300"
                  }`}
                >
                  {sodPassed ? (
                    <>
                      <UserCheck className="h-3 w-3" /> PASS ({activePersona.principal.sub})
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-3 w-3" /> SELF-APPROVAL BLOCKED
                    </>
                  )}
                </span>
              </div>
            </div>

            <div className="rounded-lg border border-white/[0.07] bg-slate-950/50 p-2 font-mono text-[10px] text-slate-300">
              payload: {JSON.stringify(row.request_payload)}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              {row.shadow_diff ? (
                <button
                  type="button"
                  onClick={() =>
                    onInspectDiff(row.shadow_diff!, `${row.tool_name} (${row.approval_id.slice(0, 8)})`)
                  }
                  className="inline-flex items-center gap-1 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-2.5 py-1 font-mono text-[10px] text-cyan-200 hover:bg-cyan-500/20"
                >
                  <Eye className="h-3 w-3" />
                  Inspect Shadow Diff
                </button>
              ) : (
                <span />
              )}

              {isPending && (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    placeholder="Approval reason (optional)"
                    value={reasonByApproval[row.approval_id] ?? ""}
                    onChange={(e) =>
                      setReasonByApproval((prev) => ({
                        ...prev,
                        [row.approval_id]: e.target.value,
                      }))
                    }
                    className="w-44 rounded-lg border border-white/10 bg-slate-950/80 px-2 py-1 text-[11px] text-slate-200 placeholder:text-slate-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={resumingId === row.approval_id || tenantShadowMode === null}
                    onClick={() => void handleApproveAndExecute(row)}
                    data-testid={`approve-hitl-${row.approval_id}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-400/45 bg-emerald-500/20 px-3 py-1.5 text-[11px] font-semibold text-emerald-100 transition hover:bg-emerald-500/30 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {resumingId === row.approval_id
                      ? "Executing..."
                      : tenantShadowMode === null
                        ? "Syncing shadow..."
                        : tenantShadowMode
                          ? "Approve (Shadow Preview)"
                          : "Approve & Execute"}
                  </button>
                </div>
              )}
            </div>
          </div>
        );
      })}

          {!loading && approvals.length === 0 && activePersona.principal.tier !== 1 && (
            <div className="rounded-xl border border-dashed border-white/10 p-5 text-center text-xs text-slate-400">
              No HITL records matching filter `{statusFilter}` in current tenant/branch scope.
            </div>
          )}
        </>
      )}
    </div>
  );
}
