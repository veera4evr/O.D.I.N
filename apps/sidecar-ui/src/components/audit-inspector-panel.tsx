"use client";

import { CheckCircle2, Link2, Lock, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { AuditLogsResponse, PersonaPreset } from "@/lib/types";
import { StatusBadge } from "./status-badge";

interface AuditInspectorPanelProps {
  readonly activePersona: PersonaPreset;
  readonly auditData: AuditLogsResponse | null;
  readonly loading: boolean;
  readonly eventTypeFilter: string;
  readonly verdictFilter: string;
  readonly onChangeEventTypeFilter: (val: string) => void;
  readonly onChangeVerdictFilter: (val: string) => void;
  readonly onRefresh: () => void;
}

export function AuditInspectorPanel({
  activePersona,
  auditData,
  loading,
  eventTypeFilter,
  verdictFilter,
  onChangeEventTypeFilter,
  onChangeVerdictFilter,
  onRefresh,
}: AuditInspectorPanelProps) {
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);
  const integrity = auditData?.chain_integrity ?? null;

  const integrityBadgeTone =
    integrity?.status === "VALID"
      ? "allow"
      : integrity?.status === "PARTIAL_BRANCH_SCOPE"
        ? "shadow"
        : integrity?.status === "RLS_REDACTED"
          ? "neutral"
          : "deny";

  return (
    <div className="flex flex-col gap-3.5">
      {/* Chain Integrity Summary Banner */}
      <div className="odin-glass-subtle rounded-xl p-3.5" data-testid="audit-integrity-banner">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {integrity?.status === "VALID" ? (
              <ShieldCheck className="h-4 w-4 text-emerald-300" />
            ) : integrity?.status === "RLS_REDACTED" ? (
              <Lock className="h-4 w-4 text-rose-300" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-cyan-300" />
            )}
            <span className="font-mono text-xs font-bold text-white">
              SHA-256 WORM Audit Chain
            </span>
          </div>

          {integrity ? (
            <StatusBadge
              label={
                integrity.status === "VALID"
                  ? "CHAIN VALID"
                  : integrity.status === "PARTIAL_BRANCH_SCOPE"
                    ? "BRANCH-SCOPED RLS"
                    : integrity.status === "RLS_REDACTED"
                      ? "RLS REDACTED (0 ROWS)"
                      : integrity.status
              }
              tone={integrityBadgeTone}
              compact
            />
          ) : (
            <StatusBadge label="SYNCING..." tone="neutral" compact />
          )}
        </div>

        <p className="mt-2 text-[11px] text-slate-300">
          {integrity?.reason ?? "Verifying OBO-authenticated RLS audit ledger..."}
        </p>

        {integrity && integrity.head_seq_no !== null && (
          <div className="mt-2 grid grid-cols-1 gap-1 rounded-lg border border-white/[0.07] bg-slate-950/60 p-2 font-mono text-[10px] text-slate-300">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">head_seq_no:</span>
              <span className="text-emerald-200">#{integrity.head_seq_no}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">visible_rows:</span>
              <span>{integrity.visible_count}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">head_record_hash:</span>
              <span className="truncate text-cyan-200">{integrity.head_record_hash}</span>
            </div>
          </div>
        )}
      </div>

      {/* Filters & Refresh */}
      <div className="odin-glass-subtle flex flex-wrap items-center justify-between gap-2 rounded-xl p-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <select
            aria-label="Audit event type filter"
            value={eventTypeFilter}
            onChange={(e) => onChangeEventTypeFilter(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-950/80 px-2 py-1 font-mono text-[10px] text-slate-300 focus:outline-none"
          >
            <option value="">All Events</option>
            <option value="POLICY_VERDICT">POLICY_VERDICT</option>
            <option value="TOOL_EXECUTION">TOOL_EXECUTION</option>
            <option value="SHADOW_PREVIEW">SHADOW_PREVIEW</option>
            <option value="CLASS1_ROLLBACK">CLASS1_ROLLBACK</option>
            <option value="HITL_SUBMITTED">HITL_SUBMITTED</option>
            <option value="HITL_DECISION">HITL_DECISION</option>
            <option value="AUTH_EVENT">AUTH_EVENT</option>
            <option value="SECURITY_VIOLATION">SECURITY_VIOLATION</option>
            <option value="RETRIEVAL_QUERY">RETRIEVAL_QUERY</option>
          </select>

          <select
            aria-label="Audit verdict filter"
            value={verdictFilter}
            onChange={(e) => onChangeVerdictFilter(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-950/80 px-2 py-1 font-mono text-[10px] text-slate-300 focus:outline-none"
          >
            <option value="">All Verdicts</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="SHADOW">SHADOW</option>
            <option value="PENDING_HITL">PENDING_HITL</option>
            <option value="ROLLED_BACK">ROLLED_BACK</option>
            <option value="ERROR">ERROR</option>
          </select>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/5 px-2.5 py-1 font-mono text-[10px] text-slate-200 hover:border-cyan-400/40 disabled:opacity-50"
        >
          <RefreshCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Hash-Chained Log Entries */}
      <div className="flex flex-col gap-2" data-testid="audit-log-list">
        {auditData === null ? (
          <div className="flex flex-col gap-2" data-testid="audit-skeleton">
            {[0, 1, 2].map((idx) => (
              <div key={idx} className="odin-glass-subtle animate-pulse rounded-xl p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="h-4 w-36 rounded bg-white/10" />
                  <div className="h-3.5 w-28 rounded bg-white/[0.08]" />
                </div>
                <div className="mt-2 h-3 w-full rounded bg-white/[0.06]" />
                <div className="mt-2 h-6 w-full rounded-lg bg-slate-950/60" />
              </div>
            ))}
          </div>
        ) : (
          auditData.logs.map((row) => {
          const expanded = expandedEventId === row.event_id;
          const verdictColor =
            row.verdict === "ALLOW"
              ? "text-emerald-300"
              : row.verdict === "SHADOW"
                ? "text-cyan-300"
                : row.verdict === "PENDING_HITL"
                  ? "text-violet-300"
                  : row.verdict === "ROLLED_BACK"
                    ? "text-sky-300"
                    : "text-rose-300";

          return (
            <div
              key={row.event_id}
              className="odin-glass-subtle rounded-xl p-3 text-xs transition hover:border-white/20"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-white">
                    #{row.seq_no}
                  </span>
                  <span className="font-mono text-[11px] font-semibold text-slate-100">
                    {row.event_type}
                  </span>
                  <span className={`font-mono text-[10px] font-bold ${verdictColor}`}>
                    {row.verdict}
                  </span>
                </div>

                <span className="font-mono text-[10px] text-slate-400">
                  {row.actor_sub} (T{row.actor_tier}) · {row.branch_id}
                </span>
              </div>

              <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-slate-400">
                <span>{row.tool_name ?? "system_policy"}</span>
                <span>{new Date(row.created_at).toLocaleTimeString()}</span>
              </div>

              {/* Linked prev_hash -> record_hash */}
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-slate-950/60 px-2.5 py-1.5 font-mono text-[10px]">
                <div className="flex min-w-0 items-center gap-1.5 text-slate-300">
                  <Link2 className="h-3 w-3 shrink-0 text-cyan-300" />
                  <span className="truncate">
                    {row.prev_hash.slice(0, 10)}... -&gt; {row.record_hash.slice(0, 12)}...
                  </span>
                </div>
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <CheckCircle2 className="h-3 w-3" />
                  {row.sql_hash_valid && row.node_hash_valid ? "SHA256 OK" : "MISMATCH"}
                </span>
              </div>

              <div className="mt-1.5 flex justify-end">
                <button
                  type="button"
                  onClick={() => setExpandedEventId(expanded ? null : row.event_id)}
                  className="font-mono text-[10px] text-cyan-300 hover:underline"
                >
                  {expanded ? "Hide Payload" : "Inspect Payload"}
                </button>
              </div>

              {expanded && (
                <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-white/10 bg-slate-950/90 p-2 font-mono text-[10px] text-slate-300">
                  {JSON.stringify(
                    {
                      event_id: row.event_id,
                      prev_hash: row.prev_hash,
                      record_hash: row.record_hash,
                      prev_link_valid: row.prev_link_valid,
                      payload: row.payload,
                    },
                    null,
                    2,
                  )}
                </pre>
              )}
            </div>
          );
        })
        )}

        {auditData !== null && !loading && auditData.logs.length === 0 && (
          <div className="rounded-xl border border-dashed border-white/10 p-5 text-center text-xs text-slate-400">
            {activePersona.principal.tier === 1
              ? "0 rows visible: PostgreSQL FORCE ROW LEVEL SECURITY denies Tier 1 audit_logs SELECT."
              : "No matching audit records in current RLS scope."}
          </div>
        )}
      </div>
    </div>
  );
}
