"use client";

import { AlertTriangle, CheckCircle2, Clock, Eye, RotateCcw, ShieldAlert } from "lucide-react";

export type BadgeTone = "allow" | "shadow" | "hitl" | "deny" | "grounding" | "rollback" | "neutral";

const TONE_STYLES: Record<BadgeTone, string> = {
  allow: "border-emerald-400/40 bg-emerald-500/15 text-emerald-200 shadow-[0_0_20px_-6px_rgba(16,185,129,0.55)]",
  shadow: "border-cyan-400/40 bg-cyan-500/15 text-cyan-200 shadow-[0_0_20px_-6px_rgba(6,182,212,0.5)]",
  hitl: "border-violet-400/45 bg-violet-500/15 text-violet-200 shadow-[0_0_20px_-6px_rgba(139,92,246,0.5)]",
  deny: "border-rose-400/45 bg-rose-500/15 text-rose-200 shadow-[0_0_20px_-6px_rgba(244,63,94,0.55)]",
  grounding: "border-amber-400/50 bg-amber-500/15 text-amber-200 shadow-[0_0_20px_-6px_rgba(245,158,11,0.5)]",
  rollback: "border-sky-400/45 bg-sky-500/15 text-sky-200",
  neutral: "border-slate-500/35 bg-slate-800/60 text-slate-300",
};

export function resolveQueryBadgeMeta(status: string, verdict?: string): {
  readonly label: string;
  readonly tone: BadgeTone;
} {
  if (status === "COMPLETED" && verdict === "ALLOW") {
    return { label: "GROUNDED ALLOW", tone: "allow" };
  }
  if (status === "SHADOW_PREVIEW" || verdict === "SHADOW") {
    return { label: "SHADOW PREVIEW — ZERO MUTATION", tone: "shadow" };
  }
  if (status === "PENDING_HITL" || verdict === "PENDING_HITL") {
    return { label: "PENDING_HITL", tone: "hitl" };
  }
  if (status === "BLOCKED_GROUNDING") {
    return { label: "BLOCKED_GROUNDING", tone: "grounding" };
  }
  if (verdict === "ROLLED_BACK" || status === "REPLAYED") {
    return { label: "ROLLED_BACK", tone: "rollback" };
  }
  if (status === "EXECUTED") {
    return { label: "GROUNDED ALLOW", tone: "allow" };
  }
  if (status === "DENIED" || verdict === "DENY") {
    return { label: "FAIL-CLOSED DENY", tone: "deny" };
  }
  return { label: status || "ERROR", tone: "deny" };
}

export function StatusBadge({
  label,
  tone,
  compact = false,
}: {
  readonly label: string;
  readonly tone: BadgeTone;
  readonly compact?: boolean;
}) {
  const Icon =
    tone === "allow"
      ? CheckCircle2
      : tone === "shadow"
        ? Eye
        : tone === "hitl"
          ? Clock
          : tone === "grounding"
            ? AlertTriangle
            : tone === "rollback"
              ? RotateCcw
              : ShieldAlert;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-mono font-semibold tracking-wider uppercase ${
        compact ? "px-2 py-0.5 text-[10px]" : "px-2.5 py-1 text-[11px]"
      } ${TONE_STYLES[tone]}`}
    >
      <Icon className={compact ? "h-3 w-3" : "h-3.5 w-3.5"} />
      {label}
    </span>
  );
}
