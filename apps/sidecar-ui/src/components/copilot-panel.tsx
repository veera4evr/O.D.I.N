"use client";

import {
  Bot,
  CheckCircle,
  FileText,
  Mic,
  MicOff,
  RotateCcw,
  Send,
  ShieldAlert,
  Sparkles,
  Volume2,
  VolumeX,
  Wrench,
} from "lucide-react";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { getQuickPromptsForSector } from "@/lib/personas";
import type {
  AgentQueryResponse,
  PersonaId,
  PersonaPreset,
  QuickPromptPreset,
  RollbackResponse,
  ToolExecutionSummary,
} from "@/lib/types";
import { resolveQueryBadgeMeta, StatusBadge } from "./status-badge";

interface BrowserSpeechRecognitionResultItem {
  readonly isFinal?: boolean;
  readonly [altIndex: number]: {
    readonly transcript: string;
  };
}

interface BrowserSpeechRecognitionEvent {
  readonly resultIndex?: number;
  readonly results: {
    readonly length?: number;
    readonly [index: number]: BrowserSpeechRecognitionResultItem;
  };
}

interface BrowserSpeechRecognition {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((event: BrowserSpeechRecognitionEvent) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
}

type SpeechCtor = new () => BrowserSpeechRecognition;

interface SpeechCapableWindow {
  SpeechRecognition?: SpeechCtor;
  webkitSpeechRecognition?: SpeechCtor;
}

const subscribeNoop = () => () => {};

function getSpeechSupportedSnapshot(): boolean {
  if (typeof window === "undefined") return false;
  const win = window as unknown as SpeechCapableWindow;
  return Boolean(win.SpeechRecognition || win.webkitSpeechRecognition);
}

function getTtsSupportedSnapshot(): boolean {
  if (typeof window === "undefined") return false;
  return (
    "speechSynthesis" in window && typeof window.SpeechSynthesisUtterance === "function"
  );
}

function makeUiIdempotencyKey(prefix: string): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}`;
}

interface CopilotPanelProps {
  readonly activePersona: PersonaPreset;
  readonly tenantShadowMode: boolean | null;
  readonly lastQueryResult: AgentQueryResponse | null;
  readonly onQueryCompleted: (res: AgentQueryResponse, sourcePersonaId: PersonaId) => void;
  readonly onRollbackCompleted: (res: RollbackResponse, sourcePersonaId: PersonaId) => void;
  readonly onOpenShadowTab: () => void;
  readonly onOpenHitlTab: () => void;
}

function getAdjustableIdempotencyKey(exec: ToolExecutionSummary): {
  toolName: "erp.inventory.rollback_adjustment" | "health.supplies.adjust_stock";
  idempotencyKey: string;
  branchId: string;
} | null {
  if (
    (exec.tool_name !== "erp.inventory.adjust_stock" &&
      exec.tool_name !== "health.supplies.adjust_stock") ||
    exec.simulated ||
    (exec.status !== "EXECUTED" && exec.status !== "REPLAYED")
  ) {
    return null;
  }
  const key = exec.data.idempotency_key;
  if (typeof key !== "string" || key.length < 8) return null;
  if (exec.data.rolled_back === true) return null;
  const postImage =
    exec.data.post_image && typeof exec.data.post_image === "object"
      ? (exec.data.post_image as Record<string, unknown>)
      : null;
  const branchId =
    typeof postImage?.branch_id === "string"
      ? postImage.branch_id
      : typeof postImage?.unit_id === "string"
        ? postImage.unit_id
        : "";
  return {
    toolName:
      exec.tool_name === "health.supplies.adjust_stock"
        ? "health.supplies.adjust_stock"
        : "erp.inventory.rollback_adjustment",
    idempotencyKey: key,
    branchId,
  };
}

export function CopilotPanel({
  activePersona,
  tenantShadowMode,
  lastQueryResult,
  onQueryCompleted,
  onRollbackCompleted,
  onOpenShadowTab,
  onOpenHitlTab,
}: CopilotPanelProps) {
  const sector = activePersona.sector ?? "retail";
  const quickPrompts = getQuickPromptsForSector(sector);
  const [queryText, setQueryText] = useState(
    sector === "healthcare"
      ? "Check SUP-GLOVE-N95 ward supply stock"
      : "Check stock for SKU-APPLE-01",
  );
  const [targetBranch, setTargetBranch] = useState("");
  const [requestShadowMode, setRequestShadowMode] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [rollingBackKey, setRollingBackKey] = useState<string | null>(null);
  const [rolledBackKeys, setRolledBackKeys] = useState<Record<string, RollbackResponse>>({});
  const [lastRollback, setLastRollback] = useState<RollbackResponse | null>(null);
  const [clientError, setClientError] = useState<string | null>(null);

  // Optional Browser Web Speech API (gracefully degrades when unsupported)
  const speechSupported = useSyncExternalStore(
    subscribeNoop,
    getSpeechSupportedSnapshot,
    () => false,
  );
  const ttsSupported = useSyncExternalStore(
    subscribeNoop,
    getTtsSupportedSnapshot,
    () => false,
  );
  const [listening, setListening] = useState(false);
  const [interimTranscript, setInterimTranscript] = useState<string>("");
  const [autoSendVoice, setAutoSendVoice] = useState(false);
  const [autoSpeak, setAutoSpeak] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const recognitionRef = useRef<BrowserSpeechRecognition | null>(null);
  const autoSendVoiceRef = useRef(autoSendVoice);
  const queryAbortRef = useRef<AbortController | null>(null);
  const rollbackAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    autoSendVoiceRef.current = autoSendVoice;
  }, [autoSendVoice]);

  useEffect(() => {
    return () => {
      queryAbortRef.current?.abort();
      rollbackAbortRef.current?.abort();
      recognitionRef.current?.stop();
      if (typeof window !== "undefined" && "speechSynthesis" in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  const stopSpeaking = () => {
    if (!ttsSupported || typeof window === "undefined") {
      setSpeaking(false);
      return;
    }
    window.speechSynthesis.cancel();
    setSpeaking(false);
  };

  const speakText = (text: string) => {
    if (!ttsSupported || typeof window === "undefined") return;
    try {
      window.speechSynthesis.cancel();
      const utterance = new window.SpeechSynthesisUtterance(text);
      utterance.rate = 1.04;
      utterance.onstart = () => setSpeaking(true);
      utterance.onend = () => setSpeaking(false);
      utterance.onerror = () => setSpeaking(false);
      setSpeaking(true);
      window.speechSynthesis.speak(utterance);
    } catch {
      setSpeaking(false);
    }
  };

  const toggleVoiceInput = () => {
    if (!speechSupported || typeof window === "undefined") return;
    if (listening && recognitionRef.current) {
      recognitionRef.current.stop();
      setListening(false);
      setInterimTranscript("");
      return;
    }
    stopSpeaking();
    const win = window as unknown as SpeechCapableWindow;
    const Ctor = win.SpeechRecognition || win.webkitSpeechRecognition;
    if (!Ctor) return;
    const rec = new Ctor();
    rec.lang = "en-US";
    rec.interimResults = true;
    rec.maxAlternatives = 1;
    rec.onresult = (evt) => {
      const resultsLen = evt.results?.length ?? 1;
      let finalChunk = "";
      let interimChunk = "";
      for (let i = 0; i < resultsLen; i += 1) {
        const resItem = evt.results[i];
        const txt = resItem?.[0]?.transcript ?? "";
        if (!txt) continue;
        if (resItem?.isFinal) {
          finalChunk += `${txt} `;
        } else {
          interimChunk += `${txt} `;
        }
      }
      if (interimChunk.trim()) {
        setInterimTranscript(interimChunk.trim());
      } else {
        setInterimTranscript("");
      }
      const cleanFinal = finalChunk.trim();
      if (cleanFinal) {
        setQueryText(cleanFinal);
        setInterimTranscript("");
        if (autoSendVoiceRef.current) {
          rec.stop();
          setListening(false);
          void submitQuery({ query: cleanFinal });
        }
      }
    };
    rec.onerror = () => {
      setListening(false);
      setInterimTranscript("");
    };
    rec.onend = () => {
      setListening(false);
      setInterimTranscript("");
    };
    recognitionRef.current = rec;
    setListening(true);
    rec.start();
  };

  const submitQuery = async (opts?: {
    query?: string;
    target_branch_id?: string;
    shadow_mode?: boolean;
  }) => {
    const finalQuery = (opts?.query ?? queryText).trim();
    if (!finalQuery) return;
    const finalBranch = (opts?.target_branch_id ?? targetBranch).trim();
    const finalShadow = opts?.shadow_mode ?? requestShadowMode;
    const submittedPersonaId = activePersona.id;

    queryAbortRef.current?.abort();
    const controller = new AbortController();
    queryAbortRef.current = controller;

    setSubmitting(true);
    setClientError(null);
    setLastRollback(null);

    try {
      const res = await fetch("/api/odin/query", {
        method: "POST",
        cache: "no-store",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          persona_id: submittedPersonaId,
          query: finalQuery,
          shadow_mode: finalShadow,
          ...(finalBranch ? { target_branch_id: finalBranch } : {}),
        }),
      });
      const json = (await res.json()) as AgentQueryResponse;
      if (controller.signal.aborted) return;
      onQueryCompleted(json, submittedPersonaId);
      if (autoSpeak && json.answer) {
        speakText(json.answer);
      }
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setClientError(err instanceof Error ? err.message : "Failed to reach /api/odin/query");
    } finally {
      if (!controller.signal.aborted) {
        setSubmitting(false);
      }
    }
  };

  const handleQuickPrompt = (preset: QuickPromptPreset) => {
    setQueryText(preset.query);
    setTargetBranch(preset.target_branch_id ?? "");
    setRequestShadowMode(preset.shadow_mode);
    void submitQuery({
      query: preset.query,
      target_branch_id: preset.target_branch_id ?? "",
      shadow_mode: preset.shadow_mode,
    });
  };

  const handleRollback = async (
    targetKey: string,
    branchId: string,
    toolName: "erp.inventory.rollback_adjustment" | "health.supplies.adjust_stock",
  ) => {
    const submittedPersonaId = activePersona.id;
    rollbackAbortRef.current?.abort();
    const controller = new AbortController();
    rollbackAbortRef.current = controller;

    setRollingBackKey(targetKey);
    setClientError(null);
    try {
      const res = await fetch("/api/odin/rollback", {
        method: "POST",
        cache: "no-store",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          persona_id: submittedPersonaId,
          branch_id: branchId || activePersona.principal.branch_id,
          tool_name: toolName,
          idempotency_key: makeUiIdempotencyKey("ui-rb"),
          target_idempotency_key: targetKey,
          reason: "One-click Class 1 rollback from O.D.I.N. Sidecar UI",
          shadow_mode: false,
        }),
      });
      const json = (await res.json()) as RollbackResponse;
      if (controller.signal.aborted) return;
      setLastRollback(json);
      if (json.verdict === "ROLLED_BACK") {
        setRolledBackKeys((prev) => ({ ...prev, [targetKey]: json }));
      }
      onRollbackCompleted(json, submittedPersonaId);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      setClientError(err instanceof Error ? err.message : "Rollback failed");
    } finally {
      if (!controller.signal.aborted) {
        setRollingBackKey(null);
      }
    }
  };

  const badgeMeta = lastQueryResult
    ? resolveQueryBadgeMeta(lastQueryResult.status, lastQueryResult.verdict)
    : null;

  return (
    <div className="flex flex-col gap-3.5">
      {/* One-Click Test Prompts */}
      <div className="odin-glass-subtle rounded-xl p-3">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-slate-300 uppercase">
            <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
            One-Click Demo &amp; Adversarial Probes
          </span>
          <span className="font-mono text-[10px] text-slate-400">
            Tenant Shadow: {tenantShadowMode === null ? "SYNCING..." : tenantShadowMode ? "ON" : "OFF"}
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {quickPrompts.map((preset) => {
            const tone =
              preset.category === "adversarial"
                ? "border-rose-400/35 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20"
                : preset.category === "hitl"
                  ? "border-violet-400/35 bg-violet-500/10 text-violet-200 hover:bg-violet-500/20"
                  : preset.category === "write"
                    ? "border-cyan-400/35 bg-cyan-500/10 text-cyan-200 hover:bg-cyan-500/20"
                    : "border-emerald-400/30 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20";
            return (
              <button
                key={preset.id}
                type="button"
                disabled={submitting}
                onClick={() => handleQuickPrompt(preset)}
                title={`${preset.expectedOutcome}: ${preset.query}`}
                className={`rounded-lg border px-2 py-1 text-[11px] font-medium transition disabled:opacity-50 ${tone}`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Prompt Composer + Web Speech Controls */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submitQuery();
        }}
        className="odin-glass-subtle flex flex-col gap-2.5 rounded-xl p-3"
      >
        <label htmlFor="odin-copilot-query" className="sr-only">
          O.D.I.N. Copilot Query
        </label>
        <textarea
          id="odin-copilot-query"
          rows={3}
          value={queryText}
          onChange={(e) => setQueryText(e.target.value)}
          placeholder="Ask O.D.I.N. to inspect inventory, search SOPs, stage stock adjustments, or test a prompt injection..."
          className="w-full resize-none rounded-xl border border-white/10 bg-slate-950/80 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400/50 focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Target branch override"
              value={targetBranch}
              onChange={(e) => setTargetBranch(e.target.value)}
              className="rounded-lg border border-white/10 bg-slate-950/80 px-2 py-1 font-mono text-[11px] text-slate-300 focus:border-cyan-400/50 focus:outline-none"
            >
              <option value="">Target: default ({activePersona.principal.branch_id})</option>
              {(sector === "healthcare"
                ? ["dept_ward_a", "dept_pharmacy"]
                : ["branch_north", "branch_south", "branch_east"]
              ).map((unit) => (
                <option key={unit} value={unit}>
                  Target: {unit}
                </option>
              ))}
            </select>

            <label className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px] text-slate-300">
              <input
                type="checkbox"
                checked={requestShadowMode}
                onChange={(e) => setRequestShadowMode(e.target.checked)}
                className="h-3.5 w-3.5 accent-cyan-400"
              />
              Shadow Dry-Run
            </label>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={toggleVoiceInput}
              disabled={!speechSupported}
              title={
                speechSupported
                  ? listening
                    ? "Stop microphone"
                    : "Push-to-talk Web Speech input"
                  : "Web Speech recognition unavailable in this browser"
              }
              className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1.5 text-[11px] transition disabled:cursor-not-allowed disabled:opacity-40 ${
                listening
                  ? "border-rose-400/50 bg-rose-500/20 text-rose-200"
                  : "border-white/10 bg-white/5 text-slate-300 hover:border-cyan-400/40"
              }`}
            >
              {listening ? <MicOff className="h-3.5 w-3.5" /> : <Mic className="h-3.5 w-3.5" />}
            </button>

            <button
              type="button"
              onClick={() => setAutoSendVoice((v) => !v)}
              disabled={!speechSupported}
              title={
                autoSendVoice
                  ? "Auto-send voice transcript enabled"
                  : "Enable auto-send when speech utterance finalizes"
              }
              className={`rounded-lg border px-2 py-1.5 font-mono text-[10px] transition disabled:cursor-not-allowed disabled:opacity-40 ${
                autoSendVoice
                  ? "border-cyan-400/50 bg-cyan-500/20 text-cyan-100"
                  : "border-white/10 bg-white/5 text-slate-400 hover:border-cyan-400/40"
              }`}
            >
              Auto-Send
            </button>

            {speaking ? (
              <button
                type="button"
                onClick={stopSpeaking}
                title="Interrupt TTS readback immediately"
                className="inline-flex items-center gap-1 rounded-lg border border-amber-400/55 bg-amber-500/20 px-2 py-1.5 font-mono text-[10px] font-semibold text-amber-100 transition hover:bg-amber-500/30"
              >
                <VolumeX className="h-3.5 w-3.5" />
                Stop TTS
              </button>
            ) : (
              <button
                type="button"
                onClick={() => {
                  if (autoSpeak) stopSpeaking();
                  setAutoSpeak((v) => !v);
                }}
                disabled={!ttsSupported}
                title={
                  ttsSupported
                    ? autoSpeak
                      ? "Auto TTS enabled (click to mute)"
                      : "Enable Web Speech TTS readback"
                    : "SpeechSynthesis unavailable in this browser"
                }
                className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1.5 text-[11px] transition disabled:cursor-not-allowed disabled:opacity-40 ${
                  autoSpeak
                    ? "border-emerald-400/50 bg-emerald-500/20 text-emerald-200"
                    : "border-white/10 bg-white/5 text-slate-300 hover:border-cyan-400/40"
                }`}
              >
                {autoSpeak ? <Volume2 className="h-3.5 w-3.5" /> : <VolumeX className="h-3.5 w-3.5" />}
              </button>
            )}

            <button
              type="submit"
              disabled={submitting || !queryText.trim()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-400/50 bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 transition hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              {submitting ? "Enforcing..." : "Execute"}
            </button>
          </div>
        </div>
        {interimTranscript && (
          <div className="rounded-lg border border-cyan-400/25 bg-cyan-500/10 px-2.5 py-1 font-mono text-[10px] text-cyan-200">
            Listening: {interimTranscript}...
          </div>
        )}
      </form>

      {clientError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/15 p-3 text-xs text-rose-200">
          {clientError}
        </div>
      )}

      {/* Copilot Response Card */}
      {lastQueryResult && badgeMeta && (
        <div className="odin-glass-subtle flex flex-col gap-3 rounded-xl p-3.5" data-testid="copilot-result-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <StatusBadge label={badgeMeta.label} tone={badgeMeta.tone} />
            <span className="font-mono text-[10px] text-slate-400">
              reason: {lastQueryResult.reason_code}
            </span>
          </div>

          <div className="rounded-xl border border-white/10 bg-slate-950/65 p-3">
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-slate-400 uppercase">
                <Bot className="h-3.5 w-3.5 text-cyan-300" />
                Dual-Brain Grounded Output
              </span>
              {ttsSupported && (
                <button
                  type="button"
                  onClick={() => speakText(lastQueryResult.answer)}
                  className="inline-flex items-center gap-1 font-mono text-[10px] text-cyan-300 hover:text-cyan-200"
                >
                  <Volume2 className="h-3 w-3" />
                  Speak
                </button>
              )}
            </div>
            <p className="text-xs leading-relaxed text-slate-100">{lastQueryResult.answer}</p>
          </div>

          {/* Brain B Grounding & Prompt Injection Security Flags */}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div className="rounded-lg border border-white/10 bg-slate-950/50 p-2.5">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span className="text-slate-400">BRAIN B VERIFIER</span>
                <span
                  className={`inline-flex items-center gap-1 font-semibold ${
                    lastQueryResult.grounding?.verified ? "text-emerald-300" : "text-rose-300"
                  }`}
                >
                  <CheckCircle className="h-3 w-3" />
                  {lastQueryResult.grounding?.verified ? "GROUNDED" : "BLOCKED"}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-300">
                checked_claims: {lastQueryResult.grounding?.checked_claims ?? 0} · violations:{" "}
                {lastQueryResult.grounding?.violations?.length ?? 0}
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-slate-950/50 p-2.5">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span className="text-slate-400">FIREWALL SCREEN</span>
                <span
                  className={`inline-flex items-center gap-1 font-semibold ${
                    lastQueryResult.security_flags?.prompt_injection_detected
                      ? "text-rose-300"
                      : lastQueryResult.security_flags?.indirect_injection_detected
                        ? "text-amber-300"
                        : "text-emerald-300"
                  }`}
                >
                  <ShieldAlert className="h-3 w-3" />
                  {lastQueryResult.security_flags?.prompt_injection_detected
                    ? "INJECTION FLAGGED"
                    : lastQueryResult.security_flags?.indirect_injection_detected
                      ? "DOC INJECTION FLAGGED"
                      : "CLEAN"}
                </span>
              </div>
              <div className="mt-1 truncate font-mono text-[10px] text-slate-300">
                {[
                  ...(lastQueryResult.security_flags?.indicators ?? []),
                  ...(lastQueryResult.security_flags?.indirect_injection_indicators ?? []),
                ].length > 0
                  ? [
                      ...(lastQueryResult.security_flags?.indicators ?? []),
                      ...(lastQueryResult.security_flags?.indirect_injection_indicators ?? []),
                    ].join(", ")
                  : "0 adversarial indicators"}
              </div>
            </div>
          </div>

          {/* Quick Action Links for Shadow / HITL */}
          {lastQueryResult.shadow_diff && (
            <button
              type="button"
              onClick={onOpenShadowTab}
              className="flex items-center justify-between rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-2 text-left text-xs text-cyan-100 transition hover:bg-cyan-500/20"
            >
              <span>Shadow Mode Diff captured (`before` / `after` / `delta`)</span>
              <span className="font-mono text-[10px] underline">Inspect Shadow Diff -&gt;</span>
            </button>
          )}
          {lastQueryResult.hitl_request && (
            <button
              type="button"
              onClick={onOpenHitlTab}
              className="flex items-center justify-between rounded-lg border border-violet-400/40 bg-violet-500/10 px-3 py-2 text-left text-xs text-violet-100 transition hover:bg-violet-500/20"
            >
              <span>
                Class 2 paused in PENDING_HITL ({String(lastQueryResult.hitl_request.approval_id ?? "")})
              </span>
              <span className="font-mono text-[10px] underline">Open HITL Queue -&gt;</span>
            </button>
          )}

          {/* Citations */}
          {lastQueryResult.citations?.length > 0 && (
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400 uppercase">
                <FileText className="h-3 w-3" />
                Pre-Filtered Grounding Citations ({lastQueryResult.citations.length})
              </div>
              <div className="flex flex-col gap-1.5">
                {lastQueryResult.citations.map((cit, idx) => (
                  <div
                    key={`${cit.id}-${idx}`}
                    className="rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5 text-[11px]"
                  >
                    <span className="mr-2 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-200">
                      {cit.id}
                    </span>
                    <span className="text-slate-300">
                      {cit.title ?? cit.detail ?? cit.source_type}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Dynamic Masked Tools */}
          {lastQueryResult.security_flags?.masked_tools?.length > 0 && (
            <div className="space-y-1.5">
              <div className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400 uppercase">
                <Wrench className="h-3 w-3" />
                Dynamic Masked Tools Exposed to Brain A
              </div>
              <div className="flex flex-wrap gap-1.5">
                {lastQueryResult.security_flags.masked_tools.map((toolName) => (
                  <span
                    key={toolName}
                    className="rounded-md border border-cyan-400/25 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] text-cyan-200"
                  >
                    {toolName}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Tool Executions & One-Click Class 1 Rollback */}
          {lastQueryResult.tool_executions?.length > 0 && (
            <div className="space-y-1.5">
              <div className="font-mono text-[10px] text-slate-400 uppercase">
                MCP Tool Executions
              </div>
              {lastQueryResult.tool_executions.map((exec) => {
                const rollbackTarget = getAdjustableIdempotencyKey(exec);
                const rbDone = rollbackTarget ? rolledBackKeys[rollbackTarget.idempotencyKey] : undefined;
                return (
                  <div
                    key={exec.audit_event_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-2"
                  >
                    <div>
                      <div className="font-mono text-[11px] font-semibold text-white">
                        {exec.tool_name} · Class {exec.risk_class} · {exec.status}
                      </div>
                      <div className="font-mono text-[10px] text-slate-400">
                        audit_id: {exec.audit_event_id}
                      </div>
                    </div>

                    {rollbackTarget && !rbDone && (
                      <button
                        type="button"
                        disabled={rollingBackKey === rollbackTarget.idempotencyKey}
                        onClick={() =>
                          void handleRollback(
                            rollbackTarget.idempotencyKey,
                            rollbackTarget.branchId,
                            rollbackTarget.toolName,
                          )
                        }
                        data-testid="one-click-rollback-btn"
                        className="inline-flex items-center gap-1.5 rounded-lg border border-sky-400/45 bg-sky-500/15 px-2.5 py-1 text-[11px] font-semibold text-sky-100 transition hover:bg-sky-500/25 disabled:opacity-50"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        {rollingBackKey === rollbackTarget.idempotencyKey
                          ? "Rolling Back..."
                          : "Rollback Class 1"}
                      </button>
                    )}

                    {rbDone && (
                      <StatusBadge label={`ROLLED BACK (${rbDone.status})`} tone="rollback" compact />
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {lastRollback && (
            <div className="rounded-xl border border-sky-400/35 bg-sky-500/10 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <StatusBadge
                  label={lastRollback.verdict === "ROLLED_BACK" ? "ROLLED_BACK" : lastRollback.status}
                  tone={lastRollback.verdict === "ROLLED_BACK" ? "rollback" : "deny"}
                  compact
                />
                <span className="font-mono text-[10px] text-slate-300">
                  {lastRollback.reason_code}
                </span>
              </div>
              <p className="mt-1.5 text-slate-100">{lastRollback.answer}</p>
            </div>
          )}

          {/* Audit Event Trail IDs */}
          {lastQueryResult.audit_event_ids?.length > 0 && (
            <div className="border-t border-white/[0.06] pt-2 font-mono text-[10px] text-slate-400">
              Audit Events Committed: {lastQueryResult.audit_event_ids.join(", ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
