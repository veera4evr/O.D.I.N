"use client";

import {
  AlertTriangle,
  Eye,
  FileSpreadsheet,
  FileUp,
  Lock,
  ShieldAlert,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { useRef, useState } from "react";
import type {
  DataClassification,
  DocumentsIngestResponse,
  PersonaId,
  PersonaPreset,
  Tier,
} from "@/lib/types";
import { resolveQueryBadgeMeta, StatusBadge } from "./status-badge";

interface DocumentsIngestPanelProps {
  readonly activePersona: PersonaPreset;
  readonly tenantShadowMode: boolean | null;
  readonly lastIngestResult: DocumentsIngestResponse | null;
  readonly onIngestCompleted: (res: DocumentsIngestResponse, sourcePersonaId: PersonaId) => void;
  readonly onInspectDiff: (diff: Record<string, unknown>, label: string) => void;
}

const TIER_CLASSIFICATION_OPTIONS: ReadonlyArray<{
  readonly tier: Tier;
  readonly classification: DataClassification;
  readonly label: string;
}> = [
  { tier: 1, classification: "operational", label: "Tier 1 · Operational SOP" },
  {
    tier: 2,
    classification: "branch_confidential",
    label: "Tier 2 · Branch Confidential",
  },
  { tier: 3, classification: "hq_restricted", label: "Tier 3 · HQ Restricted" },
];

const ACCEPTED_EXTENSIONS = ".pdf,.csv,.xlsx,.txt,.md";

function makeIngestIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `ui-doc-${crypto.randomUUID()}`;
  }
  return `ui-doc-${Date.now()}`;
}

export function DocumentsIngestPanel(props: DocumentsIngestPanelProps) {
  const defaultTier = props.activePersona.principal.tier;
  const fallbackOption: {
    readonly tier: Tier;
    readonly classification: DataClassification;
    readonly label: string;
  } = {
    tier: 2,
    classification: "branch_confidential",
    label: "Tier 2 · Branch Confidential",
  };
  const defaultOption =
    TIER_CLASSIFICATION_OPTIONS.find((opt) => opt.tier === defaultTier) ?? fallbackOption;

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [targetTier, setTargetTier] = useState<Tier>(defaultOption.tier);
  const [classification, setClassification] = useState<DataClassification>(
    defaultOption.classification,
  );
  const [targetBranch, setTargetBranch] = useState<string>("");
  const [docCodePrefix, setDocCodePrefix] = useState<string>("");
  const [shadowMode, setShadowMode] = useState<boolean>(props.tenantShadowMode ?? true);
  const [submitting, setSubmitting] = useState(false);
  const [clientError, setClientError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleFilePicked = (file: File | null) => {
    setClientError(null);
    if (!file) {
      setSelectedFile(null);
      return;
    }
    if (file.size > 5_242_880) {
      setClientError("Selected file exceeds 5 MB (5,242,880 byte) upload limit.");
      return;
    }
    setSelectedFile(file);
  };

  const handleSelectTierOption = (val: string) => {
    const num = Number(val) as Tier;
    const match = TIER_CLASSIFICATION_OPTIONS.find((opt) => opt.tier === num);
    if (match) {
      setTargetTier(match.tier);
      setClassification(match.classification);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) return;

    const submittedPersonaId = props.activePersona.id;
    setSubmitting(true);
    setClientError(null);

    try {
      const form = new FormData();
      form.append("file", selectedFile, selectedFile.name);
      form.append("persona_id", submittedPersonaId);
      form.append("required_tier", String(targetTier));
      form.append("classification", classification);
      form.append("shadow_mode", shadowMode ? "true" : "false");
      form.append("idempotency_key", makeIngestIdempotencyKey());
      form.append("reason", "Multimodal document ingestion via O.D.I.N. Sidecar");
      if (targetBranch.trim()) {
        form.append("target_branch_id", targetBranch.trim());
      }
      if (docCodePrefix.trim()) {
        form.append("doc_code_prefix", docCodePrefix.trim());
      }

      const res = await fetch("/api/odin/documents/ingest", {
        method: "POST",
        cache: "no-store",
        body: form,
      });
      const json = (await res.json()) as DocumentsIngestResponse;
      props.onIngestCompleted(json, submittedPersonaId);
    } catch (err) {
      setClientError(
        err instanceof Error ? err.message : "Failed to upload file to /api/odin/documents/ingest",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const result = props.lastIngestResult;
  const badgeMeta = result ? resolveQueryBadgeMeta(result.status, result.verdict) : null;

  return (
    <div className="flex flex-col gap-3.5" data-testid="documents-ingest-panel">
      {/* Zero-Trust Ingestion Header */}
      <div className="odin-glass-subtle rounded-xl p-3">
        <div className="flex items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-cyan-200 uppercase">
            <FileSpreadsheet className="h-3.5 w-3.5 text-cyan-300" />
            Zero-Trust Knowledge Ingestion (Class 1)
          </div>
          <span className="rounded-md border border-white/10 bg-slate-950/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
            5 MB · 384-d pgvector
          </span>
        </div>
        <p className="mt-1 text-[11px] text-slate-400">
          Upload <span className="font-mono text-slate-200">.pdf, .csv, .xlsx, .txt, .md</span>. Tier 1
          is blocked (<span className="font-mono text-rose-300">403</span>); Tier 2 cannot escalate to
          Tier 3 or write cross-branch.
        </p>
      </div>

      {/* Upload Form */}
      <form onSubmit={(e) => void handleSubmit(e)} className="odin-glass-subtle flex flex-col gap-3 rounded-xl p-3">
        {/* Dropzone */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            handleFilePicked(e.dataTransfer.files?.[0] ?? null);
          }}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          data-testid="docs-dropzone"
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-3 py-5 text-center transition ${
            dragging
              ? "border-cyan-400 bg-cyan-500/15"
              : "border-white/15 bg-slate-950/55 hover:border-cyan-400/50 hover:bg-slate-950/80"
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept={ACCEPTED_EXTENSIONS}
            data-testid="docs-file-input"
            onChange={(e) => handleFilePicked(e.target.files?.[0] ?? null)}
            className="hidden"
          />
          <UploadCloud className="mb-1.5 h-6 w-6 text-cyan-300" />
          {selectedFile ? (
            <div className="flex flex-col items-center gap-1">
              <span className="font-mono text-xs font-semibold text-white">
                {selectedFile.name}
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                {(selectedFile.size / 1024).toFixed(1)} KB · click or drop to replace
              </span>
            </div>
          ) : (
            <div className="space-y-0.5">
              <div className="text-xs font-medium text-slate-200">
                Drop ERP policy PDF, CSV, or XLSX here
              </div>
              <div className="font-mono text-[10px] text-slate-400">
                Magic-byte checked · .xlsm &amp; executables rejected
              </div>
            </div>
          )}
        </div>

        {selectedFile && (
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setSelectedFile(null)}
              className="inline-flex items-center gap-1 font-mono text-[10px] text-slate-400 hover:text-rose-300"
            >
              <Trash2 className="h-3 w-3" />
              Clear file
            </button>
          </div>
        )}

        {/* Tier & Branch Controls */}
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-[10px] font-mono text-slate-300">
            REQUIRED TIER &amp; CLASSIFICATION
            <select
              aria-label="Required tier and classification"
              value={String(targetTier)}
              onChange={(e) => handleSelectTierOption(e.target.value)}
              data-testid="docs-tier-select"
              className="rounded-lg border border-white/10 bg-slate-950/85 px-2 py-1.5 font-mono text-[11px] text-slate-200 focus:border-cyan-400/50 focus:outline-none"
            >
              {TIER_CLASSIFICATION_OPTIONS.map((opt) => (
                <option key={opt.tier} value={String(opt.tier)}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-[10px] font-mono text-slate-300">
            TARGET BRANCH
            <select
              aria-label="Document target branch"
              value={targetBranch}
              onChange={(e) => setTargetBranch(e.target.value)}
              data-testid="docs-branch-select"
              className="rounded-lg border border-white/10 bg-slate-950/85 px-2 py-1.5 font-mono text-[11px] text-slate-200 focus:border-cyan-400/50 focus:outline-none"
            >
              <option value="">default ({props.activePersona.principal.branch_id})</option>
              {(props.activePersona.sector === "healthcare"
                ? ["dept_ward_a", "dept_pharmacy"]
                : ["branch_north", "branch_south", "branch_east"]
              ).map((unit) => (
                <option key={unit} value={unit}>
                  {unit}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <input
            type="text"
            value={docCodePrefix}
            onChange={(e) => setDocCodePrefix(e.target.value)}
            placeholder="Optional doc prefix (e.g. DOC-Q4)"
            aria-label="Optional document code prefix"
            className="min-w-[170px] flex-1 rounded-lg border border-white/10 bg-slate-950/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-cyan-400/50 focus:outline-none"
          />

          <label className="inline-flex cursor-pointer items-center gap-1.5 font-mono text-[11px] text-slate-300">
            <input
              type="checkbox"
              checked={shadowMode}
              onChange={(e) => setShadowMode(e.target.checked)}
              data-testid="docs-shadow-toggle"
              className="h-3.5 w-3.5 accent-cyan-400"
            />
            Shadow Dry-Run
          </label>

          <button
            type="submit"
            disabled={submitting || !selectedFile}
            data-testid="docs-ingest-submit"
            className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-400/50 bg-cyan-500/20 px-3 py-1.5 text-xs font-semibold text-cyan-100 transition hover:bg-cyan-500/30 disabled:opacity-45"
          >
            <FileUp className="h-3.5 w-3.5" />
            {submitting ? "Ingesting..." : shadowMode ? "Preview Ingest" : "Live Ingest"}
          </button>
        </div>
      </form>

      {clientError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/15 p-3 text-xs text-rose-200">
          {clientError}
        </div>
      )}

      {/* Ingestion Result / Lockout / Shadow Preview Table */}
      {result && badgeMeta && (
        <div className="odin-glass-subtle flex flex-col gap-3 rounded-xl p-3.5" data-testid="docs-ingest-result">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <StatusBadge label={badgeMeta.label} tone={badgeMeta.tone} />
              <span className="font-mono text-[11px] text-slate-300">{result.reason_code}</span>
            </div>
            {result.simulated && (
              <span className="inline-flex items-center gap-1 rounded-md border border-cyan-400/35 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-200">
                <Eye className="h-3 w-3" />
                SIMULATED — ZERO LIVE MUTATION
              </span>
            )}
          </div>

          {result.verdict === "DENY" && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-400/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-100">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" />
              <div>
                <div className="font-semibold">Fail-Closed 403 Policy Lockout</div>
                <p className="mt-0.5 text-[11px] text-rose-200">
                  {result.answer || result.message}
                </p>
              </div>
            </div>
          )}

          {result.verdict !== "DENY" && (
            <p className="text-xs leading-relaxed text-slate-100">
              {result.answer || result.message}
            </p>
          )}

          {result.indirect_injection_detected && (
            <div className="flex items-start gap-2 rounded-lg border border-amber-400/45 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-100">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
              <div>
                <div className="font-semibold">
                  Indirect Prompt Injection Flagged &amp; Quarantined
                </div>
                <div className="font-mono text-[10px] text-amber-200/90">
                  Indicators: {(result.injection_indicators ?? []).join(", ")} · Content stored strictly as
                  passive data (write execution blocked).
                </div>
              </div>
            </div>
          )}

          {/* Metadata Summary */}
          {result.chunk_count > 0 && (
            <div className="grid grid-cols-3 gap-2 font-mono text-[10px]">
              <div className="rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5">
                <div className="text-slate-400">PREFIX</div>
                <div className="truncate text-cyan-200">{result.doc_code_prefix ?? "—"}</div>
              </div>
              <div className="rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5">
                <div className="text-slate-400">CHUNKS / BATCHES</div>
                <div className="text-slate-100">
                  {result.chunk_count} / {result.batch_count}
                </div>
              </div>
              <div className="rounded-lg border border-white/10 bg-slate-950/60 px-2.5 py-1.5">
                <div className="text-slate-400">TIER / CLASS</div>
                <div className="truncate text-emerald-200">
                  T{result.required_tier ?? "?"} · {result.classification ?? "—"}
                </div>
              </div>
            </div>
          )}

          {/* Sample Chunks Preview Table */}
          {result.sample_chunks?.length > 0 && (
            <div className="overflow-hidden rounded-lg border border-white/10 bg-slate-950/65">
              <div className="flex items-center justify-between border-b border-white/10 px-2.5 py-1.5 font-mono text-[10px] text-slate-400 uppercase">
                <span>Parsed Chunks ({result.sample_chunks.length} shown)</span>
                {result.shadow_diff && (
                  <button
                    type="button"
                    onClick={() =>
                      props.onInspectDiff(
                        result.shadow_diff!,
                        `Docs Ingest Shadow (${result.doc_code_prefix ?? "upload"})`,
                      )
                    }
                    className="text-cyan-300 underline hover:text-cyan-200"
                  >
                    Inspect Full Diff -&gt;
                  </button>
                )}
              </div>
              <div className="divide-y divide-white/[0.06]">
                {result.sample_chunks.map((chunk) => (
                  <div key={chunk.doc_code} className="px-2.5 py-2 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-emerald-200">
                        {chunk.doc_code}
                      </span>
                      {chunk.injection_flagged && (
                        <span className="inline-flex items-center gap-1 rounded bg-amber-500/20 px-1.5 py-0.5 font-mono text-[9px] text-amber-200">
                          <AlertTriangle className="h-2.5 w-2.5" />
                          INJECTION FLAGGED
                        </span>
                      )}
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] text-slate-300">
                      {chunk.content_preview}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.audit_event_ids?.length > 0 && (
            <div className="border-t border-white/[0.06] pt-2 font-mono text-[10px] text-slate-400">
              Audit Events Committed: {result.audit_event_ids.join(", ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
