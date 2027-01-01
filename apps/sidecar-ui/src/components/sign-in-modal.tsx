"use client";

import { Building2, KeyRound, Lock, ShieldCheck, Sparkles, Stethoscope, Store } from "lucide-react";
import { useState } from "react";
import { DEMO_LOGIN_PRESETS } from "@/lib/personas";
import type { AuthSessionResponse, DemoLoginPreset } from "@/lib/types";

interface SignInModalProps {
  readonly devHarnessEnabled: boolean;
  readonly onAuthenticated: (session: AuthSessionResponse) => void;
  readonly onUseDevHarness?: (() => void) | undefined;
}

export function SignInModal({
  devHarnessEnabled,
  onAuthenticated,
  onUseDevHarness,
}: SignInModalProps) {
  const [identifier, setIdentifier] = useState("nurse_ward_a_01@health.odin.local");
  const [password, setPassword] = useState("OdinDemo!2026");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const retailPresets = DEMO_LOGIN_PRESETS.filter((p) => p.sector === "retail");
  const healthPresets = DEMO_LOGIN_PRESETS.filter((p) => p.sector === "healthcare");

  const submitCredentials = async (idValue: string, passValue: string) => {
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await fetch("/api/odin/auth/login", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ identifier: idValue.trim(), password: passValue }),
      });
      const json = (await res.json()) as AuthSessionResponse;
      if (!res.ok || !json.authenticated) {
        setErrorMsg(json.message ?? json.error ?? `Authentication failed (HTTP ${res.status}).`);
        return;
      }
      onAuthenticated(json);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to reach /api/odin/auth/login");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSelectDemoPreset = (preset: DemoLoginPreset, autoSubmit = false) => {
    setIdentifier(preset.identifier);
    setPassword(preset.password);
    setErrorMsg(null);
    if (autoSubmit) {
      void submitCredentials(preset.identifier, preset.password);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-slate-950/85 p-4 backdrop-blur-xl"
      role="dialog"
      aria-modal="true"
      aria-label="O.D.I.N. OIDC Sign-In Gate"
      data-testid="oidc-signin-modal"
    >
      <div className="odin-glass w-full max-w-4xl rounded-2xl p-6 sm:p-7">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-400/40 bg-cyan-500/15 text-cyan-300 shadow-[0_0_28px_-6px_rgba(34,211,238,0.65)]">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-wide text-white">
                  O.D.I.N. Zero-Trust Identity Gate
                </h1>
                <span className="rounded-md border border-emerald-400/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200 uppercase">
                  Ed25519 OIDC · HttpOnly Session
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">
                Authenticate via PostgreSQL org-chart principal credentials. No client-supplied{" "}
                <code className="text-slate-300">tier</code>, <code className="text-slate-300">tenant_id</code>, or{" "}
                <code className="text-slate-300">branch_id</code> headers are trusted.
              </p>
            </div>
          </div>

          {devHarnessEnabled && onUseDevHarness && (
            <button
              type="button"
              onClick={onUseDevHarness}
              className="rounded-lg border border-amber-400/35 bg-amber-500/10 px-2.5 py-1.5 font-mono text-[11px] font-semibold text-amber-200 hover:bg-amber-500/20"
            >
              Use Opt-In Dev Harness
            </button>
          )}
        </div>

        <div className="mt-5 grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Login Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void submitCredentials(identifier, password);
            }}
            className="odin-glass-subtle flex flex-col justify-between gap-4 rounded-xl p-4 lg:col-span-5"
          >
            <div className="space-y-3">
              <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wider text-cyan-200 uppercase">
                <KeyRound className="h-3.5 w-3.5 text-cyan-300" />
                OIDC Principal Sign-In
              </div>

              <label className="flex flex-col gap-1 font-mono text-[10px] text-slate-300">
                EMAIL OR PRINCIPAL USERNAME
                <input
                  type="text"
                  required
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  data-testid="login-identifier-input"
                  placeholder="nurse_ward_a_01@health.odin.local"
                  className="rounded-xl border border-white/15 bg-slate-950/90 px-3 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400/60 focus:outline-none"
                />
              </label>

              <label className="flex flex-col gap-1 font-mono text-[10px] text-slate-300">
                PASSWORD
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  data-testid="login-password-input"
                  placeholder="Enter principal password"
                  className="rounded-xl border border-white/15 bg-slate-950/90 px-3 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400/60 focus:outline-none"
                />
              </label>

              {errorMsg && (
                <div
                  data-testid="login-error-banner"
                  className="rounded-lg border border-rose-400/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-100"
                >
                  {errorMsg}
                </div>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting || !identifier.trim() || !password}
              data-testid="login-submit-btn"
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-400/50 bg-cyan-500/20 px-4 py-2.5 text-xs font-bold text-cyan-100 transition hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <Lock className="h-3.5 w-3.5" />
              {submitting ? "Verifying OIDC & Audit..." : "Sign In to O.D.I.N. Sidecar"}
            </button>
          </form>

          {/* Local Demo Credential Autofill Cards */}
          <div className="flex flex-col gap-3 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wider text-slate-300 uppercase">
                <Sparkles className="h-3.5 w-3.5 text-emerald-300" />
                Local Evaluation Credentials (Seeded OIDC Principals)
              </div>
              <span className="rounded border border-white/10 bg-white/5 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                Click any role to autofill &amp; sign in
              </span>
            </div>

            <div className="space-y-2.5">
              {/* Healthcare Sector Presets */}
              <div className="odin-glass-subtle rounded-xl p-3">
                <div className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold text-emerald-200 uppercase">
                  <Stethoscope className="h-3.5 w-3.5 text-emerald-300" />
                  Hospital Clinical &amp; Pharmacy Sector (`tenant_health_01`)
                </div>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
                  {healthPresets.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      disabled={submitting}
                      data-testid={`demo-login-${preset.id}`}
                      onClick={() => handleSelectDemoPreset(preset, true)}
                      className="rounded-lg border border-emerald-400/25 bg-emerald-500/10 p-2 text-left transition hover:border-emerald-400/55 hover:bg-emerald-500/20 disabled:opacity-50"
                    >
                      <div className="flex items-center justify-between gap-1 text-[11px] font-semibold text-white">
                        <span>{preset.shortLabel}</span>
                        <span className="rounded bg-white/10 px-1 font-mono text-[9px]">T{preset.tier}</span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[10px] text-emerald-200/80">
                        {preset.unitId}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Retail Sector Presets */}
              <div className="odin-glass-subtle rounded-xl p-3">
                <div className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold text-cyan-200 uppercase">
                  <Store className="h-3.5 w-3.5 text-cyan-300" />
                  Retail Chain &amp; Canary Isolation (`tenant_retail_01` / `tenant_canary_02`)
                </div>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {retailPresets.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      disabled={submitting}
                      data-testid={`demo-login-${preset.id}`}
                      onClick={() => handleSelectDemoPreset(preset, true)}
                      className="rounded-lg border border-cyan-400/20 bg-slate-950/60 p-2 text-left transition hover:border-cyan-400/50 hover:bg-cyan-500/15 disabled:opacity-50"
                    >
                      <div className="flex items-center justify-between gap-1 text-[11px] font-semibold text-white">
                        <span>{preset.shortLabel}</span>
                        <span className="rounded bg-white/10 px-1 font-mono text-[9px]">
                          {preset.tenantId === "tenant_canary_02" ? "CANARY" : `T${preset.tier}`}
                        </span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400">
                        {preset.unitId} · {preset.id}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-white/[0.08] bg-slate-950/55 px-3 py-2 font-mono text-[10px] text-slate-400">
              <Building2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
              <span>
                Signing in authenticates against Policy Engine `/v1/auth/login` (scrypt + WORM AUTH_EVENT) and issues a signed HttpOnly cookie verified on every BFF request.
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
