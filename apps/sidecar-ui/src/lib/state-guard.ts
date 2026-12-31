import type { PersonaId, PersonaPreset } from "./types";

export type ScopedChannel = "workspace" | "hitl" | "audit" | "health";

export interface IdentityGuardContext {
  readonly personaId: PersonaId;
  readonly tenantId: string | null;
  readonly inspectBranchId?: string;
}

export interface PrincipalBoundPayload {
  readonly served_for_persona_id?: string | null;
  readonly served_for_tenant_id?: string | null;
  readonly inspect_branch_id?: string | null;
}

/**
 * Fail-closed gate verifying an async BFF payload belongs strictly to the
 * currently active request sequence, non-aborted signal, and active persona/tenant.
 */
export function shouldCommitScopedResponse<T extends PrincipalBoundPayload>(params: {
  readonly requestSeq: number;
  readonly latestSeq: number;
  readonly signalAborted: boolean;
  readonly expected: IdentityGuardContext;
  readonly payload: T | null | undefined;
  readonly checkBranch?: boolean;
}): boolean {
  if (params.signalAborted) {
    return false;
  }
  if (params.requestSeq !== params.latestSeq) {
    return false;
  }
  if (!params.payload) {
    return false;
  }
  if (params.payload.served_for_persona_id !== params.expected.personaId) {
    return false;
  }
  if (
    params.expected.tenantId !== null &&
    params.payload.served_for_tenant_id !== params.expected.tenantId
  ) {
    return false;
  }
  if (
    params.checkBranch === true &&
    params.expected.inspectBranchId !== undefined &&
    params.payload.inspect_branch_id !== params.expected.inspectBranchId
  ) {
    return false;
  }
  return true;
}

/**
 * Render-time principal lock refusing to surface any payload whose bound
 * persona or tenant mismatches the active UI identity.
 */
export function selectSafePayload<T extends PrincipalBoundPayload>(
  payload: T | null,
  activePersona: PersonaPreset,
  expectedInspectBranch?: string,
): T | null {
  if (!payload) {
    return null;
  }
  if (payload.served_for_persona_id !== activePersona.id) {
    return null;
  }
  if (
    activePersona.principal.tenant_id !== null &&
    payload.served_for_tenant_id !== activePersona.principal.tenant_id
  ) {
    return null;
  }
  if (
    expectedInspectBranch !== undefined &&
    payload.inspect_branch_id !== expectedInspectBranch
  ) {
    return null;
  }
  return payload;
}

export interface ChannelFetchTicket {
  readonly seq: number;
  readonly controller: AbortController;
  readonly signal: AbortSignal;
}

/**
 * Coordinates per-channel AbortControllers and monotonic request sequence IDs
 * so rapid persona/branch switching cancels and discards stale in-flight fetches.
 */
export class ScopedFetchManager {
  private readonly seqs: Record<ScopedChannel, number> = {
    workspace: 0,
    hitl: 0,
    audit: 0,
    health: 0,
  };

  private readonly controllers: Partial<Record<ScopedChannel, AbortController>> = {};

  beginScopeReset(channels: readonly ScopedChannel[] = ["workspace", "hitl", "audit", "health"]): void {
    for (const channel of channels) {
      this.abortChannel(channel);
      this.seqs[channel] += 1;
    }
  }

  abortChannel(channel: ScopedChannel): void {
    const active = this.controllers[channel];
    if (active && !active.signal.aborted) {
      active.abort();
    }
    delete this.controllers[channel];
  }

  abortAll(): void {
    this.abortChannel("workspace");
    this.abortChannel("hitl");
    this.abortChannel("audit");
    this.abortChannel("health");
  }

  startChannelFetch(channel: ScopedChannel): ChannelFetchTicket {
    this.abortChannel(channel);
    const nextSeq = this.seqs[channel] + 1;
    this.seqs[channel] = nextSeq;
    const controller = new AbortController();
    this.controllers[channel] = controller;
    return {
      seq: nextSeq,
      controller,
      signal: controller.signal,
    };
  }

  getLatestSeq(channel: ScopedChannel): number {
    return this.seqs[channel];
  }

  canCommit<T extends PrincipalBoundPayload>(params: {
    readonly channel: ScopedChannel;
    readonly ticket: ChannelFetchTicket;
    readonly expected: IdentityGuardContext;
    readonly payload: T | null | undefined;
    readonly checkBranch?: boolean;
  }): boolean {
    return shouldCommitScopedResponse({
      requestSeq: params.ticket.seq,
      latestSeq: this.seqs[params.channel],
      signalAborted: params.ticket.signal.aborted,
      expected: params.expected,
      payload: params.payload,
      ...(params.checkBranch !== undefined ? { checkBranch: params.checkBranch } : {}),
    });
  }
}
