import type { AuditEventType, AuditVerdict, KnownToolName, RiskClass } from "@odin/contracts";

export interface RiskGateErrorOptions {
  readonly statusCode: 400 | 401 | 403 | 404 | 409 | 422 | 503;
  readonly errorCode: string;
  readonly message: string;
  readonly auditEventType?: AuditEventType;
  readonly auditVerdict?: AuditVerdict;
  readonly toolName?: KnownToolName | string | null;
  readonly riskClass?: RiskClass | null;
  readonly hitlApprovalId?: string | null;
  readonly details?: Record<string, unknown>;
}

export class RiskGateError extends Error {
  readonly statusCode: 400 | 401 | 403 | 404 | 409 | 422 | 503;
  readonly errorCode: string;
  readonly auditEventType: AuditEventType;
  readonly auditVerdict: AuditVerdict;
  readonly toolName: KnownToolName | string | null;
  readonly riskClass: RiskClass | null;
  readonly hitlApprovalId: string | null;
  readonly details: Record<string, unknown>;
  auditEventId: string | null = null;

  constructor(opts: RiskGateErrorOptions) {
    super(opts.message);
    this.statusCode = opts.statusCode;
    this.errorCode = opts.errorCode;
    this.auditEventType = opts.auditEventType ?? "SECURITY_VIOLATION";
    this.auditVerdict = opts.auditVerdict ?? "DENY";
    this.toolName = opts.toolName ?? null;
    this.riskClass = opts.riskClass ?? null;
    this.hitlApprovalId = opts.hitlApprovalId ?? null;
    this.details = opts.details ?? {};
  }
}
