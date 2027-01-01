import type { Server } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PostgresAuditWriter, type AuditWriter } from "./audit/audit-writer.js";
import { OidcIdentityProvider } from "./auth/oidc-idp.js";
import { loadPolicyEngineBundle } from "./config/env.js";
import {
  PostgresTenantPolicyRepository,
  TenantPolicyStore,
  type TenantPolicyRepository,
} from "./evaluator/tenant-policy.js";
import { createPolicyEngineServer } from "./server/app.js";
import { OboTokenIssuer } from "./tokens/obo-issuer.js";

export * from "./audit/audit-writer.js";
export * from "./auth/oidc-idp.js";
export * from "./auth/password.js";
export * from "./evaluator/policy-evaluator.js";
export * from "./evaluator/request-validators.js";
export * from "./evaluator/tenant-policy.js";
export * from "./evaluator/types.js";
export * from "./server/app.js";
export * from "./tokens/obo-issuer.js";

export interface PolicyEngineRuntime {
  readonly server: Server;
  readonly tenantStore: TenantPolicyStore;
  readonly tenantRepository: TenantPolicyRepository;
  readonly oidcIdp: OidcIdentityProvider;
  readonly tokenIssuer: OboTokenIssuer;
  readonly auditWriter: AuditWriter;
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

/**
 * Initializes the Policy Engine runtime without returning or exporting any raw private key material.
 */
export function createPolicyEngineRuntime(options?: {
  policyEnvPath?: string;
  rootEnvPath?: string;
  databaseAppUrlOverride?: string;
  auditWriterOverride?: AuditWriter;
  tenantRepositoryOverride?: TenantPolicyRepository;
  hostOverride?: string;
  portOverride?: number;
  shadowModeDefaultOverride?: boolean;
}): PolicyEngineRuntime {
  const bundleOptions: {
    policyEnvPath?: string;
    rootEnvPath?: string;
    databaseAppUrlOverride?: string;
  } = {};
  if (options?.policyEnvPath !== undefined) {
    bundleOptions.policyEnvPath = options.policyEnvPath;
  }
  if (options?.rootEnvPath !== undefined) {
    bundleOptions.rootEnvPath = options.rootEnvPath;
  }
  if (options?.databaseAppUrlOverride !== undefined) {
    bundleOptions.databaseAppUrlOverride = options.databaseAppUrlOverride;
  }

  const bundle = loadPolicyEngineBundle(bundleOptions);
  const shadowModeDefault =
    options?.shadowModeDefaultOverride ?? bundle.config.shadowModeDefault;
  const tenantStore = new TenantPolicyStore(
    shadowModeDefault,
    undefined,
    bundle.config.requireRegisteredPrincipal,
  );
  const tenantRepository =
    options?.tenantRepositoryOverride ??
    new PostgresTenantPolicyRepository(bundle.config.databaseAppUrl, {
      requireRegisteredPrincipal: bundle.config.requireRegisteredPrincipal,
    });
  const oidcIdp = new OidcIdentityProvider(bundle);
  const tokenIssuer = new OboTokenIssuer(bundle);
  const auditWriter =
    options?.auditWriterOverride ?? new PostgresAuditWriter(bundle.config.databaseAppUrl);

  const server = createPolicyEngineServer({
    tenantStore,
    tenantRepository,
    oidcIdp,
    tokenIssuer,
    auditWriter,
  });

  const host = options?.hostOverride ?? bundle.config.host;
  const port = options?.portOverride ?? bundle.config.port;

  return {
    server,
    tenantStore,
    tenantRepository,
    oidcIdp,
    tokenIssuer,
    auditWriter,
    host,
    port,
    async close(): Promise<void> {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await tenantRepository.close();
      await auditWriter.close();
    },
  };
}

const __filename = fileURLToPath(import.meta.url);
const isCli = process.argv[1] && path.resolve(process.argv[1]) === __filename;

if (isCli) {
  const runtime = createPolicyEngineRuntime();
  runtime.auditWriter
    .verifyHealth()
    .then((health) => {
      const keyMeta = runtime.tokenIssuer.getPublicKeyMetadata();
      runtime.server.listen(runtime.port, runtime.host, () => {
        console.log(
          JSON.stringify({
            service: "policy-engine",
            status: "listening",
            host: runtime.host,
            port: runtime.port,
            kid: keyMeta.kid,
            db_role: health.role,
          }),
        );
      });
    })
    .catch((err) => {
      console.error(
        "POLICY_ENGINE_BOOT_FAILED:",
        err instanceof Error ? err.message : String(err),
      );
      process.exitCode = 1;
    });
}
