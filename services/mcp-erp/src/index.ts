import type { Server } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadMcpErpConfig } from "./config/env.js";
import { createMcpErpServer } from "./server/app.js";
import { RlsPostgresStore, type AuditHook } from "./store/rls-db.js";

export * from "./adapters/adapter-registry.js";
export * from "./adapters/healthcare-adapter.js";
export * from "./adapters/retail-adapter.js";
export * from "./adapters/types.js";
export * from "./auth/obo-verifier.js";
export * from "./risk-gate/canonical-hash.js";
export * from "./risk-gate/errors.js";
export * from "./risk-gate/risk-gate.js";
export * from "./risk-gate/saga.js";
export * from "./server/app.js";
export * from "./shadow/shadow-engine.js";
export * from "./store/audit-repository.js";
export * from "./store/erp-repository.js";
export * from "./store/rls-db.js";
export * from "./tools/handlers.js";
export * from "./tools/schemas.js";

export interface McpErpRuntime {
  readonly server: Server;
  readonly store: RlsPostgresStore;
  readonly host: string;
  readonly port: number;
  readonly keyId: string;
  readonly issuer: string;
  readonly audience: string;
  close(): Promise<void>;
}

export function createMcpErpRuntime(options?: {
  mcpEnvPath?: string;
  rootEnvPath?: string;
  databaseAppUrlOverride?: string;
  hostOverride?: string;
  portOverride?: number;
  auditHook?: AuditHook;
  now?: () => Date;
}): McpErpRuntime {
  const cfgOptions: Parameters<typeof loadMcpErpConfig>[0] = {};
  if (options?.mcpEnvPath !== undefined) cfgOptions.mcpEnvPath = options.mcpEnvPath;
  if (options?.rootEnvPath !== undefined) cfgOptions.rootEnvPath = options.rootEnvPath;
  if (options?.databaseAppUrlOverride !== undefined) {
    cfgOptions.databaseAppUrlOverride = options.databaseAppUrlOverride;
  }
  if (options?.hostOverride !== undefined) cfgOptions.hostOverride = options.hostOverride;
  if (options?.portOverride !== undefined) cfgOptions.portOverride = options.portOverride;

  const config = loadMcpErpConfig(cfgOptions);
  const store = new RlsPostgresStore(config.databaseAppUrl, options?.auditHook);
  const server = createMcpErpServer({
    store,
    tokenVerifier: {
      iss: config.issuer,
      aud: config.audience,
      kid: config.keyId,
      publicKeyPem: config.publicKeyPem,
      publicKey: config.publicKey,
    },
    ...(options?.now ? { now: options.now } : {}),
  });

  return {
    server,
    store,
    host: config.host,
    port: config.port,
    keyId: config.keyId,
    issuer: config.issuer,
    audience: config.audience,
    async close(): Promise<void> {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await store.close();
    },
  };
}

const __filename = fileURLToPath(import.meta.url);
const isCli = process.argv[1] && path.resolve(process.argv[1]) === __filename;

if (isCli) {
  const runtime = createMcpErpRuntime();
  runtime.store
    .verifyHealth()
    .then((health) => {
      runtime.server.listen(runtime.port, runtime.host, () => {
        console.log(
          JSON.stringify({
            service: "mcp-erp",
            status: "listening",
            host: runtime.host,
            port: runtime.port,
            kid: runtime.keyId,
            db_role: health.role,
          }),
        );
      });
    })
    .catch((err) => {
      console.error(
        "MCP_ERP_BOOT_FAILED:",
        err instanceof Error ? err.message : String(err),
      );
      process.exitCode = 1;
    });
}
