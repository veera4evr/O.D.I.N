import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const SKIP_BUILD = process.argv.includes("--skip-build");
const POLICY_PORT = 4001;
const MCP_PORT = 4002;
const AGENT_PORT = 4003;
const UI_PORT = 3000;

const COLORS = {
  "policy-engine": "\x1b[36m",
  "mcp-erp": "\x1b[35m",
  "agent-core": "\x1b[33m",
  "sidecar-ui": "\x1b[32m",
  reset: "\x1b[0m",
};

function prefixLog(serviceName, chunk, isError = false) {
  const color = COLORS[serviceName] ?? "";
  const reset = COLORS.reset;
  const lines = chunk.toString("utf8").split(/\r?\n/);
  for (const line of lines) {
    if (!line.trim()) continue;
    const out = `${color}[${serviceName}]${reset} ${line}`;
    if (isError) {
      process.stderr.write(`${out}\n`);
    } else {
      process.stdout.write(`${out}\n`);
    }
  }
}

function runWorkspaceBuild(workspace) {
  const isWin = process.platform === "win32";
  const command = isWin ? "cmd.exe" : "npm";
  const args = isWin
    ? ["/d", "/s", "/c", `npm run build --workspace=${workspace}`]
    : ["run", "build", `--workspace=${workspace}`];
  const res = spawnSync(command, args, {
    cwd: REPO_ROOT,
    stdio: "inherit",
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`Build failed for workspace '${workspace}' (exit ${String(res.status)})`);
  }
}

function resolveAgentPython() {
  const winPy = path.join(REPO_ROOT, "services", "agent-core", ".venv", "Scripts", "python.exe");
  if (fs.existsSync(winPy)) return winPy;
  const unixPy = path.join(REPO_ROOT, "services", "agent-core", ".venv", "bin", "python");
  if (fs.existsSync(unixPy)) return unixPy;
  throw new Error(
    "Missing Python virtualenv at services/agent-core/.venv. Create it and install pyproject.toml dependencies first.",
  );
}

function resolveNextBin() {
  const sidecarPkg = path.join(REPO_ROOT, "apps", "sidecar-ui", "package.json");
  const req = createRequire(sidecarPkg);
  return req.resolve("next/dist/bin/next");
}

function stripKeys(envObj, keys) {
  const next = { ...envObj };
  for (const key of keys) {
    delete next[key];
  }
  return next;
}

async function waitForHealth(name, url, proc, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`${name} exited early with code ${String(proc.exitCode)} before becoming healthy.`);
    }
    try {
      const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) });
      if (res.ok) {
        const json = await res.json();
        if (json && json.ok === true) {
          return;
        }
      }
    } catch {
      // Retry until deadline
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${name} health check at ${url}/health`);
}

function killProcessTree(proc) {
  if (!proc || proc.exitCode !== null || !proc.pid) {
    return;
  }
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
      windowsHide: true,
    });
    return;
  }
  try {
    proc.kill("SIGTERM");
  } catch {
    // Ignore already exited process
  }
}

async function main() {
  if (!SKIP_BUILD) {
    console.log("[dev-all] Building TypeScript backend workspaces...");
    runWorkspaceBuild("packages/contracts");
    runWorkspaceBuild("services/policy-engine");
    runWorkspaceBuild("services/mcp-erp");
  }

  const pythonBin = resolveAgentPython();
  const nextBin = resolveNextBin();

  const children = [];
  let shuttingDown = false;

  const shutdown = (reason, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\n[dev-all] Shutting down all services (${reason})...`);
    for (let i = children.length - 1; i >= 0; i -= 1) {
      killProcessTree(children[i].proc);
    }
    process.exitCode = exitCode;
  };

  process.on("SIGINT", () => shutdown("SIGINT", 0));
  process.on("SIGTERM", () => shutdown("SIGTERM", 0));
  process.on("SIGHUP", () => shutdown("SIGHUP", 0));

  const spawnManaged = (name, cmd, args, cwd, env) => {
    const proc = spawn(cmd, args, {
      cwd,
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    proc.stdout.on("data", (d) => prefixLog(name, d, false));
    proc.stderr.on("data", (d) => prefixLog(name, d, true));
    proc.on("exit", (code, signal) => {
      if (!shuttingDown) {
        prefixLog(
          name,
          Buffer.from(`exited unexpectedly (code=${String(code)}, signal=${String(signal)})`),
          true,
        );
        shutdown(`${name} exited`, code && code !== 0 ? code : 1);
      }
    });
    children.push({ name, proc });
    return proc;
  };

  const policyEnv = {
    ...process.env,
    POLICY_ENGINE_HOST: "127.0.0.1",
    POLICY_ENGINE_PORT: String(POLICY_PORT),
  };
  const policyProc = spawnManaged(
    "policy-engine",
    process.execPath,
    [path.join(REPO_ROOT, "services", "policy-engine", "dist", "index.js")],
    path.join(REPO_ROOT, "services", "policy-engine"),
    policyEnv,
  );

  const mcpEnv = {
    ...stripKeys(process.env, [
      "ODIN_OBO_PRIVATE_KEY_PEM",
      "ODIN_OIDC_PRIVATE_KEY_PEM",
      "ODIN_SESSION_COOKIE_SECRET",
      "DATABASE_ADMIN_URL",
    ]),
    MCP_ERP_HOST: "127.0.0.1",
    MCP_ERP_PORT: String(MCP_PORT),
  };
  const mcpProc = spawnManaged(
    "mcp-erp",
    process.execPath,
    [path.join(REPO_ROOT, "services", "mcp-erp", "dist", "index.js")],
    path.join(REPO_ROOT, "services", "mcp-erp"),
    mcpEnv,
  );

  const agentEnv = {
    ...stripKeys(process.env, [
      "ODIN_OBO_PRIVATE_KEY_PEM",
      "ODIN_OIDC_PRIVATE_KEY_PEM",
      "ODIN_SESSION_COOKIE_SECRET",
      "DATABASE_ADMIN_URL",
      "DATABASE_APP_URL",
      "DATABASE_URL",
    ]),
    AGENT_CORE_HOST: "127.0.0.1",
    AGENT_CORE_PORT: String(AGENT_PORT),
    POLICY_ENGINE_URL: `http://127.0.0.1:${POLICY_PORT}`,
    MCP_ERP_URL: `http://127.0.0.1:${MCP_PORT}`,
  };
  const agentProc = spawnManaged(
    "agent-core",
    pythonBin,
    ["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", String(AGENT_PORT)],
    path.join(REPO_ROOT, "services", "agent-core"),
    agentEnv,
  );

  try {
    console.log("[dev-all] Waiting for policy-engine (4001), mcp-erp (4002), and agent-core (4003)...");
    await Promise.all([
      waitForHealth("policy-engine", `http://127.0.0.1:${POLICY_PORT}`, policyProc),
      waitForHealth("mcp-erp", `http://127.0.0.1:${MCP_PORT}`, mcpProc),
      waitForHealth("agent-core", `http://127.0.0.1:${AGENT_PORT}`, agentProc),
    ]);

    // Zero-Trust UI process environment: explicitly strip all DB credentials & private keys,
    // and enforce real OIDC login gate by default (ODIN_ALLOW_DEV_HARNESS=false).
    const uiEnv = {
      ...stripKeys(process.env, [
        "DATABASE_ADMIN_URL",
        "DATABASE_APP_URL",
        "DATABASE_URL",
        "ODIN_OBO_PRIVATE_KEY_PEM",
        "ODIN_OIDC_PRIVATE_KEY_PEM",
        "NEXT_PUBLIC_AGENT_CORE_URL",
      ]),
      POLICY_ENGINE_URL: `http://127.0.0.1:${POLICY_PORT}`,
      MCP_ERP_URL: `http://127.0.0.1:${MCP_PORT}`,
      AGENT_CORE_URL: `http://127.0.0.1:${AGENT_PORT}`,
      ODIN_ALLOW_DEV_HARNESS: "false",
      PORT: String(UI_PORT),
    };
    const uiProc = spawnManaged(
      "sidecar-ui",
      process.execPath,
      [nextBin, "dev", "-H", "127.0.0.1", "-p", String(UI_PORT)],
      path.join(REPO_ROOT, "apps", "sidecar-ui"),
      uiEnv,
    );

    await waitForHealth("sidecar-ui", `http://127.0.0.1:${UI_PORT}/api/odin`, uiProc, 45_000).catch(
      () => undefined,
    );
    console.log(
      `\n[dev-all] O.D.I.N. stack ready -> Sidecar UI: http://127.0.0.1:${UI_PORT} (Ctrl+C to stop all services)\n`,
    );
  } catch (err) {
    console.error("[dev-all] Startup failed:", err instanceof Error ? err.message : String(err));
    shutdown("startup failure", 1);
  }
}

main().catch((err) => {
  console.error("[dev-all] Fatal error:", err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
