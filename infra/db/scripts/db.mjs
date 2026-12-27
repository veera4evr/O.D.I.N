import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";
import pg from "pg";

const { Client } = pg;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const DB_DIR = path.resolve(__dirname, "..");
export const REPO_ROOT = path.resolve(DB_DIR, "..", "..");

const IDENTIFIER_RE = /^[a-z_][a-z0-9_]{1,62}$/;

/**
 * Loads root `.env` without modifying process.env secrets or printing any values.
 */
export function loadDbEnv() {
  const envPath = path.join(REPO_ROOT, ".env");
  const fileEnv = fs.existsSync(envPath) ? parseEnv(fs.readFileSync(envPath, "utf8")) : {};
  return {
    DATABASE_ADMIN_URL: process.env.DATABASE_ADMIN_URL ?? fileEnv.DATABASE_ADMIN_URL ?? "",
    DATABASE_APP_URL: process.env.DATABASE_APP_URL ?? fileEnv.DATABASE_APP_URL ?? "",
  };
}

function assertConfiguredDbUrl(urlStr, varName) {
  assert.ok(urlStr && urlStr.trim().length > 0, `FAIL_CLOSED: ${varName} is not configured`);
  assert.ok(
    !urlStr.includes("HOST:5432") && !urlStr.includes(":PASSWORD@"),
    `FAIL_CLOSED: ${varName} still contains template placeholder values`,
  );
  const parsed = new URL(urlStr);
  assert.ok(
    parsed.protocol === "postgresql:" || parsed.protocol === "postgres:",
    `FAIL_CLOSED: ${varName} must be a PostgreSQL connection URI`,
  );
  return parsed;
}

/**
 * Creates a node-postgres Client configured cleanly for Neon TLS (`sslmode=require`)
 * without triggering pg v8 sslmode deprecation warnings or disabling verification.
 */
export function createPgClient(connectionString) {
  const url = new URL(connectionString);
  const sslmode = (url.searchParams.get("sslmode") ?? "").toLowerCase();

  let ssl;
  if (sslmode === "disable") {
    ssl = false;
  } else if (sslmode === "no-verify") {
    ssl = { rejectUnauthorized: false };
  } else if (sslmode === "require" || sslmode === "verify-ca" || sslmode === "verify-full" || sslmode === "") {
    ssl = sslmode === "" && (url.hostname === "localhost" || url.hostname === "127.0.0.1")
      ? false
      : { rejectUnauthorized: true };
  } else {
    ssl = { rejectUnauthorized: true };
  }

  return new Client({
    host: url.hostname,
    port: url.port ? Number(url.port) : 5432,
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    database: decodeURIComponent(url.pathname.replace(/^\//, "")) || "neondb",
    ssl,
  });
}

async function ensureLeastPrivilegeAppRole(adminClient, appUrl) {
  const appRole = decodeURIComponent(appUrl.username);
  const appPassword = decodeURIComponent(appUrl.password);

  assert.equal(appRole, "odin_app", `FAIL_CLOSED: DATABASE_APP_URL user must be 'odin_app' (got '${appRole}')`);
  assert.ok(IDENTIFIER_RE.test(appRole), "Invalid app role identifier");
  assert.ok(appPassword.length > 0, "FAIL_CLOSED: DATABASE_APP_URL must include a password");

  const { rows: existing } = await adminClient.query(
    `SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolcanlogin
       FROM pg_roles
      WHERE rolname = $1`,
    [appRole],
  );

  const safeIdent = adminClient.escapeIdentifier(appRole);
  const safePassword = adminClient.escapeLiteral(appPassword);

  if (existing.length === 0) {
    await adminClient.query(
      `CREATE ROLE ${safeIdent}
         WITH LOGIN PASSWORD ${safePassword}
         NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION`,
    );
  } else {
    const current = existing[0];
    assert.equal(current.rolsuper, false, "SECURITY_VIOLATION: existing odin_app role must not be SUPERUSER");
    if (
      !current.rolcanlogin ||
      current.rolbypassrls ||
      current.rolcreatedb ||
      current.rolcreaterole ||
      current.rolinherit ||
      current.rolreplication
    ) {
      await adminClient.query(
        `ALTER ROLE ${safeIdent}
           WITH LOGIN NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION`,
      );
    }
  }

  // Explicitly strip neon_superuser or any superuser/bypassrls role membership if inherited.
  const { rows: privilegedGrants } = await adminClient.query(
    `SELECT r.rolname
       FROM pg_roles r
      WHERE r.oid <> (SELECT oid FROM pg_roles WHERE rolname = $1)
        AND (r.rolsuper OR r.rolbypassrls OR r.rolname = 'neon_superuser')
        AND pg_has_role($1, r.oid, 'MEMBER')`,
    [appRole],
  );

  for (const grant of privilegedGrants) {
    const privIdent = adminClient.escapeIdentifier(grant.rolname);
    await adminClient.query(`REVOKE ${privIdent} FROM ${safeIdent}`);
  }

  const { rows: verified } = await adminClient.query(
    `SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit
       FROM pg_roles
      WHERE rolname = $1`,
    [appRole],
  );
  assert.equal(verified.length, 1, "odin_app role missing after provisioning");
  const roleRow = verified[0];
  assert.equal(roleRow.rolsuper, false, "SECURITY_VIOLATION: odin_app must have NOSUPERUSER");
  assert.equal(roleRow.rolbypassrls, false, "SECURITY_VIOLATION: odin_app must have NOBYPASSRLS");
  assert.equal(roleRow.rolcreatedb, false, "SECURITY_VIOLATION: odin_app must have NOCREATEDB");
  assert.equal(roleRow.rolcreaterole, false, "SECURITY_VIOLATION: odin_app must have NOCREATEROLE");

  const { rows: remainingPrivs } = await adminClient.query(
    `SELECT r.rolname
       FROM pg_roles r
      WHERE r.oid <> (SELECT oid FROM pg_roles WHERE rolname = $1)
        AND (r.rolsuper OR r.rolbypassrls OR r.rolname = 'neon_superuser')
        AND pg_has_role($1, r.oid, 'MEMBER')`,
    [appRole],
  );
  assert.equal(
    remainingPrivs.length,
    0,
    `SECURITY_VIOLATION: odin_app retains privileged role membership: ${remainingPrivs.map((r) => r.rolname).join(", ")}`,
  );

  return roleRow;
}

async function runMigrate() {
  const env = loadDbEnv();
  const adminUrl = assertConfiguredDbUrl(env.DATABASE_ADMIN_URL, "DATABASE_ADMIN_URL");
  const appUrl = assertConfiguredDbUrl(env.DATABASE_APP_URL, "DATABASE_APP_URL");
  assert.notEqual(
    decodeURIComponent(adminUrl.username),
    decodeURIComponent(appUrl.username),
    "SECURITY_VIOLATION: DATABASE_ADMIN_URL and DATABASE_APP_URL must use distinct database roles",
  );

  const client = createPgClient(env.DATABASE_ADMIN_URL);
  await client.connect();
  try {
    await ensureLeastPrivilegeAppRole(client, appUrl);

    await client.query(`
      CREATE TABLE IF NOT EXISTS _odin_migrations (
        version TEXT PRIMARY KEY,
        checksum CHAR(64) NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    const migrationsDir = path.join(DB_DIR, "migrations");
    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith(".sql"))
      .sort((a, b) => a.localeCompare(b));

    const { rows: existingRows } = await client.query(
      "SELECT version, checksum FROM _odin_migrations",
    );
    const appliedMap = new Map(existingRows.map((r) => [r.version, r.checksum]));

    const applied = [];
    const skipped = [];

    for (const file of files) {
      const sql = fs.readFileSync(path.join(migrationsDir, file), "utf8");
      const checksum = createHash("sha256").update(sql.replace(/\r\n/g, "\n"), "utf8").digest("hex");

      if (appliedMap.has(file)) {
        const recorded = appliedMap.get(file);
        assert.equal(
          recorded,
          checksum,
          `SECURITY_VIOLATION: migration ${file} checksum mismatch (expected ${recorded}, got ${checksum})`,
        );
        skipped.push(file);
        continue;
      }

      await client.query("BEGIN");
      try {
        await client.query(sql);
        await client.query(
          "INSERT INTO _odin_migrations (version, checksum) VALUES ($1, $2)",
          [file, checksum],
        );
        await client.query("COMMIT");
        applied.push(file);
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      }
    }

    console.log(
      JSON.stringify(
        {
          command: "migrate",
          status: "PASS",
          appRoleVerified: {
            rolname: "odin_app",
            rolsuper: false,
            rolbypassrls: false,
            rolcreatedb: false,
            rolcreaterole: false,
          },
          applied,
          skipped,
        },
        null,
        2,
      ),
    );
  } finally {
    await client.end();
  }
}

async function runSeed() {
  const env = loadDbEnv();
  assertConfiguredDbUrl(env.DATABASE_ADMIN_URL, "DATABASE_ADMIN_URL");

  const client = createPgClient(env.DATABASE_ADMIN_URL);
  await client.connect();
  try {
    const seedsDir = path.join(DB_DIR, "seeds");
    const files = fs
      .readdirSync(seedsDir)
      .filter((f) => f.endsWith(".sql"))
      .sort((a, b) => a.localeCompare(b));

    for (const file of files) {
      const sql = fs.readFileSync(path.join(seedsDir, file), "utf8");
      await client.query("BEGIN");
      try {
        await client.query(sql);
        await client.query("COMMIT");
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      }
    }

    console.log(
      JSON.stringify(
        {
          command: "seed",
          status: "PASS",
          seeded: files,
        },
        null,
        2,
      ),
    );
  } finally {
    await client.end();
  }
}

async function main() {
  const command = process.argv[2];
  switch (command) {
    case "migrate":
      await runMigrate();
      break;
    case "seed":
      await runSeed();
      break;
    case "verify-rls": {
      const { verifyRls } = await import("../verification/verify_rls.mjs");
      await verifyRls();
      break;
    }
    case "verify-audit-chain": {
      const { verifyAuditChain } = await import("../verification/verify_audit_chain.mjs");
      await verifyAuditChain();
      break;
    }
    default:
      console.error("Usage: node infra/db/scripts/db.mjs <migrate|seed|verify-rls|verify-audit-chain>");
      process.exitCode = 1;
  }
}

const isCli = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isCli) {
  main().catch((err) => {
    console.error("DB_RUNNER_ERROR:", err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
