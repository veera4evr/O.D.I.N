import { createHash, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "node:util";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const FORCE = process.argv.includes("--force");

const PRIVATE_KEY_DIR = path.join(REPO_ROOT, ".keys", "policy-engine");
const PUBLIC_KEY_DIR = path.join(REPO_ROOT, ".keys", "public");
const SIDECAR_SECRET_DIR = path.join(REPO_ROOT, ".keys", "sidecar-ui");

const OBO_PRIVATE_KEY_PATH = path.join(PRIVATE_KEY_DIR, "obo-ed25519.private.pem");
const OBO_PUBLIC_KEY_PATH = path.join(PUBLIC_KEY_DIR, "obo-ed25519.public.pem");
const OIDC_PRIVATE_KEY_PATH = path.join(PRIVATE_KEY_DIR, "oidc-ed25519.private.pem");
const OIDC_PUBLIC_KEY_PATH = path.join(PUBLIC_KEY_DIR, "oidc-ed25519.public.pem");
const SESSION_SECRET_PATH = path.join(SIDECAR_SECRET_DIR, "session-cookie.secret");

const DEFAULT_OBO_ISSUER = "odin-policy-engine";
const DEFAULT_OBO_AUDIENCE = "odin-mcp-erp";
const DEFAULT_OBO_TTL_SECONDS = "120";

const DEFAULT_OIDC_ISSUER = "http://127.0.0.1:4001/v1/auth";
const DEFAULT_OIDC_AUDIENCE = "odin-sidecar-ui";
const DEFAULT_OIDC_TTL_SECONDS = "3600";
const DEFAULT_OIDC_JWKS_URL = "http://127.0.0.1:4001/v1/auth/jwks";

/**
 * Formats a PEM string as a single-line double-quoted `\n`-escaped `.env` value
 * so Node `util.parseEnv` and Python `python-dotenv` parse it identically on Windows.
 */
function formatEnvQuotedPem(pem) {
  const normalized = `${pem.replace(/\r\n/g, "\n").trimEnd()}\n`;
  const escaped = normalized.replace(/\\/g, "\\\\").replace(/\n/g, "\\n");
  return `"${escaped}"`;
}

/**
 * Computes deterministic SHA-256 fingerprint of SPKI DER bytes for JWT `kid`.
 */
function computePublicKeyKid(publicKeyPem) {
  const spkiDer = createPublicKey(publicKeyPem).export({
    type: "spki",
    format: "der",
  });
  return createHash("sha256").update(spkiDer).digest("hex");
}

function stripOuterQuotes(value) {
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    return value.slice(1, -1);
  }
  return value;
}

/**
 * Non-destructively updates `.env` entries:
 * - Never clobbers unrelated developer settings (`DATABASE_*`, `GEMINI_API_KEY`, `ODIN_LLM_*`, etc.).
 * - Unless `--force`, preserves existing non-empty values for managed keys while filling missing/empty ones.
 * - Always removes `forbiddenKeys`.
 */
function upsertEnvFile(filePath, updates, forbiddenKeys = [], templatePath = null, overwriteKeys = []) {
  let content = "";
  if (fs.existsSync(filePath)) {
    content = fs.readFileSync(filePath, "utf8");
  } else if (templatePath && fs.existsSync(templatePath)) {
    content = fs.readFileSync(templatePath, "utf8");
  }

  const lines = content.length > 0 ? content.replace(/\r\n/g, "\n").split("\n") : [];
  const forbiddenSet = new Set(forbiddenKeys);
  const overwriteSet = new Set(overwriteKeys);
  const seen = new Set();
  const nextLines = [];

  for (const line of lines) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (!match) {
      nextLines.push(line);
      continue;
    }

    const key = match[1];
    const currentRaw = match[2].trim();
    const currentVal = stripOuterQuotes(currentRaw).trim();

    if (forbiddenSet.has(key)) {
      continue;
    }

    if (Object.prototype.hasOwnProperty.call(updates, key)) {
      const shouldOverwrite =
        FORCE || overwriteSet.has(key) || currentVal.length === 0;
      nextLines.push(shouldOverwrite ? `${key}=${updates[key]}` : line);
      seen.add(key);
    } else {
      nextLines.push(line);
    }
  }

  for (const [key, value] of Object.entries(updates)) {
    if (!seen.has(key)) {
      nextLines.push(`${key}=${value}`);
    }
  }

  while (nextLines.length > 0 && nextLines[nextLines.length - 1] === "") {
    nextLines.pop();
  }

  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${nextLines.join("\n")}\n`, { encoding: "utf8", mode: 0o600 });
}

function ensureEd25519Keypair(privatePath, publicPath) {
  const keysExist = fs.existsSync(privatePath) && fs.existsSync(publicPath);
  if (keysExist && !FORCE) {
    const publicKeyPem = fs.readFileSync(publicPath, "utf8");
    const privateKeyPem = fs.readFileSync(privatePath, "utf8");
    return { privateKeyPem, publicKeyPem, created: false };
  }

  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  fs.mkdirSync(path.dirname(privatePath), { recursive: true });
  fs.mkdirSync(path.dirname(publicPath), { recursive: true });
  fs.writeFileSync(privatePath, `${privateKey.replace(/\r\n/g, "\n").trimEnd()}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  fs.writeFileSync(publicPath, `${publicKey.replace(/\r\n/g, "\n").trimEnd()}\n`, {
    encoding: "utf8",
    mode: 0o644,
  });

  return { privateKeyPem: privateKey, publicKeyPem: publicKey, created: true };
}

function ensureSessionCookieSecret(sidecarEnvPath) {
  if (!FORCE && fs.existsSync(sidecarEnvPath)) {
    try {
      const parsed = parseEnv(fs.readFileSync(sidecarEnvPath, "utf8"));
      if (parsed.ODIN_SESSION_COOKIE_SECRET && parsed.ODIN_SESSION_COOKIE_SECRET.trim().length >= 32) {
        fs.mkdirSync(SIDECAR_SECRET_DIR, { recursive: true });
        if (!fs.existsSync(SESSION_SECRET_PATH)) {
          fs.writeFileSync(SESSION_SECRET_PATH, `${parsed.ODIN_SESSION_COOKIE_SECRET.trim()}\n`, {
            encoding: "utf8",
            mode: 0o600,
          });
        }
        return { secret: parsed.ODIN_SESSION_COOKIE_SECRET.trim(), created: false };
      }
    } catch {
      // Fall through to file/secret generation
    }
  }

  if (!FORCE && fs.existsSync(SESSION_SECRET_PATH)) {
    const existing = fs.readFileSync(SESSION_SECRET_PATH, "utf8").trim();
    if (existing.length >= 32) {
      return { secret: existing, created: false };
    }
  }

  const secret = randomBytes(32).toString("base64url");
  fs.mkdirSync(SIDECAR_SECRET_DIR, { recursive: true });
  fs.writeFileSync(SESSION_SECRET_PATH, `${secret}\n`, { encoding: "utf8", mode: 0o600 });
  return { secret, created: true };
}

function main() {
  const oboKeys = ensureEd25519Keypair(OBO_PRIVATE_KEY_PATH, OBO_PUBLIC_KEY_PATH);
  const oidcKeys = ensureEd25519Keypair(OIDC_PRIVATE_KEY_PATH, OIDC_PUBLIC_KEY_PATH);
  const sidecarEnvPath = path.join(REPO_ROOT, "apps", "sidecar-ui", ".env.local");
  const sessionSecret = ensureSessionCookieSecret(sidecarEnvPath);

  const oboKid = computePublicKeyKid(oboKeys.publicKeyPem);
  const oidcKid = computePublicKeyKid(oidcKeys.publicKeyPem);

  const quotedOboPublicPem = formatEnvQuotedPem(oboKeys.publicKeyPem);
  const quotedOboPrivatePem = formatEnvQuotedPem(oboKeys.privateKeyPem);
  const quotedOidcPublicPem = formatEnvQuotedPem(oidcKeys.publicKeyPem);
  const quotedOidcPrivatePem = formatEnvQuotedPem(oidcKeys.privateKeyPem);

  // Key separation guard: OIDC IdP keys must strictly match distinct keypair from OBO
  if (oboKid === oidcKid) {
    throw new Error("CRITICAL SECURITY FAILURE: OBO and OIDC keypairs collided.");
  }

  // Root .env: shared defaults + public keys only (private keys & cookie secret absent/empty)
  upsertEnvFile(
    path.join(REPO_ROOT, ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_OBO_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_OBO_AUDIENCE,
      ODIN_OBO_TTL_SECONDS: DEFAULT_OBO_TTL_SECONDS,
      ODIN_OBO_KEY_ID: oboKid,
      ODIN_OBO_PRIVATE_KEY_PEM: "",
      ODIN_OBO_PUBLIC_KEY_PEM: quotedOboPublicPem,
      ODIN_OIDC_ISSUER: DEFAULT_OIDC_ISSUER,
      ODIN_OIDC_AUDIENCE: DEFAULT_OIDC_AUDIENCE,
      ODIN_OIDC_TTL_SECONDS: DEFAULT_OIDC_TTL_SECONDS,
      ODIN_OIDC_JWKS_URL: DEFAULT_OIDC_JWKS_URL,
      ODIN_OIDC_KEY_ID: oidcKid,
      ODIN_OIDC_PUBLIC_KEY_PEM: quotedOidcPublicPem,
      ODIN_ALLOW_DEV_HARNESS: "false",
    },
    ["ODIN_OIDC_PRIVATE_KEY_PEM", "ODIN_SESSION_COOKIE_SECRET"],
    path.join(REPO_ROOT, ".env.example"),
    ["ODIN_OBO_PRIVATE_KEY_PEM"],
  );

  // Policy Engine: sole holder of ODIN_OBO_PRIVATE_KEY_PEM and ODIN_OIDC_PRIVATE_KEY_PEM
  upsertEnvFile(
    path.join(REPO_ROOT, "services", "policy-engine", ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_OBO_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_OBO_AUDIENCE,
      ODIN_OBO_TTL_SECONDS: DEFAULT_OBO_TTL_SECONDS,
      ODIN_OBO_KEY_ID: oboKid,
      ODIN_OBO_PRIVATE_KEY_PEM: quotedOboPrivatePem,
      ODIN_OBO_PUBLIC_KEY_PEM: quotedOboPublicPem,
      ODIN_OIDC_ISSUER: DEFAULT_OIDC_ISSUER,
      ODIN_OIDC_AUDIENCE: DEFAULT_OIDC_AUDIENCE,
      ODIN_OIDC_TTL_SECONDS: DEFAULT_OIDC_TTL_SECONDS,
      ODIN_OIDC_JWKS_URL: DEFAULT_OIDC_JWKS_URL,
      ODIN_OIDC_KEY_ID: oidcKid,
      ODIN_OIDC_PRIVATE_KEY_PEM: quotedOidcPrivatePem,
      ODIN_OIDC_PUBLIC_KEY_PEM: quotedOidcPublicPem,
    },
    ["ODIN_SESSION_COOKIE_SECRET"],
  );

  // MCP-ERP: public key verification only (strictly strip private keys & session secret)
  upsertEnvFile(
    path.join(REPO_ROOT, "services", "mcp-erp", ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_OBO_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_OBO_AUDIENCE,
      ODIN_OBO_KEY_ID: oboKid,
      ODIN_OBO_PUBLIC_KEY_PEM: quotedOboPublicPem,
    },
    ["ODIN_OBO_PRIVATE_KEY_PEM", "ODIN_OIDC_PRIVATE_KEY_PEM", "ODIN_SESSION_COOKIE_SECRET"],
  );

  // Agent-Core: public key verification only (preserve GEMINI_API_KEY, ODIN_LLM_*, ODIN_EMBEDDING_*)
  upsertEnvFile(
    path.join(REPO_ROOT, "services", "agent-core", ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_OBO_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_OBO_AUDIENCE,
      ODIN_OBO_KEY_ID: oboKid,
      ODIN_OBO_PUBLIC_KEY_PEM: quotedOboPublicPem,
    },
    ["ODIN_OBO_PRIVATE_KEY_PEM", "ODIN_OIDC_PRIVATE_KEY_PEM", "ODIN_SESSION_COOKIE_SECRET"],
  );

  // Sidecar UI: OIDC JWKS / public key + HttpOnly session cookie secret only; ZERO DB creds or private keys
  upsertEnvFile(
    sidecarEnvPath,
    {
      ODIN_OIDC_ISSUER: DEFAULT_OIDC_ISSUER,
      ODIN_OIDC_AUDIENCE: DEFAULT_OIDC_AUDIENCE,
      ODIN_OIDC_JWKS_URL: DEFAULT_OIDC_JWKS_URL,
      ODIN_OIDC_KEY_ID: oidcKid,
      ODIN_OIDC_PUBLIC_KEY_PEM: quotedOidcPublicPem,
      ODIN_SESSION_COOKIE_SECRET: sessionSecret.secret,
      ODIN_ALLOW_DEV_HARNESS: "false",
    },
    [
      "ODIN_OBO_PRIVATE_KEY_PEM",
      "ODIN_OIDC_PRIVATE_KEY_PEM",
      "DATABASE_URL",
      "DATABASE_ADMIN_URL",
      "DATABASE_APP_URL",
      "NEXT_PUBLIC_AGENT_CORE_URL",
    ],
  );

  // Zero-secret stdout: log non-secret paths & SHA-256 public key fingerprints only
  console.log(
    JSON.stringify(
      {
        status:
          oboKeys.created || oidcKeys.created || sessionSecret.created
            ? "provisioned"
            : "preserved",
        algorithm: "Ed25519",
        obo_kid: oboKid,
        oidc_kid: oidcKid,
        obo_created: oboKeys.created,
        oidc_created: oidcKeys.created,
        session_secret_created: sessionSecret.created,
        privateKeysScopedTo: [
          "services/policy-engine/.env",
          ".keys/policy-engine/obo-ed25519.private.pem",
          ".keys/policy-engine/oidc-ed25519.private.pem",
        ],
        sidecarScopedTo: ["apps/sidecar-ui/.env.local"],
      },
      null,
      2,
    ),
  );
}

main();
