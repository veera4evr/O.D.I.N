import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const FORCE = process.argv.includes("--force");

const PRIVATE_KEY_DIR = path.join(REPO_ROOT, ".keys", "policy-engine");
const PUBLIC_KEY_DIR = path.join(REPO_ROOT, ".keys", "public");
const PRIVATE_KEY_PATH = path.join(PRIVATE_KEY_DIR, "obo-ed25519.private.pem");
const PUBLIC_KEY_PATH = path.join(PUBLIC_KEY_DIR, "obo-ed25519.public.pem");

const DEFAULT_ISSUER = "odin-policy-engine";
const DEFAULT_AUDIENCE = "odin-mcp-erp";
const DEFAULT_TTL_SECONDS = "120";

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

/**
 * Updates or inserts key=value pairs in a `.env` file while preserving unrelated keys
 * and explicitly removing forbidden keys when requested.
 */
function upsertEnvFile(filePath, updates, forbiddenKeys = [], templatePath = null) {
  let content = "";
  if (fs.existsSync(filePath)) {
    content = fs.readFileSync(filePath, "utf8");
  } else if (templatePath && fs.existsSync(templatePath)) {
    content = fs.readFileSync(templatePath, "utf8");
  }

  const lines = content.length > 0 ? content.replace(/\r\n/g, "\n").split("\n") : [];
  const forbiddenSet = new Set(forbiddenKeys);
  const seen = new Set();
  const nextLines = [];

  for (const line of lines) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (!match) {
      nextLines.push(line);
      continue;
    }

    const key = match[1];
    if (forbiddenSet.has(key)) {
      continue;
    }

    if (Object.prototype.hasOwnProperty.call(updates, key)) {
      nextLines.push(`${key}=${updates[key]}`);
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

function ensureKeypair() {
  const keysExist = fs.existsSync(PRIVATE_KEY_PATH) && fs.existsSync(PUBLIC_KEY_PATH);
  if (keysExist && !FORCE) {
    const publicKeyPem = fs.readFileSync(PUBLIC_KEY_PATH, "utf8");
    const privateKeyPem = fs.readFileSync(PRIVATE_KEY_PATH, "utf8");
    return { privateKeyPem, publicKeyPem, created: false };
  }

  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  fs.mkdirSync(PRIVATE_KEY_DIR, { recursive: true });
  fs.mkdirSync(PUBLIC_KEY_DIR, { recursive: true });
  fs.writeFileSync(PRIVATE_KEY_PATH, `${privateKey.replace(/\r\n/g, "\n").trimEnd()}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  fs.writeFileSync(PUBLIC_KEY_PATH, `${publicKey.replace(/\r\n/g, "\n").trimEnd()}\n`, {
    encoding: "utf8",
    mode: 0o644,
  });

  return { privateKeyPem: privateKey, publicKeyPem: publicKey, created: true };
}

function main() {
  const { privateKeyPem, publicKeyPem, created } = ensureKeypair();
  const kid = computePublicKeyKid(publicKeyPem);
  const quotedPublicPem = formatEnvQuotedPem(publicKeyPem);
  const quotedPrivatePem = formatEnvQuotedPem(privateKeyPem);

  // Root .env: shared defaults + public key only (private key remains empty)
  upsertEnvFile(
    path.join(REPO_ROOT, ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_AUDIENCE,
      ODIN_OBO_TTL_SECONDS: DEFAULT_TTL_SECONDS,
      ODIN_OBO_KEY_ID: kid,
      ODIN_OBO_PRIVATE_KEY_PEM: "",
      ODIN_OBO_PUBLIC_KEY_PEM: quotedPublicPem,
    },
    [],
    path.join(REPO_ROOT, ".env.example"),
  );

  // Policy Engine: sole holder of the Ed25519 private signing key
  upsertEnvFile(path.join(REPO_ROOT, "services", "policy-engine", ".env"), {
    ODIN_OBO_ISSUER: DEFAULT_ISSUER,
    ODIN_OBO_AUDIENCE: DEFAULT_AUDIENCE,
    ODIN_OBO_TTL_SECONDS: DEFAULT_TTL_SECONDS,
    ODIN_OBO_KEY_ID: kid,
    ODIN_OBO_PRIVATE_KEY_PEM: quotedPrivatePem,
    ODIN_OBO_PUBLIC_KEY_PEM: quotedPublicPem,
  });

  // MCP-ERP: public key verification only (strictly strip private key if present)
  upsertEnvFile(
    path.join(REPO_ROOT, "services", "mcp-erp", ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_AUDIENCE,
      ODIN_OBO_KEY_ID: kid,
      ODIN_OBO_PUBLIC_KEY_PEM: quotedPublicPem,
    },
    ["ODIN_OBO_PRIVATE_KEY_PEM"],
  );

  // Agent-Core: public key verification only (strictly strip private key if present)
  upsertEnvFile(
    path.join(REPO_ROOT, "services", "agent-core", ".env"),
    {
      ODIN_OBO_ISSUER: DEFAULT_ISSUER,
      ODIN_OBO_AUDIENCE: DEFAULT_AUDIENCE,
      ODIN_OBO_KEY_ID: kid,
      ODIN_OBO_PUBLIC_KEY_PEM: quotedPublicPem,
    },
    ["ODIN_OBO_PRIVATE_KEY_PEM"],
  );

  // Zero-secret stdout: log non-secret paths & SHA-256 public key fingerprint only
  console.log(
    JSON.stringify(
      {
        status: created ? "generated" : "preserved",
        algorithm: "Ed25519",
        kid,
        privateKeyScopedTo: ["services/policy-engine/.env", ".keys/policy-engine/obo-ed25519.private.pem"],
        publicKeyDistributedTo: [
          ".env",
          "services/policy-engine/.env",
          "services/mcp-erp/.env",
          "services/agent-core/.env",
          ".keys/public/obo-ed25519.public.pem",
        ],
      },
      null,
      2,
    ),
  );
}

main();
