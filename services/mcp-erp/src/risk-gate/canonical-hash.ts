import { createHash } from "node:crypto";

/**
 * Deterministic canonical JSON matching PostgreSQL `odin_canonical_json(JSONB)`
 * (UTF-8 byte-ordered object keys, compact separators, preserved array order).
 */
export function canonicalJson(val: unknown): string {
  if (val === null) {
    return "null";
  }
  if (typeof val === "boolean") {
    return val ? "true" : "false";
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new Error("FAIL_CLOSED: non-finite numbers are not allowed in canonical JSON");
    }
    return Object.is(val, -0) ? "0" : JSON.stringify(val);
  }
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (typeof val === "object") {
    const record = val as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort((a, b) => Buffer.from(a, "utf8").compare(Buffer.from(b, "utf8")));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw new Error(`FAIL_CLOSED: unsupported canonical JSON type '${typeof val}'`);
}

export function sha256CanonicalHex(val: unknown): string {
  return createHash("sha256").update(canonicalJson(val), "utf8").digest("hex");
}
