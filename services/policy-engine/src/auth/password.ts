import { scrypt, timingSafeEqual, type ScryptOptions } from "node:crypto";

function deriveScrypt(
  password: string,
  salt: Buffer,
  keylen: number,
  options: ScryptOptions,
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    scrypt(password, salt, keylen, options, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(derivedKey);
    });
  });
}

// Precomputed valid dummy salt/hash used for constant-time anti-enumeration when an identifier is not found.
const DUMMY_SALT = Buffer.from("00112233445566778899aabbccddeeff", "hex");
const DUMMY_HASH = Buffer.alloc(64, 0x5a);

/**
 * Verifies a plaintext password against a stored `scrypt$N$r$p$<salt_hex>$<hash_hex>` hash
 * using constant-time comparison. Fails closed on malformed inputs.
 */
export async function verifyScryptPassword(
  password: string,
  storedHash: string,
): Promise<boolean> {
  if (typeof password !== "string" || password.length === 0 || password.length > 256) {
    return false;
  }
  if (typeof storedHash !== "string") {
    return false;
  }

  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") {
    return false;
  }

  const costN = Number(parts[1]);
  const blockSizeR = Number(parts[2]);
  const parallelP = Number(parts[3]);
  const saltHex = parts[4] ?? "";
  const expectedHex = parts[5] ?? "";

  if (
    !Number.isInteger(costN) ||
    costN < 16384 ||
    costN > 65536 ||
    (costN & (costN - 1)) !== 0 ||
    !Number.isInteger(blockSizeR) ||
    blockSizeR < 1 ||
    blockSizeR > 16 ||
    !Number.isInteger(parallelP) ||
    parallelP < 1 ||
    parallelP > 4
  ) {
    return false;
  }

  if (!/^[0-9a-f]{16,128}$/i.test(saltHex) || !/^[0-9a-f]{64,256}$/i.test(expectedHex)) {
    return false;
  }

  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(expectedHex, "hex");
  const derived = await deriveScrypt(password, salt, expected.length, {
    N: costN,
    r: blockSizeR,
    p: parallelP,
    maxmem: 64 * 1024 * 1024,
  });

  if (derived.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(derived, expected);
}

/**
 * Executes an equivalent scrypt key derivation for unknown user identifiers to prevent
 * timing-based account enumeration attacks on `/v1/auth/login`.
 */
export async function verifyDummyPasswordScrypt(password: string): Promise<void> {
  const safeInput = typeof password === "string" && password.length > 0 ? password.slice(0, 256) : "dummy";
  const derived = await deriveScrypt(safeInput, DUMMY_SALT, DUMMY_HASH.length, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  });
  timingSafeEqual(derived, DUMMY_HASH);
}
