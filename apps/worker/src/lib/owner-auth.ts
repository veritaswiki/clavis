import {
  MAX_VAULT_KDF_ITERATIONS,
  MIN_VAULT_KDF_ITERATIONS,
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  timingSafeEqualBytes,
  utf8,
} from '@clavis/shared';

/**
 * Owner credential hashing. PBKDF2-SHA256 with 310,000 iterations is supported
 * natively by Workers' WebCrypto and is deliberately slow enough to make
 * offline guessing expensive. The stored format is self-describing so the
 * iteration count can be raised later without breaking existing accounts.
 */

const ALGORITHM = 'pbkdf2-sha256';
const ITERATIONS = 310_000;

export async function hashPassword(secret: string): Promise<string> {
  const salt = randomBytes(16);
  const hash = await derive(secret, salt, ITERATIONS);
  return `${ALGORITHM}$${ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`;
}

export async function verifyPassword(secret: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== ALGORITHM) return false;
  const iterations = Number(parts[1]);
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_VAULT_KDF_ITERATIONS ||
    iterations > MAX_VAULT_KDF_ITERATIONS
  ) {
    return false;
  }
  let salt: Uint8Array<ArrayBuffer>;
  let expected: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBytes(parts[2]);
    expected = base64ToBytes(parts[3]);
  } catch {
    return false;
  }
  if (salt.length < 16 || expected.length !== 32) return false;
  const actual = await derive(secret, salt, iterations);
  return timingSafeEqualBytes(actual, expected);
}

/** Burn equivalent CPU time for unknown accounts to reduce timing/user enumeration. */
export async function burnPasswordCheck(secret: string): Promise<void> {
  const salt = randomBytes(16);
  await derive(secret, salt, ITERATIONS);
}

async function derive(
  secret: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey('raw', utf8(secret), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    256,
  );
  return new Uint8Array(bits);
}
