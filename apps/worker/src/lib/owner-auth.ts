import {
  MIN_VAULT_KDF_ITERATIONS,
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  timingSafeEqualAsync,
  utf8,
} from '@clavis/shared';

/**
 * Owner credential hashing. Cloudflare Workers WebCrypto enforces a hard cap of
 * 100,000 PBKDF2 iterations in production (`NotSupportedError` above 100,000),
 * so server-side owner auth uses the full 100,000 iterations natively supported
 * by Workers' BoringSSL WebCrypto, paired with 12–200 char passphrases,
 * persistent SQLite exponential lockout, and client-side Argon2id (64 MiB) for
 * the zero-knowledge vault.
 */

const ALGORITHM = 'pbkdf2-sha256';
export const OWNER_PBKDF2_ITERATIONS = 100_000;
export const MAX_OWNER_PBKDF2_ITERATIONS = 100_000;

export async function hashPassword(secret: string): Promise<string> {
  const salt = randomBytes(16);
  const hash = await derive(secret, salt, OWNER_PBKDF2_ITERATIONS);
  return `${ALGORITHM}$${OWNER_PBKDF2_ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`;
}

export async function verifyPassword(secret: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== ALGORITHM) return false;
  const iterations = Number(parts[1]);
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_VAULT_KDF_ITERATIONS ||
    iterations > MAX_OWNER_PBKDF2_ITERATIONS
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
  return await timingSafeEqualAsync(actual, expected);
}

/** Burn equivalent CPU time for unknown accounts to reduce timing/user enumeration. */
export async function burnPasswordCheck(secret: string): Promise<void> {
  const salt = randomBytes(16);
  await derive(secret, salt, OWNER_PBKDF2_ITERATIONS);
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
