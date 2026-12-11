import { argon2idAsync } from '@noble/hashes/argon2.js';
import { base64ToBytes, bytesToBase64, randomBytes, utf8, zeroize } from './encoding';
import type { VaultKdf } from './types';
import { VaultError } from './vault-password';

export const DEFAULT_VAULT_KDF_ITERATIONS = 600_000;
export const MIN_VAULT_KDF_ITERATIONS = 100_000;
export const MAX_VAULT_KDF_ITERATIONS = 2_000_000;
export const DEFAULT_ARGON2_ITERATIONS = 3;
export const MIN_ARGON2_ITERATIONS = 1;
export const MAX_ARGON2_ITERATIONS = 10;
export const DEFAULT_ARGON2_MEMORY_MIB = 64;
export const MIN_ARGON2_MEMORY_MIB = 16;
export const MAX_ARGON2_MEMORY_MIB = 1024;
export const DEFAULT_ARGON2_PARALLELISM = 4;
export const MIN_ARGON2_PARALLELISM = 1;
export const MAX_ARGON2_PARALLELISM = 16;

function assertIntRange(value: number, min: number, max: number, message: string): void {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new VaultError('invalid_kdf', message);
  }
}

function assertIterations(iterations: number): void {
  assertIntRange(iterations, MIN_VAULT_KDF_ITERATIONS, MAX_VAULT_KDF_ITERATIONS, 'PBKDF2 iterations are outside the supported range');
}

function assertArgon2Params(iterations: number, memory: number, parallelism: number): void {
  assertIntRange(iterations, MIN_ARGON2_ITERATIONS, MAX_ARGON2_ITERATIONS, 'Argon2id iterations must be between 1 and 10');
  assertIntRange(memory, MIN_ARGON2_MEMORY_MIB, MAX_ARGON2_MEMORY_MIB, 'Argon2id memory must be between 16 and 1024 MiB');
  assertIntRange(parallelism, MIN_ARGON2_PARALLELISM, MAX_ARGON2_PARALLELISM, 'Argon2id parallelism must be between 1 and 16');
}

function decodeKdfSalt(rawSalt: unknown): Uint8Array<ArrayBuffer> {
  if (typeof rawSalt !== 'string' || !rawSalt) {
    throw new VaultError('invalid_kdf', 'Vault salt must be 16-64 bytes of base64');
  }
  let salt: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBytes(rawSalt);
  } catch {
    throw new VaultError('invalid_kdf', 'Vault salt must be 16-64 bytes of base64');
  }
  if (salt.length < 16 || salt.length > 64) {
    throw new VaultError('invalid_kdf', 'Vault salt must be 16-64 bytes of base64');
  }
  return salt;
}

export function createVaultKdf(iterations = DEFAULT_VAULT_KDF_ITERATIONS): VaultKdf {
  assertIterations(iterations);
  return { name: 'PBKDF2-SHA256', iterations, salt: bytesToBase64(randomBytes(16)) };
}

export function createArgon2idVaultKdf(
  options: { iterations?: number; memory?: number; parallelism?: number } = {},
): VaultKdf {
  const iterations = options.iterations ?? DEFAULT_ARGON2_ITERATIONS;
  const memory = options.memory ?? DEFAULT_ARGON2_MEMORY_MIB;
  const parallelism = options.parallelism ?? DEFAULT_ARGON2_PARALLELISM;
  assertArgon2Params(iterations, memory, parallelism);
  return { name: 'Argon2id', iterations, memory, parallelism, salt: bytesToBase64(randomBytes(16)) };
}

export function validateVaultKdf(kdf: VaultKdf): void {
  if (!kdf || typeof kdf !== 'object') throw new VaultError('invalid_kdf', 'Vault KDF descriptor is missing');
  if (kdf.name === 'PBKDF2-SHA256') {
    assertIterations(kdf.iterations);
  } else if (kdf.name === 'Argon2id') {
    assertArgon2Params(
      kdf.iterations,
      kdf.memory ?? DEFAULT_ARGON2_MEMORY_MIB,
      kdf.parallelism ?? DEFAULT_ARGON2_PARALLELISM,
    );
  } else {
    throw new VaultError('invalid_kdf', 'Unsupported vault KDF');
  }
  decodeKdfSalt(kdf.salt);
}

export async function deriveVaultKey(
  password: string,
  kdf: VaultKdf,
  options: { extractable?: boolean } = {},
): Promise<CryptoKey> {
  if (typeof password !== 'string' || password.length < 8 || password.length > 1024) {
    throw new VaultError('invalid_password', 'Master password must be between 8 and 1024 characters');
  }
  if (!kdf || typeof kdf !== 'object') throw new VaultError('invalid_kdf', 'Vault KDF descriptor is missing');
  const salt = decodeKdfSalt(kdf.salt);
  const passwordBytes = utf8(password);
  let derived: Uint8Array | null = null;
  let rawCopy: Uint8Array<ArrayBuffer> | null = null;
  try {
    if (kdf.name === 'Argon2id') {
      const memory = kdf.memory ?? DEFAULT_ARGON2_MEMORY_MIB;
      const parallelism = kdf.parallelism ?? DEFAULT_ARGON2_PARALLELISM;
      assertArgon2Params(kdf.iterations, memory, parallelism);
      derived = await argon2idAsync(passwordBytes, salt, {
        t: kdf.iterations,
        m: memory * 1024,
        p: parallelism,
        dkLen: 32,
      });
      rawCopy = new Uint8Array(new ArrayBuffer(derived.length));
      rawCopy.set(derived);
      return await crypto.subtle.importKey('raw', rawCopy, { name: 'AES-GCM', length: 256 }, options.extractable ?? false, ['encrypt', 'decrypt']);
    }
    if (kdf.name !== 'PBKDF2-SHA256') {
      throw new VaultError('unsupported_kdf', `Unsupported key derivation function: ${String(kdf.name)}`);
    }
    assertIterations(kdf.iterations);
    const material = await crypto.subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kdf.iterations },
      material,
      { name: 'AES-GCM', length: 256 },
      options.extractable ?? false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    zeroize(passwordBytes, derived, rawCopy);
  }
}

export async function exportVaultKey(key: CryptoKey): Promise<string> {
  const raw = (await crypto.subtle.exportKey('raw', key)) as ArrayBuffer;
  try {
    return bytesToBase64(new Uint8Array(raw));
  } finally {
    zeroize(raw);
  }
}

export async function importVaultKey(rawBase64: string): Promise<CryptoKey> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = base64ToBytes(rawBase64);
  } catch {
    throw new VaultError('invalid_key', 'Vault key encoding is invalid');
  }
  try {
    if (raw.length !== 32) throw new VaultError('invalid_key', 'Vault key must be 32 bytes');
    return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally {
    zeroize(raw);
  }
}
