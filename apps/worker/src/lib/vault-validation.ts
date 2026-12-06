import { z } from 'zod';
import {
  MAX_ARGON2_MEMORY_MIB,
  MAX_ARGON2_PARALLELISM,
  MAX_VAULT_KDF_ITERATIONS,
  MIN_ARGON2_MEMORY_MIB,
  MIN_ARGON2_PARALLELISM,
  VaultError,
  hasForbiddenProtoKey,
  validateVaultBlob,
  validateVaultKdf,
  type VaultBlobDTO,
  type VaultKdf,
} from '@clavis/shared';
import { ApiError } from './http';

/**
 * Single authoritative Worker-side Zod schemas & validators for Vault KDFs,
 * encrypted blobs, and optimistic concurrency `If-Match` headers.
 * Delegates all cryptographic bounds checking directly to `@clavis/shared`.
 */

export const VaultKdfSchema = z.object({
  name: z.enum(['PBKDF2-SHA256', 'Argon2id']),
  iterations: z.number().int().min(1).max(MAX_VAULT_KDF_ITERATIONS),
  salt: z.string().min(16).max(256),
  memory: z.number().int().min(MIN_ARGON2_MEMORY_MIB).max(MAX_ARGON2_MEMORY_MIB).optional(),
  parallelism: z.number().int().min(MIN_ARGON2_PARALLELISM).max(MAX_ARGON2_PARALLELISM).optional(),
  cryptoVersion: z.literal('clv1:aes256gcm').optional(),
});

export const VaultBlobSchema = z.object({
  v: z.literal(1),
  alg: z.literal('AES-256-GCM'),
  iv: z.string().min(1).max(256),
  ciphertext: z.string().min(1).max(64_000),
  aadVersion: z.union([z.literal(1), z.literal(2)]).optional(),
  envelope: z.string().min(1).max(66_000).optional(),
  cryptoVersion: z.literal('clv1:aes256gcm').optional(),
});

export function assertValidVaultKdf(kdf: VaultKdf): void {
  try {
    validateVaultKdf(kdf);
  } catch (error) {
    if (error instanceof VaultError) {
      throw new ApiError(400, error.code, error.message);
    }
    throw new ApiError(400, 'invalid_kdf', 'Vault KDF parameters are invalid');
  }
}

export function assertValidVaultBlob(blob: VaultBlobDTO, errorCode = 'invalid_vault_blob'): void {
  try {
    validateVaultBlob(blob);
  } catch (error) {
    if (error instanceof VaultError) {
      throw new ApiError(400, errorCode, error.message);
    }
    throw new ApiError(400, errorCode, 'Vault blob is invalid');
  }
}

/** Parse a strong or weak numeric ETag (`"4"` or `W/"4"`) into an integer revision. */
export function parseIfMatchRevision(
  header: string | undefined,
  options: { min?: number } = {},
): number | null {
  if (!header) return null;
  const min = options.min ?? 1;
  const cleaned = header.replace(/^W\//i, '').replace(/^"|"$/g, '').trim();
  if (/^\d+$/.test(cleaned)) {
    const parsed = Number.parseInt(cleaned, 10);
    return Number.isSafeInteger(parsed) && parsed >= min ? parsed : null;
  }
  return null;
}

/**
 * Sanitize and normalize a VaultBlobDTO inside Durable Objects (returns null on any defect).
 * Tolerates unknown optional non-security fields while strictly failing closed on
 * unsupported `v`, `alg`, `aadVersion`, `envelope`, `cryptoVersion`, or prototype keys.
 */
export function sanitizeVaultBlob(raw: unknown): VaultBlobDTO | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const candidate = raw as Record<string, unknown>;
  if (hasForbiddenProtoKey(candidate)) return null;
  if (candidate.v !== 1 || candidate.alg !== 'AES-256-GCM') return null;
  if (typeof candidate.iv !== 'string' || typeof candidate.ciphertext !== 'string') return null;
  if (
    candidate.aadVersion !== undefined &&
    candidate.aadVersion !== 1 &&
    candidate.aadVersion !== 2
  ) {
    return null;
  }
  if (candidate.envelope !== undefined && typeof candidate.envelope !== 'string') {
    return null;
  }
  if (candidate.cryptoVersion !== undefined && candidate.cryptoVersion !== 'clv1:aes256gcm') {
    return null;
  }
  const aadVersion = candidate.aadVersion as 1 | 2 | undefined;
  const envelope = candidate.envelope as string | undefined;
  const blob: VaultBlobDTO = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: candidate.iv,
    ciphertext: candidate.ciphertext,
    ...(aadVersion ? { aadVersion } : {}),
    ...(envelope ? { envelope } : {}),
  };
  try {
    validateVaultBlob(blob);
    return blob;
  } catch {
    return null;
  }
}

/**
 * Sanitize and normalize a VaultKdf descriptor inside Durable Objects (returns null on any defect).
 * Tolerates unknown optional non-security fields while strictly failing closed on
 * invalid/tampered KDF parameters, unsupported `cryptoVersion`, or prototype keys.
 */
export function sanitizeVaultKdf(raw: unknown): VaultKdf | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const candidate = raw as Record<string, unknown>;
  if (hasForbiddenProtoKey(candidate)) return null;
  if (candidate.name !== 'PBKDF2-SHA256' && candidate.name !== 'Argon2id') return null;
  if (typeof candidate.iterations !== 'number' || typeof candidate.salt !== 'string') return null;
  if (candidate.cryptoVersion !== undefined && candidate.cryptoVersion !== 'clv1:aes256gcm') {
    return null;
  }
  if (
    candidate.memory !== undefined &&
    (typeof candidate.memory !== 'number' || !Number.isInteger(candidate.memory))
  ) {
    return null;
  }
  if (
    candidate.parallelism !== undefined &&
    (typeof candidate.parallelism !== 'number' || !Number.isInteger(candidate.parallelism))
  ) {
    return null;
  }
  const kdf: VaultKdf =
    candidate.name === 'Argon2id'
      ? {
          name: 'Argon2id',
          iterations: candidate.iterations,
          memory: candidate.memory !== undefined ? candidate.memory : 64,
          parallelism: candidate.parallelism !== undefined ? candidate.parallelism : 4,
          salt: candidate.salt,
        }
      : {
          name: 'PBKDF2-SHA256',
          iterations: candidate.iterations,
          salt: candidate.salt,
        };
  try {
    validateVaultKdf(kdf);
    return kdf;
  } catch {
    return null;
  }
}
