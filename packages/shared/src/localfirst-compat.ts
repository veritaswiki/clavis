import { validateVaultBlob } from './vault';
import { VaultError } from './vault-password';
import type { VaultItemDTO, VaultItemKind, VaultSyncDeltaDTO } from './vault-types';

/**
 * Local-First Mixed-Version Forward Compatibility Contract (Martin Kleppmann).
 *
 * Core invariant:
 * - Unknown optional NON-SECURITY fields written by newer clients/servers are
 *   tolerated and preserved across read/write/sync cycles on older clients.
 * - Security-critical fields (crypto version, cipher alg/v, AAD version, KDF,
 *   permissions/scopes/tools/ownerMode, prototype-pollution keys) remain strictly
 *   fail-closed so mixed-version sync can never silently downgrade or escalate.
 */

export const SUPPORTED_VAULT_CRYPTO_VERSIONS = ['clv1:aes256gcm'] as const;
export type SupportedVaultCryptoVersion = (typeof SUPPORTED_VAULT_CRYPTO_VERSIONS)[number];

export const FORBIDDEN_PROTO_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

export const SECURITY_CRITICAL_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'v',
  'alg',
  'aadVersion',
  'envelope',
  'cryptoVersion',
  'securityVersion',
  'kdf',
  'permissions',
  'scopes',
  'allowedTools',
  'ownerMode',
  'tier',
  'credentialIds',
  'federatedClaims',
  'role',
]);

const VALID_ITEM_KINDS: ReadonlySet<VaultItemKind> = new Set(['password', 'passkey']);
const MAX_PROTO_SCAN_DEPTH = 8;
const MAX_COMPAT_EXTENSIONS = 32;

export function isForbiddenProtoKey(key: string): boolean {
  return FORBIDDEN_PROTO_KEYS.has(key);
}

/**
 * Recursively detects prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * as own enumerable properties on plain objects/arrays.
 */
export function hasForbiddenProtoKey(value: unknown, depth = 0): boolean {
  if (depth > MAX_PROTO_SCAN_DEPTH || value === null || typeof value !== 'object') {
    return false;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      if (hasForbiddenProtoKey(entry, depth + 1)) return true;
    }
    return false;
  }
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (isForbiddenProtoKey(key)) return true;
    if (hasForbiddenProtoKey((value as Record<string, unknown>)[key], depth + 1)) return true;
  }
  return false;
}

/**
 * Fail-closed check for vault blob `cryptoVersion`.
 * Only `clv1:aes256gcm` is supported for AES-GCM vault blobs; future/unknown
 * algorithms (e.g. `clv2:pq-hybrid` or `clv3:*`) must fail closed rather than
 * silently stripping or downgrading.
 */
export function assertSupportedVaultCryptoVersion(version: unknown): SupportedVaultCryptoVersion {
  if (version === 'clv1:aes256gcm') {
    return version;
  }
  throw new VaultError(
    'unsupported_crypto_version',
    `Unsupported vault cryptoVersion: ${typeof version === 'string' ? version : typeof version}`,
  );
}

function assertValidSecurityVersion(value: unknown): void {
  if (value === undefined) return;
  if (value !== 1) {
    throw new VaultError(
      'unsupported_security_version',
      `Unsupported sync securityVersion: ${String(value)}`,
    );
  }
}

function assertNoUnsupportedSecurityMetadata(record: Record<string, unknown>, context: string): void {
  if (hasForbiddenProtoKey(record)) {
    throw new VaultError('invalid_sync_payload', `${context} contains a forbidden property key`);
  }
  if (record.cryptoVersion !== undefined) {
    assertSupportedVaultCryptoVersion(record.cryptoVersion);
  }
  assertValidSecurityVersion(record.securityVersion);
}

function parseForwardCompatVaultItem(raw: unknown): VaultItemDTO {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new VaultError('invalid_sync_payload', 'Vault sync item must be an object');
  }
  const item = raw as Record<string, unknown>;
  assertNoUnsupportedSecurityMetadata(item, 'Vault sync item');

  if (typeof item.id !== 'string' || !item.id.trim()) {
    throw new VaultError('invalid_sync_payload', 'Vault sync item is missing a valid id');
  }
  if (typeof item.identityId !== 'string' || !item.identityId.trim()) {
    throw new VaultError('invalid_sync_payload', 'Vault sync item is missing a valid identityId');
  }
  if (typeof item.kind !== 'string' || !VALID_ITEM_KINDS.has(item.kind as VaultItemKind)) {
    throw new VaultError(
      'unsupported_item_kind',
      `Unsupported vault item kind: ${String(item.kind)}`,
    );
  }
  if (typeof item.revision !== 'number' || !Number.isSafeInteger(item.revision) || item.revision < 0) {
    throw new VaultError('invalid_sync_payload', 'Vault sync item revision must be a non-negative integer');
  }
  if (typeof item.createdAt !== 'string' || typeof item.updatedAt !== 'string') {
    throw new VaultError('invalid_sync_payload', 'Vault sync item timestamps are invalid');
  }

  // Fail-closed cryptographic blob validation (checks v, alg, aadVersion, envelope, cryptoVersion)
  if (!item.blob || typeof item.blob !== 'object' || Array.isArray(item.blob)) {
    throw new VaultError('invalid_blob', 'Vault sync item blob must be an object');
  }
  assertNoUnsupportedSecurityMetadata(item.blob as Record<string, unknown>, 'Vault blob');
  validateVaultBlob(item.blob as VaultItemDTO['blob']);

  // Tolerate unknown optional non-security metadata fields on the item DTO
  return {
    id: item.id,
    identityId: item.identityId,
    kind: item.kind as VaultItemKind,
    blob: item.blob as VaultItemDTO['blob'],
    revision: item.revision,
    ...(typeof item.nativeStale === 'boolean' ? { nativeStale: item.nativeStale } : {}),
    ...(typeof item.bwSynced === 'boolean' ? { bwSynced: item.bwSynced } : {}),
    ...(item.syncCipher !== undefined ? { syncCipher: item.syncCipher as VaultItemDTO['syncCipher'] } : {}),
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
  };
}

/**
 * Parses a `/api/v1/vault/delta` sync envelope with mixed-version forward compatibility:
 * - Tolerates unknown optional non-security fields added by newer servers (e.g. `schemaVersion`,
 *   `serverCapabilities`, `syncHint`, `x_*`) without crashing older clients.
 * - Strictly fails closed on unsupported security versions, crypto versions, item kinds,
 *   malformed blobs, or prototype-pollution keys.
 */
export function parseForwardCompatSyncDelta(raw: unknown): VaultSyncDeltaDTO {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new VaultError('invalid_sync_payload', 'Vault sync delta must be an object');
  }
  const record = raw as Record<string, unknown>;
  assertNoUnsupportedSecurityMetadata(record, 'Vault sync delta');

  if (
    typeof record.revision !== 'number' ||
    !Number.isSafeInteger(record.revision) ||
    record.revision < 0
  ) {
    throw new VaultError('invalid_sync_payload', 'Vault sync delta revision must be a non-negative integer');
  }
  if (!Array.isArray(record.items)) {
    throw new VaultError('invalid_sync_payload', 'Vault sync delta items must be an array');
  }
  if (!Array.isArray(record.deletedIds) || !record.deletedIds.every((id) => typeof id === 'string')) {
    throw new VaultError('invalid_sync_payload', 'Vault sync delta deletedIds must be a string array');
  }

  const items = record.items.map((entry) => parseForwardCompatVaultItem(entry));
  const pendingSyncCiphers = Array.isArray(record.pendingSyncCiphers)
    ? (record.pendingSyncCiphers as VaultSyncDeltaDTO['pendingSyncCiphers'])
    : undefined;

  return {
    revision: record.revision,
    items,
    deletedIds: [...record.deletedIds],
    ...(pendingSyncCiphers !== undefined ? { pendingSyncCiphers } : {}),
  };
}

/**
 * Merges updates into an existing local-first config/metadata object while preserving
 * unknown optional non-security fields from newer versions.
 * Fails closed on prototype-pollution keys or blocked security-override keys.
 */
export function mergeForwardCompatRecord(
  existing: Record<string, unknown> | null,
  updates: Record<string, unknown>,
  options: {
    blockedSecurityKeys?: ReadonlySet<string>;
    maxExtraKeys?: number;
  } = {},
): Record<string, unknown> {
  const blocked = options.blockedSecurityKeys ?? SECURITY_CRITICAL_ENVELOPE_KEYS;
  const maxExtra = options.maxExtraKeys ?? MAX_COMPAT_EXTENSIONS;
  const updateKeys = new Set(Object.keys(updates));
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  let extraCount = 0;

  if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
    if (hasForbiddenProtoKey(existing)) {
      throw new VaultError('invalid_compat_record', 'Existing record contains forbidden prototype key');
    }
    for (const [key, value] of Object.entries(existing)) {
      if (isForbiddenProtoKey(key)) {
        throw new VaultError('invalid_compat_record', `Forbidden key: ${key}`);
      }
      if (updateKeys.has(key)) continue;
      if (blocked.has(key)) {
        throw new VaultError(
          'forbidden_security_extension',
          `Security-critical field "${key}" cannot be silently preserved across versions`,
        );
      }
      extraCount += 1;
      if (extraCount > maxExtra) {
        throw new VaultError(
          'invalid_compat_record',
          `Too many unknown extension fields (max ${maxExtra})`,
        );
      }
      out[key] = value;
    }
  }

  if (hasForbiddenProtoKey(updates)) {
    throw new VaultError('invalid_compat_record', 'Update payload contains forbidden prototype key');
  }
  for (const [key, value] of Object.entries(updates)) {
    if (isForbiddenProtoKey(key)) {
      throw new VaultError('invalid_compat_record', `Forbidden key: ${key}`);
    }
    out[key] = value;
  }

  return { ...out };
}
