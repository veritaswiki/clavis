import { decryptBwLoginCipher, encryptBwLoginCipherPayload } from './bitwarden';
import type { BwLoginCipherPayload } from './bitwarden-types';
import type {
  VaultBlobDTO,
  VaultItemDTO,
  VaultItemPlaintext,
  VaultKdf,
  VaultKeyDTO,
  VaultSyncDeltaDTO,
} from './types';
import {
  createArgon2idVaultKdf,
  createVaultCheck,
  decryptVaultItem,
  deriveVaultKey,
  encryptVaultItem,
  unwrapRawSecret,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  verifyVaultCheck,
  wrapRawSecret,
} from './vault';

/**
 * High-level zero-knowledge vault client workflows shared by both the web
 * console (`@clavis/web`) and the Chrome extension (`@clavis/extension`).
 *
 * Centralizing these workflows eliminates crypto divergence across clients:
 * - Master passphrase unlock + optional 64-byte mobile bridge key unwrap
 * - Ordered AAD v2 (account+identity -> identity) -> v1 fallback decryption
 * - Dual-write AAD v2 native + mobile Bitwarden cipher sealing
 * - Fail-closed N2/F3 reconciliation for mobile-edited (`nativeStale`) items
 */

export const INVALID_VAULT_PASSPHRASE_MESSAGE =
  'That master passphrase does not unlock this vault.';

export interface UnlockedVaultMaterial {
  key: CryptoKey;
  accountId: string | null;
  bridgeSymmetricKey: Uint8Array | null;
}

export async function unlockVaultMaterial(
  masterPassphrase: string,
  vaultKey: VaultKeyDTO,
  options: { extractable?: boolean; fallbackAccountId?: string | null } = {},
): Promise<UnlockedVaultMaterial> {
  const key = await deriveVaultKey(masterPassphrase, vaultKey.kdf, {
    extractable: options.extractable ?? false,
  });
  const valid = await verifyVaultCheck(key, vaultKey.check);
  if (!valid) {
    throw new Error(INVALID_VAULT_PASSPHRASE_MESSAGE);
  }
  const accountId = vaultKey.accountId ?? options.fallbackAccountId ?? null;
  let bridgeSymmetricKey: Uint8Array | null = null;
  if (vaultKey.bridgeKey && accountId) {
    try {
      const unwrapped = await unwrapRawSecret(key, vaultKey.bridgeKey, vaultBridgeAad(accountId));
      if (unwrapped.length === 64) bridgeSymmetricKey = unwrapped;
    } catch {
      bridgeSymmetricKey = null;
    }
  }
  return { key, accountId, bridgeSymmetricKey };
}

export async function decryptVaultItemWithFallback(
  key: CryptoKey,
  item: Pick<VaultItemDTO, 'id' | 'blob'>,
  binding: {
    accountId: string | null;
    identityId: string;
    origin?: string | null;
  },
): Promise<VaultItemPlaintext> {
  const candidates: string[] = [];
  if (item.blob.aadVersion === 2 && binding.origin) {
    if (binding.accountId) {
      candidates.push(
        vaultItemAadV2({
          accountId: binding.accountId,
          identityId: binding.identityId,
          origin: binding.origin,
          itemId: item.id,
        }),
      );
    }
    candidates.push(
      vaultItemAadV2({
        accountId: binding.identityId,
        origin: binding.origin,
        itemId: item.id,
      }),
    );
  }
  candidates.push(vaultItemAad(binding.identityId, item.id));

  let lastError: unknown;
  for (const aad of candidates) {
    try {
      return await decryptVaultItem(key, item.blob, aad);
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError;
}

export async function sealVaultItem(input: {
  key: CryptoKey;
  plaintext: VaultItemPlaintext;
  accountId: string | null;
  identityId: string;
  origin: string;
  itemId: string;
  bridgeSymmetricKey?: Uint8Array | null;
}): Promise<{ blob: VaultBlobDTO; syncCipher: BwLoginCipherPayload | null }> {
  const aad = vaultItemAadV2({
    accountId: input.accountId ?? input.identityId,
    identityId: input.identityId,
    origin: input.origin,
    itemId: input.itemId,
  });
  const blob = await encryptVaultItem(input.key, input.plaintext, aad, { aadVersion: 2 });
  const syncCipher = input.bridgeSymmetricKey
    ? await encryptBwLoginCipherPayload(input.plaintext, input.bridgeSymmetricKey, {
        id: input.itemId,
        origin: input.origin,
      })
    : null;
  return { blob, syncCipher };
}

export type StaleVaultReconcileResult =
  | { status: 'reconciled'; plaintext: VaultItemPlaintext; blob: VaultBlobDTO }
  | { status: 'bridge_required' }
  | { status: 'unsupported_cipher' };

/**
 * Fail-closed N2/F3 handler for items edited on mobile Bitwarden clients
 * (`item.nativeStale === true`). Never falls back to decrypting the stale
 * pre-mobile-edit native blob when the bridge key is unavailable.
 */
export async function reconcileStaleVaultItem(input: {
  key: CryptoKey;
  item: Pick<VaultItemDTO, 'id' | 'syncCipher'>;
  accountId: string | null;
  identityId: string;
  origin: string;
  bridgeSymmetricKey: Uint8Array | null;
}): Promise<StaleVaultReconcileResult> {
  if (!input.item.syncCipher || !input.bridgeSymmetricKey) {
    return { status: 'bridge_required' };
  }
  const plaintext = await decryptBwLoginCipher(input.item.syncCipher, input.bridgeSymmetricKey);
  if (!plaintext) {
    return { status: 'unsupported_cipher' };
  }
  const aad = vaultItemAadV2({
    accountId: input.accountId ?? input.identityId,
    identityId: input.identityId,
    origin: input.origin,
    itemId: input.item.id,
  });
  const blob = await encryptVaultItem(input.key, plaintext, aad, { aadVersion: 2 });
  return { status: 'reconciled', plaintext, blob };
}

/**
 * Verify the user's current master passphrase against `(currentKdf, currentCheck)`
 * before deriving a new KDF key and re-encrypting vault items & bridge key (N1).
 * Fails fast without deriving the new key or mutating anything if the passphrase
 * does not unlock the current vault, preventing permanent zero-knowledge lockout
 * from a typo in the confirmation input.
 */
export async function prepareVaultKdfMigration(input: {
  passphrase: string;
  currentKdf: VaultKdf;
  currentCheck: VaultBlobDTO;
  accountId: string | null;
  items: ReadonlyArray<{
    id: string;
    identityId: string;
    origin: string;
    plaintext: VaultItemPlaintext;
  }>;
  bridgeSymmetricKey?: Uint8Array | null;
  nextKdf?: VaultKdf;
}): Promise<{
  nextKdf: VaultKdf;
  nextKey: CryptoKey;
  nextCheck: VaultBlobDTO;
  items: Array<{ id: string; blob: VaultBlobDTO }>;
  bridgeKey?: VaultBlobDTO;
}> {
  const currentCandidate = await deriveVaultKey(input.passphrase, input.currentKdf);
  const verified = await verifyVaultCheck(currentCandidate, input.currentCheck);
  if (!verified) {
    throw new Error('That master passphrase does not match your current vault passphrase.');
  }

  const nextKdf = input.nextKdf ?? createArgon2idVaultKdf();
  const nextKey = await deriveVaultKey(input.passphrase, nextKdf);
  const nextCheck = await createVaultCheck(nextKey);
  const items = await Promise.all(
    input.items.map(async (entry) => {
      const aad = vaultItemAadV2({
        accountId: input.accountId ?? entry.identityId,
        identityId: entry.identityId,
        origin: entry.origin,
        itemId: entry.id,
      });
      const blob = await encryptVaultItem(nextKey, entry.plaintext, aad, { aadVersion: 2 });
      return { id: entry.id, blob };
    }),
  );
  const bridgeKey =
    input.bridgeSymmetricKey && input.accountId
      ? await wrapRawSecret(nextKey, input.bridgeSymmetricKey, vaultBridgeAad(input.accountId))
      : undefined;

  return {
    nextKdf,
    nextKey,
    nextCheck,
    items,
    ...(bridgeKey ? { bridgeKey } : {}),
  };
}

/**
 * Incrementally merge a `/api/v1/vault/delta` response into a client's cached
 * vault items, applying both upserts and tombstone deletions while preserving
 * unaffected entries and advancing the applied revision monotonically.
 */
export function reconcileVaultDelta<T extends { id: string }>(
  current: readonly T[],
  currentRevision: number,
  delta: VaultSyncDeltaDTO,
  mapItem: (item: VaultItemDTO) => T,
): { items: T[]; revision: number; changed: boolean } {
  const deleted = new Set(delta.deletedIds);
  const byId = new Map<string, T>();
  let changed = false;

  for (const entry of current) {
    if (deleted.has(entry.id)) {
      changed = true;
      continue;
    }
    byId.set(entry.id, entry);
  }

  for (const item of delta.items) {
    if (deleted.has(item.id)) continue;
    byId.set(item.id, mapItem(item));
    changed = true;
  }

  const nextRevision = Math.max(currentRevision, delta.revision);
  return {
    items: Array.from(byId.values()),
    revision: nextRevision,
    changed,
  };
}
