import {
  DEFAULT_VAULT_AUTO_LOCK_MINUTES,
  base64ToBytes,
  bytesToBase64,
  decryptVaultItemWithFallback,
  exportVaultKey,
  generatePassword,
  importVaultKey,
  reconcileStaleVaultItem,
  reconcileVaultDelta,
  sealVaultItem,
  unlockVaultMaterial,
  type VaultItemDTO,
  type VaultItemPlaintext,
} from '@clavis/shared';
import { extensionApi } from './api';
import {
  clearAllVaultCaches,
  clearVaultRawKey,
  getVaultCache,
  getVaultRawKey,
  getVaultSessionMeta,
  listCachedVaultIdentityIds,
  setVaultCache,
  setVaultRawKey,
  type ClavisConfig,
} from './storage';

export const AUTO_LOCK_ALARM = 'clavis-auto-lock';

let cachedKey: CryptoKey | null = null;
let cachedAccountId: string | null = null;
let cachedBridgeKey: Uint8Array | null = null;

export class VaultLockedError extends Error {
  constructor() {
    super('Unlock the Clavis vault from the toolbar first.');
    this.name = 'VaultLockedError';
  }
}

export class VaultBridgeRequiredError extends Error {
  constructor() {
    super(
      'This credential was updated on mobile. Re-unlock the vault or link the mobile sync bridge in Settings to reconcile it.',
    );
    this.name = 'VaultBridgeRequiredError';
  }
}

export async function unlockVault(config: ClavisConfig, masterPassphrase: string): Promise<void> {
  const vaultKey = await extensionApi.getVaultKey(config);
  const material = await unlockVaultMaterial(masterPassphrase, vaultKey, { extractable: true });
  const raw = await exportVaultKey(material.key);
  await setVaultRawKey(raw, {
    accountId: material.accountId,
    bridgeKeyRaw: material.bridgeSymmetricKey ? bytesToBase64(material.bridgeSymmetricKey) : null,
  });
  cachedKey = await importVaultKey(raw);
  cachedAccountId = material.accountId;
  cachedBridgeKey = material.bridgeSymmetricKey;
  await chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: DEFAULT_VAULT_AUTO_LOCK_MINUTES });
}

export async function lockVault(): Promise<void> {
  cachedKey = null;
  cachedAccountId = null;
  if (cachedBridgeKey) {
    cachedBridgeKey.fill(0);
    cachedBridgeKey = null;
  }
  await clearVaultRawKey();
  await clearAllVaultCaches();
  await chrome.alarms.clear(AUTO_LOCK_ALARM);
}

export async function isVaultUnlocked(): Promise<boolean> {
  if (cachedKey) return true;
  return (await getVaultRawKey()) !== null;
}

async function getSessionVault(): Promise<{
  key: CryptoKey;
  accountId: string | null;
  bridgeKey: Uint8Array | null;
}> {
  if (cachedKey) {
    await touchVault();
    return { key: cachedKey, accountId: cachedAccountId, bridgeKey: cachedBridgeKey };
  }
  const raw = await getVaultRawKey();
  if (!raw) throw new VaultLockedError();
  const meta = await getVaultSessionMeta();
  cachedKey = await importVaultKey(raw);
  cachedAccountId = meta.accountId;
  cachedBridgeKey = meta.bridgeKeyRaw ? base64ToBytes(meta.bridgeKeyRaw) : null;
  await touchVault();
  return { key: cachedKey, accountId: cachedAccountId, bridgeKey: cachedBridgeKey };
}

export async function touchVault(): Promise<void> {
  if (await isVaultUnlocked()) {
    await chrome.alarms.create(AUTO_LOCK_ALARM, {
      delayInMinutes: DEFAULT_VAULT_AUTO_LOCK_MINUTES,
    });
  }
}

const syncQueues = new Map<string, Promise<VaultItemDTO[]>>();

/**
 * Serialized per-identity delta catch-up (F6):
 * - Always fetches from the last contiguous applied cursor (`existing?.revision ?? 0`).
 * - Overlapping sync calls are queued per identity so stale responses can never overwrite
 *   newer cursor/cache state.
 */
export async function syncVaultDelta(
  config: ClavisConfig,
  identityId: string,
): Promise<VaultItemDTO[]> {
  const previous = syncQueues.get(identityId) ?? Promise.resolve([]);
  const next = previous
    .catch(() => [] as VaultItemDTO[])
    .then(async () => {
      const existing = await getVaultCache(identityId);
      const since = existing?.revision ?? 0;
      try {
        const delta = await extensionApi.vaultDelta(config, identityId, since);
        const merged = reconcileVaultDelta(existing?.items ?? [], since, delta, (item) => item);
        await setVaultCache(identityId, {
          revision: merged.revision,
          items: merged.items,
          updatedAt: Date.now(),
        });
        return merged.items;
      } catch (error) {
        if (existing) return existing.items;
        throw error;
      }
    });
  syncQueues.set(identityId, next);
  try {
    return await next;
  } finally {
    if (syncQueues.get(identityId) === next) {
      syncQueues.delete(identityId);
    }
  }
}

export async function syncAllCachedVaults(config: ClavisConfig): Promise<void> {
  const identityIds = await listCachedVaultIdentityIds();
  await Promise.all(identityIds.map((id) => syncVaultDelta(config, id).catch(() => undefined)));
}

export async function findCredential(
  config: ClavisConfig,
  identityId: string,
  pageOrigin: string,
): Promise<{ username: string; password: string } | null> {
  const { key, accountId, bridgeKey } = await getSessionVault();
  const items = await syncVaultDelta(config, identityId);
  let page: URL;
  try {
    page = new URL(pageOrigin);
  } catch {
    return null;
  }
  if ((page.protocol !== 'https:' && page.protocol !== 'http:') || page.origin === 'null') {
    return null;
  }
  let sawStaleWithoutBridge = false;

  for (const item of items) {
    try {
      let plaintext: VaultItemPlaintext;
      if (item.nativeStale) {
        // N2: Fail-closed — never silently decrypt or autofill a stale pre-phone-edit native blob.
        const reconciled = await reconcileStaleVaultItem({
          key,
          item,
          accountId,
          identityId,
          origin: pageOrigin,
          bridgeSymmetricKey: bridgeKey,
        });
        if (reconciled.status === 'bridge_required') {
          sawStaleWithoutBridge = true;
          continue;
        }
        if (reconciled.status === 'unsupported_cipher') {
          continue;
        }
        plaintext = reconciled.plaintext;
        void extensionApi
          .updateVaultItem(config, item.id, {
            identityId,
            kind: item.kind,
            blob: reconciled.blob,
            baseRevision: item.revision,
            reconcileOnly: true,
          })
          .then(async (res) => {
            // N3b: Clear nativeStale locally so subsequent autofills avoid repeat reconcile PATCHes.
            const currentCache = await getVaultCache(identityId);
            if (!currentCache) return;
            const reconciledItem: VaultItemDTO = {
              ...item,
              ...res.item,
              blob: res.item?.blob ?? reconciled.blob,
              nativeStale: undefined,
              syncCipher: undefined,
            };
            const updatedItems = currentCache.items.map((cached) =>
              cached.id === item.id && cached.revision <= reconciledItem.revision
                ? reconciledItem
                : cached,
            );
            await setVaultCache(identityId, {
              revision: Math.max(currentCache.revision, reconciledItem.revision),
              items: updatedItems,
              updatedAt: Date.now(),
            });
          })
          .catch(() => undefined);
      } else {
        plaintext = await decryptVaultItemWithFallback(key, item, {
          accountId,
          identityId,
          origin: pageOrigin,
        });
      }
      if (!plaintext.url) continue;
      try {
        const url = new URL(plaintext.url);
        if (
          (url.protocol === 'https:' || url.protocol === 'http:') &&
          url.origin !== 'null' &&
          url.origin === page.origin
        ) {
          return { username: plaintext.username, password: plaintext.password };
        }
      } catch {
        // Ignore malformed stored URLs.
      }
    } catch {
      // A single corrupt item must not block the rest of the vault.
    }
  }
  if (sawStaleWithoutBridge) {
    throw new VaultBridgeRequiredError();
  }
  return null;
}

export async function generateAndSavePassword(
  config: ClavisConfig,
  identityId: string,
  pageOrigin: string,
): Promise<string> {
  const { key, accountId, bridgeKey } = await getSessionVault();
  const password = generatePassword(20);
  const id = crypto.randomUUID();
  const plaintext: VaultItemPlaintext = {
    label: new URL(pageOrigin).hostname,
    username: '',
    password,
    url: pageOrigin,
  };
  const { blob, syncCipher } = await sealVaultItem({
    key,
    plaintext,
    accountId,
    identityId,
    origin: pageOrigin,
    itemId: id,
    bridgeSymmetricKey: bridgeKey,
  });
  const created = await extensionApi.createVaultItem(config, {
    identityId,
    id,
    kind: 'password',
    blob,
    syncCipher,
  });
  // F6: Never advance the delta cursor from an individual POST response; keep the prior
  // cursor and immediately run a serialized contiguous delta catch-up.
  const existing = await getVaultCache(identityId);
  const priorRevision = existing?.revision ?? 0;
  const priorItems = (existing?.items ?? []).filter((item) => item.id !== created.item.id);
  await setVaultCache(identityId, {
    revision: priorRevision,
    items: [created.item, ...priorItems],
    updatedAt: Date.now(),
  });
  await syncVaultDelta(config, identityId).catch(() => undefined);
  return password;
}
