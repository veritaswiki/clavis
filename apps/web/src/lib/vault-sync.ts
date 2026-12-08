import {
  BW_CIPHER_TYPE_LOGIN,
  decryptBwLoginCipher,
  decryptVaultItemWithFallback,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  reconcileStaleVaultItem,
  reconcileVaultDelta,
  sealVaultItem,
  vaultItemAadV2,
  zeroize,
  type IdentityDTO,
  type KeyedAsyncQueue,
  type VaultItemDTO,
  type VaultItemPlaintext,
} from '@clavis/shared';
import { api } from './api';

const SYNC_CONCURRENCY = 4;

async function runWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  const workerCount = Math.max(1, Math.min(limit, items.length));
  let nextIndex = 0;
  const runWorker = async () => {
    while (nextIndex < items.length) {
      const index = nextIndex;
      nextIndex += 1;
      results[index] = await worker(items[index] as T);
    }
  };
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  return results;
}

export interface DecryptedVaultItem {
  item: VaultItemDTO;
  identity: IdentityDTO;
  plaintext: VaultItemPlaintext | null;
  error: string | null;
}

export interface VaultEditorState {
  mode: 'create' | 'edit';
  id: string;
  identityId: string;
  baseRevision?: number;
  label: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  touchedLabel?: boolean;
  touchedUsername?: boolean;
  touchedUrl?: boolean;
}

export interface VaultSyncApi {
  vaultDelta: typeof api.vaultDelta;
  createVaultItem: typeof api.createVaultItem;
  updateVaultItem: typeof api.updateVaultItem;
}

export interface VaultRevisionStore {
  read: (identityId: string) => number;
  write: (identityId: string, revision: number) => void;
}

export function createBrowserRevisionStore(
  accountId: string | null,
  memoryCache: Record<string, number>,
): VaultRevisionStore {
  const storageKey = (identityId: string) =>
    `clavis:vault:rev:${accountId ?? 'owner'}:${identityId}`;

  return {
    read(identityId: string): number {
      const mem = memoryCache[identityId];
      if (typeof mem === 'number') return mem;
      try {
        const raw =
          typeof window !== 'undefined' ? window.localStorage.getItem(storageKey(identityId)) : null;
        const parsed = raw ? Number.parseInt(raw, 10) : 0;
        if (Number.isInteger(parsed) && parsed > 0) {
          memoryCache[identityId] = parsed;
          return parsed;
        }
      } catch (err) {
        void err;
      }
      return 0;
    },
    write(identityId: string, revision: number): void {
      memoryCache[identityId] = revision;
      try {
        if (typeof window !== 'undefined') {
          window.localStorage.setItem(storageKey(identityId), String(revision));
        }
      } catch (err) {
        void err;
      }
    },
  };
}

async function syncSingleIdentity(params: {
  cryptoKey: CryptoKey;
  identity: IdentityDTO;
  accountId: string | null;
  bridgeSymmetricKey: Uint8Array | null;
  currentEntries: Array<DecryptedVaultItem & { id: string }>;
  full: boolean;
  loadedIdentities: Set<string>;
  backfilledIds: Set<string>;
  revisions: VaultRevisionStore;
  client: VaultSyncApi;
}): Promise<{ items: DecryptedVaultItem[]; maxRevision: number }> {
  const {
    cryptoKey,
    identity,
    accountId,
    bridgeSymmetricKey,
    currentEntries,
    full,
    loadedIdentities,
    backfilledIds,
    revisions,
    client,
  } = params;

  const persistedRev = full ? 0 : revisions.read(identity.id);
  const hasHydrated = !full && loadedIdentities.has(identity.id);
  const since = hasHydrated ? persistedRev : 0;
  const delta = await client.vaultDelta(identity.id, since);

  const decryptedDelta = await runWithConcurrency(
    delta.items,
    SYNC_CONCURRENCY,
    async (item) => {
      try {
        let activeItem = item;
        let plaintext: VaultItemPlaintext;
        if (item.nativeStale) {
          const reconciledResult = await reconcileStaleVaultItem({
            key: cryptoKey,
            item,
            accountId,
            identityId: identity.id,
            origin: identity.origin,
            bridgeSymmetricKey,
          });
          if (reconciledResult.status === 'bridge_required') {
            return {
              id: item.id,
              item,
              identity,
              plaintext: null,
              error:
                'Updated on mobile. Link or re-unlock your mobile sync bridge in Settings to decrypt the latest password.',
            };
          }
          if (reconciledResult.status === 'unsupported_cipher') {
            throw new Error('Unsupported mobile cipher type');
          }
          plaintext = reconciledResult.plaintext;
          try {
            const reconciled = await client.updateVaultItem(item.id, {
              identityId: identity.id,
              kind: item.kind,
              blob: reconciledResult.blob,
              baseRevision: item.revision,
              reconcileOnly: true,
            });
            activeItem = reconciled.item;
          } catch (err) {
            void err;
          }
        } else {
          plaintext = await decryptVaultItemWithFallback(cryptoKey, item, {
            accountId,
            identityId: identity.id,
            origin: identity.origin,
          });
          if (
            bridgeSymmetricKey &&
            item.bwSynced === false &&
            !backfilledIds.has(item.id)
          ) {
            backfilledIds.add(item.id);
            try {
              const syncCipher = await encryptBwLoginCipherPayload(
                plaintext,
                bridgeSymmetricKey,
                { id: item.id, origin: identity.origin },
              );
              const backfilled = await client.updateVaultItem(item.id, {
                identityId: identity.id,
                kind: item.kind,
                blob: item.blob,
                baseRevision: item.revision,
                syncCipher,
              });
              activeItem = backfilled.item;
            } catch (err) {
              void err;
              backfilledIds.delete(item.id);
            }
          }
        }
        return { id: item.id, item: activeItem, identity, plaintext, error: null };
      } catch (err) {
        void err;
        return {
          id: item.id,
          item,
          identity,
          plaintext: null,
          error: 'Could not decrypt this item with the current key.',
        };
      }
    },
  );

  const decryptedById = new Map(decryptedDelta.map((entry) => [entry.id, entry]));
  const merged = reconcileVaultDelta(
    currentEntries,
    since,
    delta,
    (item) =>
      decryptedById.get(item.id) ?? {
        id: item.id,
        item,
        identity,
        plaintext: null,
        error: 'Could not decrypt this item with the current key.',
      },
  );
  const maxRevision = decryptedDelta.reduce(
    (acc, entry) => Math.max(acc, entry.item.revision),
    merged.revision,
  );
  const hasUnresolvedError = decryptedDelta.some((entry) => entry.error !== null);

  if (!hasUnresolvedError) {
    revisions.write(identity.id, merged.revision);
  }
  loadedIdentities.add(identity.id);
  return {
    maxRevision,
    items: merged.items.map(
      ({ item, identity: ownerIdentity, plaintext, error }): DecryptedVaultItem => ({
        item,
        identity: ownerIdentity,
        plaintext,
        error,
      }),
    ),
  };
}

export async function syncAllVaultIdentities(params: {
  cryptoKey: CryptoKey;
  identities: ReadonlyArray<IdentityDTO>;
  existingItems: ReadonlyArray<DecryptedVaultItem>;
  identityItemsCache?: Map<string, DecryptedVaultItem[]>;
  accountId: string | null;
  bridgeSymmetricKey: Uint8Array | null;
  full?: boolean;
  loadedIdentities: Set<string>;
  backfilledIds: Set<string>;
  revisions: VaultRevisionStore;
  enqueueIdentity: KeyedAsyncQueue<string>;
  client?: VaultSyncApi;
}): Promise<{ items: DecryptedVaultItem[]; maxRevision: number }> {
  const client = params.client ?? api;
  const full = Boolean(params.full);
  const workingBridgeKey = params.bridgeSymmetricKey
    ? new Uint8Array(params.bridgeSymmetricKey)
    : null;
  const readCurrentEntriesForIdentity = (
    identityId: string,
  ): Array<DecryptedVaultItem & { id: string }> => {
    if (full) return [];
    const cached = params.identityItemsCache?.get(identityId);
    if (cached) {
      return cached.map((entry) => ({ ...entry, id: entry.item.id }));
    }
    const list: Array<DecryptedVaultItem & { id: string }> = [];
    for (const entry of params.existingItems) {
      if (entry.identity.id === identityId) {
        list.push({ ...entry, id: entry.item.id });
      }
    }
    return list;
  };

  try {
    const groupResults = await runWithConcurrency(
      params.identities,
      SYNC_CONCURRENCY,
      (identity) =>
        params.enqueueIdentity(identity.id, async () => {
          const res = await syncSingleIdentity({
            cryptoKey: params.cryptoKey,
            identity,
            accountId: params.accountId,
            bridgeSymmetricKey: workingBridgeKey,
            currentEntries: readCurrentEntriesForIdentity(identity.id),
            full,
            loadedIdentities: params.loadedIdentities,
            backfilledIds: params.backfilledIds,
            revisions: params.revisions,
            client,
          });
          params.identityItemsCache?.set(identity.id, res.items);
          return res;
        }),
    );

    let maxRevision = 0;
    let allItems: DecryptedVaultItem[] = [];
    for (const res of groupResults) {
      if (res.maxRevision > maxRevision) maxRevision = res.maxRevision;
      allItems.push(...res.items);
    }

    if (workingBridgeKey && params.identities.length > 0) {
      try {
        const pendingDelta = await client.vaultDelta(undefined, 0, true);
        const pending = pendingDelta.pendingSyncCiphers ?? [];
        const adopted: DecryptedVaultItem[] = [];
        for (const entry of pending) {
          const { cipher, revision: cipherRevision } = entry;
          if (cipher.type !== BW_CIPHER_TYPE_LOGIN || cipher.deletedDate) continue;
          try {
            const plaintext = await decryptBwLoginCipher(cipher, workingBridgeKey);
            if (!plaintext) continue;
            let targetIdentity: IdentityDTO | undefined;
            if (plaintext.url) {
              try {
                const parsedUrl = new URL(plaintext.url);
                targetIdentity =
                  params.identities.find((i) => i.origin === parsedUrl.origin) ??
                  params.identities.find((i) => i.site === parsedUrl.hostname);
              } catch (err) {
                void err;
              }
            }
            targetIdentity ??=
              params.identities.find((i) => i.status === 'active') ?? params.identities[0];
            if (!targetIdentity) continue;
            const aad = vaultItemAadV2({
              accountId: params.accountId ?? targetIdentity.id,
              identityId: targetIdentity.id,
              origin: targetIdentity.origin,
              itemId: cipher.id,
            });
            const blob = await encryptVaultItem(params.cryptoKey, plaintext, aad, { aadVersion: 2 });
            const created = await client.createVaultItem({
              identityId: targetIdentity.id,
              id: cipher.id,
              kind: 'password',
              blob,
              reconcileFromCipher: true,
              baseRevision: cipherRevision,
            });
            if (created.item.revision > maxRevision) maxRevision = created.item.revision;
            adopted.push({
              item: created.item,
              identity: targetIdentity,
              plaintext,
              error: null,
            });
          } catch (err) {
            void err;
          }
        }
        if (adopted.length > 0) {
          const adoptedIds = new Set(adopted.map((e) => e.item.id));
          allItems = [...adopted, ...allItems.filter((e) => !adoptedIds.has(e.item.id))];
          if (params.identityItemsCache) {
            const adoptedByIdentity = new Map<string, DecryptedVaultItem[]>();
            for (const entry of adopted) {
              const list = adoptedByIdentity.get(entry.identity.id);
              if (list) {
                list.push(entry);
              } else {
                adoptedByIdentity.set(entry.identity.id, [entry]);
              }
            }
            for (const [identityId, entries] of adoptedByIdentity) {
              const entryIds = new Set(entries.map((e) => e.item.id));
              const existingCached = params.identityItemsCache.get(identityId) ?? [];
              params.identityItemsCache.set(identityId, [
                ...entries,
                ...existingCached.filter((e) => !entryIds.has(e.item.id)),
              ]);
            }
          }
        }
      } catch (err) {
        void err;
      }
    }

    return { items: allItems, maxRevision };
  } finally {
    zeroize(workingBridgeKey);
  }
}

export async function saveVaultCredential(params: {
  editor: VaultEditorState;
  key: CryptoKey;
  accountId: string | null;
  bridgeSymmetricKey: Uint8Array | null;
  identities: ReadonlyArray<IdentityDTO>;
  fallbackOrigin: string;
  client?: VaultSyncApi;
}): Promise<{ syncedToMobile: boolean }> {
  const { editor, key, accountId, bridgeSymmetricKey, identities, fallbackOrigin } = params;
  const client = params.client ?? api;

  const plaintext: VaultItemPlaintext = {
    label: editor.label.trim(),
    username: editor.username.trim(),
    password: editor.password,
    ...(editor.url.trim() ? { url: editor.url.trim() } : {}),
    ...(editor.notes.trim() ? { notes: editor.notes.trim() } : {}),
  };
  const targetIdentity = identities.find((i) => i.id === editor.identityId);
  const itemOrigin = targetIdentity?.origin || editor.url.trim() || fallbackOrigin;
  const itemId = editor.mode === 'create' ? crypto.randomUUID() : editor.id;

  const workingBridgeKey = bridgeSymmetricKey ? new Uint8Array(bridgeSymmetricKey) : null;
  let sealed: Awaited<ReturnType<typeof sealVaultItem>>;
  try {
    sealed = await sealVaultItem({
      key,
      plaintext,
      accountId,
      identityId: editor.identityId,
      origin: itemOrigin,
      itemId,
      bridgeSymmetricKey: workingBridgeKey,
    });
  } finally {
    zeroize(workingBridgeKey);
    plaintext.password = '';
    if (plaintext.notes !== undefined) plaintext.notes = '';
  }

  const { blob, syncCipher } = sealed;

  if (editor.mode === 'create') {
    await client.createVaultItem({
      identityId: editor.identityId,
      id: itemId,
      kind: 'password',
      blob,
      syncCipher,
    });
  } else {
    await client.updateVaultItem(editor.id, {
      identityId: editor.identityId,
      kind: 'password',
      blob,
      baseRevision: editor.baseRevision ?? 1,
      syncCipher,
    });
  }

  return { syncedToMobile: Boolean(syncCipher) };
}
