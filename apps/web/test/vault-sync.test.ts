import { describe, expect, it, vi } from 'vitest';
import {
  BW_CIPHER_TYPE_LOGIN,
  BW_KDF_ARGON2ID,
  createBwInitialKeyMaterial,
  createKeyedAsyncQueue,
  createVaultKdf,
  decryptVaultItemWithFallback,
  deriveVaultKey,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  vaultItemAadV2,
  type IdentityDTO,
  type VaultItemDTO,
  type VaultItemPlaintext,
} from '@clavis/shared';
import {
  saveVaultCredential,
  syncAllVaultIdentities,
  type DecryptedVaultItem,
  type VaultRevisionStore,
  type VaultSyncApi,
} from '../src/lib/vault-sync';

function makeIdentity(id: string, site: string): IdentityDTO {
  return {
    id,
    origin: `https://${site}`,
    site,
    registrableDomain: site,
    label: site,
    alias: `alias@${site}`,
    status: 'active',
    messageCount: 0,
    vaultItemCount: 0,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
    lastReceivedAt: null,
  };
}

function makeMemoryRevisions(): VaultRevisionStore {
  const map = new Map<string, number>();
  return {
    read: (id) => map.get(id) ?? 0,
    write: (id, rev) => {
      map.set(id, rev);
    },
  };
}

describe('web vault-sync (F3, F6, N2, dual-write)', () => {
  it('syncs delta items, reconciles mobile-edited nativeStale items with bridge key, and fails closed without bridge key', async () => {
    const accountId = crypto.randomUUID();
    const identity = makeIdentity(crypto.randomUUID(), 'app.example');
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('web-vault-passphrase', kdf);
    const bw = await createBwInitialKeyMaterial('owner@example.com', 'mobile-sync-pass', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });

    const itemId = crypto.randomUUID();
    const staleBlob = await encryptVaultItem(
      key,
      { label: 'App', username: 'u@app.example', password: 'old-password', url: identity.origin },
      vaultItemAadV2({ accountId, identityId: identity.id, origin: identity.origin, itemId }),
      { aadVersion: 2 },
    );
    const mobilePlain: VaultItemPlaintext = {
      label: 'App',
      username: 'u@app.example',
      password: 'new-mobile-password',
      url: identity.origin,
    };
    const bwPayload = await encryptBwLoginCipherPayload(mobilePlain, bw.symmetricKey, {
      id: itemId,
      origin: identity.origin,
    });

    const staleItem: VaultItemDTO = {
      id: itemId,
      identityId: identity.id,
      kind: 'password',
      blob: staleBlob,
      revision: 4,
      nativeStale: true,
      bwSynced: true,
      syncCipher: {
        object: 'cipher',
        id: itemId,
        organizationId: null,
        folderId: null,
        type: BW_CIPHER_TYPE_LOGIN,
        name: bwPayload.name,
        notes: bwPayload.notes ?? null,
        favorite: false,
        reprompt: 0,
        key: null,
        login: bwPayload.login ?? null,
        secureNote: null,
        card: null,
        identity: null,
        sshKey: null,
        fields: null,
        passwordHistory: null,
        attachments: null,
        organizationUseTotp: false,
        edit: true,
        viewPassword: true,
        collectionIds: [],
        revisionDate: '2026-12-01T00:05:00.000Z',
        creationDate: '2026-12-01T00:00:00.000Z',
        deletedDate: null,
      },
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:05:00.000Z',
    };

    const updateVaultItem = vi.fn(async (_id, input) => ({
      item: { ...staleItem, blob: input.blob, nativeStale: undefined, syncCipher: undefined },
      count: 1,
    }));
    const client: VaultSyncApi = {
      vaultDelta: vi.fn(async (identityId) =>
        identityId
          ? { revision: 4, items: [staleItem], deletedIds: [] }
          : { revision: 4, items: [], deletedIds: [], pendingSyncCiphers: [] },
      ),
      createVaultItem: vi.fn(),
      updateVaultItem,
    };

    // 1. Without bridge key: fails closed (N2 — does NOT expose stale old-password)
    const noBridge = await syncAllVaultIdentities({
      cryptoKey: key,
      identities: [identity],
      existingItems: [],
      accountId,
      bridgeSymmetricKey: null,
      full: true,
      loadedIdentities: new Set(),
      backfilledIds: new Set(),
      revisions: makeMemoryRevisions(),
      enqueueIdentity: createKeyedAsyncQueue(),
      client,
    });
    expect(noBridge.items).toHaveLength(1);
    expect(noBridge.items[0]!.plaintext).toBeNull();
    expect(noBridge.items[0]!.error).toContain('Updated on mobile');
    expect(updateVaultItem).not.toHaveBeenCalled();

    // 2. With bridge key: decrypts fresh mobile password & issues reconcileOnly PATCH (F3)
    const withBridge = await syncAllVaultIdentities({
      cryptoKey: key,
      identities: [identity],
      existingItems: [],
      accountId,
      bridgeSymmetricKey: bw.symmetricKey,
      full: true,
      loadedIdentities: new Set(),
      backfilledIds: new Set(),
      revisions: makeMemoryRevisions(),
      enqueueIdentity: createKeyedAsyncQueue(),
      client,
    });
    expect(withBridge.maxRevision).toBe(4);
    expect(withBridge.items[0]!.plaintext?.password).toBe('new-mobile-password');
    expect(withBridge.items[0]!.error).toBeNull();
    expect(updateVaultItem).toHaveBeenCalledTimes(1);
    expect(updateVaultItem.mock.calls[0]![1]).toMatchObject({
      reconcileOnly: true,
      baseRevision: 4,
    });
  });

  it('seals new credentials with AAD v2 and optional dual-write Bitwarden cipher', async () => {
    const accountId = crypto.randomUUID();
    const identity = makeIdentity(crypto.randomUUID(), 'github.com');
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('web-vault-passphrase', kdf);
    const bw = await createBwInitialKeyMaterial('owner@example.com', 'mobile-sync-pass', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });

    const createVaultItem = vi.fn<VaultSyncApi['createVaultItem']>(async () => ({
      item: {} as VaultItemDTO,
      count: 1,
    }));
    const client: VaultSyncApi = {
      vaultDelta: vi.fn(),
      createVaultItem,
      updateVaultItem: vi.fn(),
    };

    const res = await saveVaultCredential({
      editor: {
        mode: 'create',
        id: '',
        identityId: identity.id,
        label: 'GitHub',
        username: identity.alias,
        password: 'super-secret-password-20',
        url: identity.origin,
        notes: 'recovery note',
      },
      key,
      accountId,
      bridgeSymmetricKey: bw.symmetricKey,
      identities: [identity],
      fallbackOrigin: 'https://clavis.example',
      client,
    });

    expect(res.syncedToMobile).toBe(true);
    expect(createVaultItem).toHaveBeenCalledTimes(1);
    const payload = createVaultItem.mock.calls[0]![0];
    expect(payload.blob.aadVersion).toBe(2);
    expect(payload.syncCipher?.type).toBe(BW_CIPHER_TYPE_LOGIN);
  });

  it('serializes overlapping sync tasks per identity (F6)', async () => {
    const enqueue = createKeyedAsyncQueue();
    const order: string[] = [];

    await Promise.all([
      enqueue('id-1', async () => {
        order.push('start-1');
        await new Promise((r) => setTimeout(r, 20));
        order.push('end-1');
      }),
      enqueue('id-1', async () => {
        order.push('start-2');
        order.push('end-2');
      }),
    ]);

    expect(order).toEqual(['start-1', 'end-1', 'start-2', 'end-2']);
  });

  it('falls back to fallbackOrigin for AAD v2 when targetIdentity is missing and editor.url is empty', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('web-vault-passphrase', kdf);

    const createVaultItem = vi.fn<VaultSyncApi['createVaultItem']>(async (input) => ({
      item: {
        id: input.id!,
        identityId: input.identityId,
        kind: input.kind,
        blob: input.blob,
        revision: 1,
        createdAt: '2026-12-01T00:00:00.000Z',
        updatedAt: '2026-12-01T00:00:00.000Z',
      },
      count: 1,
    }));
    const client: VaultSyncApi = {
      vaultDelta: vi.fn(),
      createVaultItem,
      updateVaultItem: vi.fn(),
    };

    const fallbackOrigin = 'https://clavis.example';
    await saveVaultCredential({
      editor: {
        mode: 'create',
        id: '',
        identityId,
        label: 'No URL Entry',
        username: 'user@example.com',
        password: 'super-secret-password-20',
        url: '   ',
        notes: '',
      },
      key,
      accountId,
      bridgeSymmetricKey: null,
      identities: [],
      fallbackOrigin,
      client,
    });

    expect(createVaultItem).toHaveBeenCalledTimes(1);
    const payload = createVaultItem.mock.calls[0]![0];
    const savedItem: VaultItemDTO = {
      id: payload.id!,
      identityId,
      kind: 'password',
      blob: payload.blob,
      revision: 1,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    };

    const decrypted = await decryptVaultItemWithFallback(key, savedItem, {
      accountId,
      identityId,
      origin: fallbackOrigin,
    });
    expect(decrypted.label).toBe('No URL Entry');
    expect(decrypted.password).toBe('super-secret-password-20');

    // Must NOT have sealed against an empty-string origin
    await expect(
      decryptVaultItemWithFallback(key, savedItem, {
        accountId,
        identityId,
        origin: '',
      }),
    ).rejects.toThrow();
  });

  it('prevents overlapping delta syncs from rolling back item revisions (DELETE 409 regression)', async () => {
    const accountId = crypto.randomUUID();
    const identity = makeIdentity(crypto.randomUUID(), 'github.com');
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('vault-race-passphrase', kdf);
    const itemId = crypto.randomUUID();
    const aad = vaultItemAadV2({
      accountId,
      identityId: identity.id,
      origin: identity.origin,
      itemId,
    });

    const blobRev3 = await encryptVaultItem(
      key,
      { label: 'Login v3', username: 'u@github.com', password: 'pw3', url: identity.origin },
      aad,
      { aadVersion: 2 },
    );
    const blobRev4 = await encryptVaultItem(
      key,
      { label: 'Login v4', username: 'u@github.com', password: 'pw4', url: identity.origin },
      aad,
      { aadVersion: 2 },
    );

    const itemRev3: VaultItemDTO = {
      id: itemId,
      identityId: identity.id,
      kind: 'password',
      blob: blobRev3,
      revision: 3,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    };
    const itemRev4: VaultItemDTO = {
      ...itemRev3,
      blob: blobRev4,
      revision: 4,
      updatedAt: '2026-12-01T00:01:00.000Z',
    };

    const revisions = makeMemoryRevisions();
    revisions.write(identity.id, 3);
    const loadedIdentities = new Set([identity.id]);
    const identityItemsCache = new Map<string, DecryptedVaultItem[]>();
    const backfilledIds = new Set<string>();
    const enqueueIdentity = createKeyedAsyncQueue<string>();

    const initialItems: DecryptedVaultItem[] = [
      {
        item: itemRev3,
        identity,
        plaintext: { label: 'Login v3', username: 'u@github.com', password: 'pw3', url: identity.origin },
        error: null,
      },
    ];
    identityItemsCache.set(identity.id, initialItems);

    let releaseFirstDelta!: () => void;
    const firstDeltaGate = new Promise<void>((resolve) => {
      releaseFirstDelta = resolve;
    });

    const client: VaultSyncApi = {
      vaultDelta: vi.fn(async (_id?: string, since = 0) => {
        if (since === 3) {
          await firstDeltaGate;
          return { revision: 4, items: [itemRev4], deletedIds: [] };
        }
        // Second call arrives with since=4 after first call updated revisions -> empty delta
        return { revision: 4, items: [], deletedIds: [] };
      }),
      createVaultItem: vi.fn(),
      updateVaultItem: vi.fn(),
    };

    // Start two overlapping sync calls (simulating WebSocket vault.changed + post-edit loadItems)
    const call1 = syncAllVaultIdentities({
      cryptoKey: key,
      identities: [identity],
      existingItems: initialItems,
      identityItemsCache,
      accountId,
      bridgeSymmetricKey: null,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });

    const call2 = syncAllVaultIdentities({
      cryptoKey: key,
      identities: [identity],
      existingItems: initialItems, // stale rev3 snapshot captured before queue!
      identityItemsCache, // atomic per-identity cache updated inside queue turn!
      accountId,
      bridgeSymmetricKey: null,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });

    releaseFirstDelta();
    const [res1, res2] = await Promise.all([call1, call2]);

    expect(res1.items[0]?.item.revision).toBe(4);
    expect(res1.items[0]?.plaintext?.label).toBe('Login v4');
    // Crucial: overlapping Call 2 must preserve rev 4 rather than rolling back to stale rev 3
    expect(res2.items[0]?.item.revision).toBe(4);
    expect(res2.items[0]?.plaintext?.label).toBe('Login v4');
  });
});
