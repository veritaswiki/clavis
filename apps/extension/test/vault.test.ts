import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  BW_KDF_ARGON2ID,
  createBwInitialKeyMaterial,
  createVaultCheck,
  createVaultKdf,
  deriveVaultKey,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  wrapRawSecret,
  type VaultItemDTO,
  type VaultItemPlaintext,
} from '@clavis/shared';
import type { ClavisConfig } from '../src/lib/storage';
import { getVaultCache } from '../src/lib/storage';
import {
  VaultBridgeRequiredError,
  findCredential,
  generateAndSavePassword,
  syncVaultDelta,
  unlockVault,
} from '../src/lib/vault';

function installChromeMock() {
  const sessionStore = new Map<string, unknown>();
  const localStore = new Map<string, unknown>();

  const makeArea = (store: Map<string, unknown>) => ({
    get: vi.fn(async (keys?: string | string[] | null) => {
      if (keys === null || keys === undefined) {
        return Object.fromEntries(store.entries());
      }
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const k of list) {
        if (store.has(k)) out[k] = store.get(k);
      }
      return out;
    }),
    set: vi.fn(async (entries: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(entries)) {
        store.set(k, v);
      }
    }),
    remove: vi.fn(async (keys: string | string[]) => {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    }),
  });

  (globalThis as unknown as { chrome: unknown }).chrome = {
    storage: {
      session: makeArea(sessionStore),
      local: makeArea(localStore),
    },
    alarms: {
      create: vi.fn(async () => undefined),
      clear: vi.fn(async () => true),
    },
  };
}

const CONFIG: ClavisConfig = {
  apiBaseUrl: 'https://clavis.example',
  token: 'ext-token-test',
  ownerEmail: 'owner@example.com',
  label: 'Chrome',
  pairedAt: '2026-12-01T00:00:00.000Z',
};

describe('extension vault sync and reconciliation (F6 + F3)', () => {
  beforeEach(() => {
    installChromeMock();
    vi.restoreAllMocks();
  });

  it('never advances delta cursor past unseen server revisions on empty-cache Generate (F6)', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('extension-master-passphrase', kdf);
    const check = await createVaultCheck(key);

    // Pre-existing item on server at revision 1 (e.g. saved earlier on web)
    const priorId = crypto.randomUUID();
    const priorPlain: VaultItemPlaintext = {
      label: 'Prior Site',
      username: 'alice@prior.example',
      password: 'prior-server-password-123',
      url: 'https://prior.example',
    };
    const priorBlob = await encryptVaultItem(
      key,
      priorPlain,
      vaultItemAadV2({ accountId, identityId, origin: 'https://prior.example', itemId: priorId }),
      { aadVersion: 2 },
    );

    let serverRev = 1;
    const serverItems: VaultItemDTO[] = [
      {
        id: priorId,
        identityId,
        kind: 'password',
        blob: priorBlob,
        revision: 1,
        createdAt: '2026-12-01T00:00:00.000Z',
        updatedAt: '2026-12-01T00:00:00.000Z',
      },
    ];

    let failFirstDelta = true;
    const deltaCalls: number[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/api/v1/vault/key') {
          return Response.json({
            accountId,
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey: null,
          });
        }
        if (url.pathname === '/api/v1/vault' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body)) as {
            id: string;
            identityId: string;
            kind: 'password' | 'passkey';
            blob: VaultItemDTO['blob'];
          };
          serverRev += 1;
          const created: VaultItemDTO = {
            id: body.id,
            identityId: body.identityId,
            kind: body.kind,
            blob: body.blob,
            revision: serverRev,
            createdAt: '2026-12-01T00:01:00.000Z',
            updatedAt: '2026-12-01T00:01:00.000Z',
          };
          serverItems.push(created);
          return Response.json({ item: created, count: serverItems.length }, { status: 201 });
        }
        if (url.pathname === '/api/v1/vault/delta') {
          const since = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
          deltaCalls.push(since);
          if (failFirstDelta) {
            failFirstDelta = false;
            return new Response('temporary outage', { status: 503 });
          }
          return Response.json({
            revision: serverRev,
            items: serverItems.filter((item) => item.revision > since),
            deletedIds: [],
          });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await unlockVault(CONFIG, 'extension-master-passphrase');

    // Empty cache + Generate while delta transiently fails:
    const generated = await generateAndSavePassword(CONFIG, identityId, 'https://fresh.example');
    expect(generated.length).toBeGreaterThanOrEqual(20);

    // Cursor MUST stay at 0 (not 2!) because contiguous catch-up did not succeed yet
    const cacheAfterTransientFailure = await getVaultCache(identityId);
    expect(cacheAfterTransientFailure?.revision).toBe(0);
    expect(cacheAfterTransientFailure?.items).toHaveLength(1);

    // Next delta sync catches up from since=0 and recovers the prior item at rev 1 alongside rev 2
    const synced = await syncVaultDelta(CONFIG, identityId);
    expect(deltaCalls).toEqual([0, 0]);
    expect(synced.map((i) => i.id).sort()).toEqual(serverItems.map((i) => i.id).sort());
    const cacheAfterSync = await getVaultCache(identityId);
    expect(cacheAfterSync?.revision).toBe(2);

    // Autofill for the prior site finds the pre-existing credential without skipping it
    const foundPrior = await findCredential(CONFIG, identityId, 'https://prior.example');
    expect(foundPrior).toEqual({
      username: 'alice@prior.example',
      password: 'prior-server-password-123',
    });
  });

  it('decrypts nativeStale mobile-edited items via bridgeKey and reconciles native ciphertext (F3)', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('extension-master-passphrase', kdf);
    const check = await createVaultCheck(key);
    const bwMat = await createBwInitialKeyMaterial('owner@example.com', 'mobile-pass-123', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });
    const bridgeKey = await wrapRawSecret(key, bwMat.symmetricKey, vaultBridgeAad(accountId));

    const itemId = crypto.randomUUID();
    const oldPlain: VaultItemPlaintext = {
      label: 'Example',
      username: 'alice@example.com',
      password: 'old-desktop-password',
      url: 'https://app.example',
    };
    const mobilePlain: VaultItemPlaintext = {
      ...oldPlain,
      password: 'new-mobile-edited-password',
    };
    const oldBlob = await encryptVaultItem(
      key,
      oldPlain,
      vaultItemAadV2({ accountId, identityId, origin: 'https://app.example', itemId }),
      { aadVersion: 2 },
    );
    const mobilePayload = await encryptBwLoginCipherPayload(mobilePlain, bwMat.symmetricKey, {
      id: itemId,
      origin: 'https://app.example',
    });

    const patchBodies: Array<Record<string, unknown>> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/api/v1/vault/key') {
          return Response.json({
            accountId,
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey,
          });
        }
        if (url.pathname === '/api/v1/vault/delta') {
          const since = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
          if (since >= 3) {
            return Response.json({ revision: 3, items: [], deletedIds: [] });
          }
          return Response.json({
            revision: 3,
            items: [
              {
                id: itemId,
                identityId,
                kind: 'password',
                blob: oldBlob,
                revision: 3,
                nativeStale: true,
                bwSynced: true,
                syncCipher: {
                  object: 'cipher',
                  id: itemId,
                  organizationId: null,
                  folderId: null,
                  type: mobilePayload.type,
                  name: mobilePayload.name,
                  notes: mobilePayload.notes ?? null,
                  favorite: false,
                  reprompt: 0,
                  key: null,
                  login: mobilePayload.login ?? null,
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
                  revisionDate: '2026-12-01T00:02:00.000Z',
                  creationDate: '2026-12-01T00:00:00.000Z',
                  deletedDate: null,
                },
                createdAt: '2026-12-01T00:00:00.000Z',
                updatedAt: '2026-12-01T00:02:00.000Z',
              } satisfies VaultItemDTO,
            ],
            deletedIds: [],
          });
        }
        if (url.pathname === `/api/v1/vault/${itemId}` && init?.method === 'PATCH') {
          const parsed = JSON.parse(String(init.body)) as {
            blob: VaultItemDTO['blob'];
            reconcileOnly?: boolean;
            baseRevision?: number;
          };
          patchBodies.push(parsed as unknown as Record<string, unknown>);
          return Response.json({
            item: {
              id: itemId,
              identityId,
              kind: 'password',
              blob: parsed.blob,
              revision: 3,
              bwSynced: true,
              createdAt: '2026-12-01T00:00:00.000Z',
              updatedAt: '2026-12-01T00:02:01.000Z',
            } satisfies VaultItemDTO,
            count: 1,
          });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await unlockVault(CONFIG, 'extension-master-passphrase');
    const found = await findCredential(CONFIG, identityId, 'https://app.example');
    expect(found).toEqual({
      username: 'alice@example.com',
      password: 'new-mobile-edited-password',
    });

    // Give background reconcileOnly PATCH + cache update a microtask tick to run
    await new Promise((r) => setTimeout(r, 20));
    expect(patchBodies).toHaveLength(1);
    expect(patchBodies[0]!.reconcileOnly).toBe(true);
    expect(patchBodies[0]!.baseRevision).toBe(3);

    // N3b: Local cache entry now has nativeStale cleared and updated blob; second autofill
    // reads the reconciled native ciphertext directly without issuing a repeat PATCH.
    const cacheAfterReconcile = await getVaultCache(identityId);
    expect(cacheAfterReconcile?.items[0]?.nativeStale).toBeUndefined();
    const foundSecond = await findCredential(CONFIG, identityId, 'https://app.example');
    expect(foundSecond).toEqual({
      username: 'alice@example.com',
      password: 'new-mobile-edited-password',
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(patchBodies).toHaveLength(1);
  });

  it('refuses to autofill stale pre-phone-edit native blob when bridgeKey is absent (N2)', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('extension-master-passphrase', kdf);
    const check = await createVaultCheck(key);
    const bwMat = await createBwInitialKeyMaterial('owner@example.com', 'mobile-pass-123', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });

    const itemId = crypto.randomUUID();
    const staleNativeBlob = await encryptVaultItem(
      key,
      {
        label: 'Example',
        username: 'alice@example.com',
        password: 'stale-pre-phone-password',
        url: 'https://app.example',
      },
      vaultItemAadV2({ accountId, identityId, origin: 'https://app.example', itemId }),
      { aadVersion: 2 },
    );
    const mobilePayload = await encryptBwLoginCipherPayload(
      {
        label: 'Example',
        username: 'alice@example.com',
        password: 'fresh-phone-password',
        url: 'https://app.example',
      },
      bwMat.symmetricKey,
      { id: itemId, origin: 'https://app.example' },
    );

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/api/v1/vault/key') {
          return Response.json({
            accountId,
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey: null,
          });
        }
        if (url.pathname === '/api/v1/vault/delta') {
          return Response.json({
            revision: 3,
            items: [
              {
                id: itemId,
                identityId,
                kind: 'password',
                blob: staleNativeBlob,
                revision: 3,
                nativeStale: true,
                bwSynced: true,
                syncCipher: {
                  object: 'cipher',
                  id: itemId,
                  organizationId: null,
                  folderId: null,
                  type: mobilePayload.type,
                  name: mobilePayload.name,
                  notes: mobilePayload.notes ?? null,
                  favorite: false,
                  reprompt: 0,
                  key: null,
                  login: mobilePayload.login ?? null,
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
                  revisionDate: '2026-12-01T00:02:00.000Z',
                  creationDate: '2026-12-01T00:00:00.000Z',
                  deletedDate: null,
                },
                createdAt: '2026-12-01T00:00:00.000Z',
                updatedAt: '2026-12-01T00:02:00.000Z',
              } satisfies VaultItemDTO,
            ],
            deletedIds: [],
          });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await unlockVault(CONFIG, 'extension-master-passphrase');
    await expect(findCredential(CONFIG, identityId, 'https://app.example')).rejects.toThrow(
      VaultBridgeRequiredError,
    );
  });

  it('recovers intervening remote items on stale hydrated cache after Generate and serializes overlapping syncs (F6)', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('extension-master-passphrase', kdf);
    const check = await createVaultCheck(key);

    const makeItem = async (id: string, rev: number, host: string, password: string): Promise<VaultItemDTO> => ({
      id,
      identityId,
      kind: 'password',
      blob: await encryptVaultItem(
        key,
        { label: host, username: `u@${host}`, password, url: `https://${host}` },
        vaultItemAadV2({ accountId, identityId, origin: `https://${host}`, itemId: id }),
        { aadVersion: 2 },
      ),
      revision: rev,
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    });

    const item1 = await makeItem(crypto.randomUUID(), 1, 'one.example', 'pw-1');
    const interveningItem2 = await makeItem(crypto.randomUUID(), 2, 'two.example', 'pw-2');
    const serverItems: VaultItemDTO[] = [item1];
    let serverRev = 1;
    const seenSince: number[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/api/v1/vault/key') {
          return Response.json({
            accountId,
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey: null,
          });
        }
        if (url.pathname === '/api/v1/vault/delta') {
          const since = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
          seenSince.push(since);
          // Slight async delay to verify concurrent syncVaultDelta calls serialize cleanly
          await new Promise((r) => setTimeout(r, 15));
          return Response.json({
            revision: serverRev,
            items: serverItems.filter((item) => item.revision > since),
            deletedIds: [],
          });
        }
        if (url.pathname === '/api/v1/vault' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body)) as {
            id: string;
            identityId: string;
            kind: 'password' | 'passkey';
            blob: VaultItemDTO['blob'];
          };
          serverRev += 1;
          const created: VaultItemDTO = {
            id: body.id,
            identityId: body.identityId,
            kind: body.kind,
            blob: body.blob,
            revision: serverRev,
            createdAt: '2026-12-01T00:02:00.000Z',
            updatedAt: '2026-12-01T00:02:00.000Z',
          };
          serverItems.push(created);
          return Response.json({ item: created, count: serverItems.length }, { status: 201 });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await unlockVault(CONFIG, 'extension-master-passphrase');
    // 1. Initial hydration at rev 1
    const hydrated = await syncVaultDelta(CONFIG, identityId);
    expect(hydrated.map((i) => i.id)).toEqual([item1.id]);

    // 2. Intervening remote change arrives on server at rev 2 while extension cache is still at rev 1
    serverItems.push(interveningItem2);
    serverRev = 2;

    // 3. Generate creates rev 3 and MUST catch up contiguously from since=1 (recovering rev 2 + rev 3)
    await generateAndSavePassword(CONFIG, identityId, 'https://three.example');
    const afterGenerate = await getVaultCache(identityId);
    expect(afterGenerate?.revision).toBe(3);
    expect(afterGenerate?.items.map((i) => i.id)).toContain(interveningItem2.id);
    expect(afterGenerate?.items).toHaveLength(3);

    // 4. Overlapping syncVaultDelta calls serialize (second call sees cursor 3, not stale 1)
    const [r1, r2] = await Promise.all([
      syncVaultDelta(CONFIG, identityId),
      syncVaultDelta(CONFIG, identityId),
    ]);
    expect(r1).toHaveLength(3);
    expect(r2).toHaveLength(3);
    expect(seenSince).toEqual([0, 1, 3, 3]);
  });

  it('refuses HTTP downgrade and cross-port autofill in findCredential (exact origin required)', async () => {
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('extension-master-passphrase', kdf);
    const check = await createVaultCheck(key);

    // Use legacy AAD v1 (no origin in AAD) so decryption succeeds on any origin,
    // specifically exercising findCredential's origin comparison guard.
    const itemId = crypto.randomUUID();
    const legacyBlob = await encryptVaultItem(
      key,
      {
        label: 'Bank',
        username: 'alice@bank.example',
        password: 'super-secret-https-password',
        url: 'https://bank.example/login',
      },
      vaultItemAad(identityId, itemId),
      { aadVersion: 1 },
    );

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === '/api/v1/vault/key') {
          return Response.json({
            accountId,
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey: null,
          });
        }
        if (url.pathname === '/api/v1/vault/delta') {
          return Response.json({
            revision: 1,
            items: [
              {
                id: itemId,
                identityId,
                kind: 'password',
                blob: legacyBlob,
                revision: 1,
                createdAt: '2026-12-01T00:00:00.000Z',
                updatedAt: '2026-12-01T00:00:00.000Z',
              } satisfies VaultItemDTO,
            ],
            deletedIds: [],
          });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await unlockVault(CONFIG, 'extension-master-passphrase');

    // Insecure HTTP downgrade on same hostname MUST be rejected
    expect(await findCredential(CONFIG, identityId, 'http://bank.example')).toBeNull();
    // Different port on same hostname MUST be rejected
    expect(await findCredential(CONFIG, identityId, 'https://bank.example:8443')).toBeNull();
    // Subdomain mismatch MUST be rejected
    expect(await findCredential(CONFIG, identityId, 'https://sub.bank.example')).toBeNull();
    // Opaque / non-http(s) origin MUST be rejected
    expect(await findCredential(CONFIG, identityId, 'javascript:alert(1)')).toBeNull();
    // Exact HTTPS origin (even when stored URL includes /login path) MUST match
    expect(await findCredential(CONFIG, identityId, 'https://bank.example')).toEqual({
      username: 'alice@bank.example',
      password: 'super-secret-https-password',
    });
  });
});
