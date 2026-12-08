import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64Url,
  createKeyedAsyncQueue,
  encryptBwLoginCipherPayload,
  type IdentityDTO,
  type VaultItemDTO,
  type VaultSyncDeltaDTO,
} from '@clavis/shared';
import {
  ApiError,
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_REQUEST_TIMEOUT_MS,
  requestJson,
} from '../src/lib/api';
import {
  MAX_QUEUED_MUTATIONS,
  createIndexedDbBackend,
  createLocalStore,
  createMemoryBackend,
  resolveConflict,
} from '../src/lib/local-store';
import {
  syncAllVaultIdentities,
  type DecryptedVaultItem,
  type VaultRevisionStore,
  type VaultSyncApi,
} from '../src/lib/vault-sync';
import { registerBiometricPasskey, signBiometricApproval } from '../src/lib/webauthn';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function createIdentity(id: string, origin: string): IdentityDTO {
  return {
    id,
    origin,
    site: new URL(origin).hostname,
    label: id,
    email: `${id}@example.test`,
    status: 'active',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    messageCount: 0,
    unreadCount: 0,
    vaultCount: 0,
    lastReceivedAt: null,
  } as unknown as IdentityDTO;
}

function createRevisionStore(initial: Record<string, number> = {}): VaultRevisionStore {
  const map = { ...initial };
  return {
    read: (identityId: string) => map[identityId] ?? 0,
    write: (identityId: string, revision: number) => {
      map[identityId] = revision;
    },
  };
}

describe('requestJson timeout clamping and body abort deadline', () => {
  it('clamps oversized and invalid timeoutMs values', async () => {
    const observedDelays: number[] = [];
    const realSetTimeout = globalThis.setTimeout;
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((
      fn: (...args: unknown[]) => void,
      ms?: number,
      ...args: unknown[]
    ) => {
      observedDelays.push(Number(ms));
      return realSetTimeout(fn, ms, ...args);
    }) as typeof setTimeout);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 })),
    );

    await requestJson('/ping', { timeoutMs: 1e12 });
    await requestJson('/ping', { timeoutMs: 0 });
    await requestJson('/ping', { timeoutMs: -50 });
    await requestJson('/ping', { timeoutMs: Number.NaN });
    await requestJson('/ping', { timeoutMs: Number.POSITIVE_INFINITY });

    expect(observedDelays).toEqual([
      MAX_REQUEST_TIMEOUT_MS,
      DEFAULT_REQUEST_TIMEOUT_MS,
      DEFAULT_REQUEST_TIMEOUT_MS,
      DEFAULT_REQUEST_TIMEOUT_MS,
      DEFAULT_REQUEST_TIMEOUT_MS,
    ]);
  });

  it('aborts with 408 request_timeout when response.json stalls past timeoutMs', async () => {
    const cancelSpy = vi.fn(async () => undefined);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        body: { cancel: cancelSpy },
        json: () => new Promise(() => undefined),
      })),
    );

    await expect(requestJson('/stalled', { timeoutMs: 20 })).rejects.toMatchObject({
      name: 'ApiError',
      status: 408,
      code: 'request_timeout',
    });
    expect(cancelSpy).toHaveBeenCalledTimes(1);
  });

  it('cancels body cleanly on 204 responses', async () => {
    const cancelSpy = vi.fn(async () => undefined);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 204,
        body: { cancel: cancelSpy },
        json: vi.fn(),
      })),
    );

    const res = await requestJson<void>('/empty');
    expect(res).toBeUndefined();
    expect(cancelSpy).toHaveBeenCalledTimes(1);
  });
});

describe('local-store IndexedDB hardening, conflict guards, and queue limits', () => {
  it('rejects onblocked opens cleanly', async () => {
    vi.stubGlobal('indexedDB', {
      open: () => {
        const req: Record<string, unknown> = {};
        queueMicrotask(() => {
          (req.onblocked as (() => void) | undefined)?.();
        });
        return req;
      },
    });

    const backend = createIndexedDbBackend('blocked-test');
    await expect(backend.cacheGet('k')).rejects.toThrow('IndexedDB open blocked');
  });

  it('evicts cached DB handles on onversionchange and onclose', async () => {
    let openCalls = 0;
    const dbs: Array<{
      close: ReturnType<typeof vi.fn>;
      onversionchange: (() => void) | null;
      onclose: (() => void) | null;
      transaction: () => unknown;
    }> = [];

    vi.stubGlobal('indexedDB', {
      open: () => {
        openCalls += 1;
        const db = {
          close: vi.fn(),
          onversionchange: null as (() => void) | null,
          onclose: null as (() => void) | null,
          transaction: () => ({
            onabort: null as (() => void) | null,
            onerror: null as (() => void) | null,
            oncomplete: null as (() => void) | null,
            objectStore: () => ({
              get: () => {
                const getReq: Record<string, unknown> = { result: undefined };
                queueMicrotask(() => {
                  (getReq.onsuccess as (() => void) | undefined)?.();
                });
                return getReq;
              },
            }),
          }),
        };
        dbs.push(db);
        const req: Record<string, unknown> = { result: db };
        queueMicrotask(() => {
          (req.onsuccess as (() => void) | undefined)?.();
        });
        return req;
      },
    });

    const backend = createIndexedDbBackend('evict-test');
    await backend.cacheGet('a');
    expect(openCalls).toBe(1);

    dbs[0]?.onversionchange?.();
    expect(dbs[0]?.close).toHaveBeenCalledTimes(1);
    await backend.cacheGet('b');
    expect(openCalls).toBe(2);

    dbs[1]?.onclose?.();
    await backend.cacheGet('c');
    expect(openCalls).toBe(3);
  });

  it('waits for tx.oncomplete on readwrite and rejects on tx.onabort', async () => {
    const txRef: {
      current: {
        oncomplete: (() => void) | null;
        onabort: (() => void) | null;
        error: Error | null;
      } | null;
    } = { current: null };

    vi.stubGlobal('indexedDB', {
      open: () => {
        const db = {
          close: vi.fn(),
          onversionchange: null,
          onclose: null,
          transaction: () => {
            const tx = {
              onabort: null as (() => void) | null,
              onerror: null as (() => void) | null,
              oncomplete: null as (() => void) | null,
              error: null as Error | null,
              objectStore: () => ({
                put: () => {
                  const putReq: Record<string, unknown> = { result: 'ok' };
                  queueMicrotask(() => {
                    (putReq.onsuccess as (() => void) | undefined)?.();
                  });
                  return putReq;
                },
              }),
            };
            txRef.current = tx;
            return tx;
          },
        };
        const req: Record<string, unknown> = { result: db };
        queueMicrotask(() => {
          (req.onsuccess as (() => void) | undefined)?.();
        });
        return req;
      },
    });

    const backend = createIndexedDbBackend('tx-test');
    let settled = false;
    const putPromise = backend
      .cachePut({ key: 'k1', value: 'v1', revision: 1, updatedAt: 1 })
      .then(() => {
        settled = true;
      });
    await new Promise((r) => setTimeout(r, 10));
    expect(settled).toBe(false);
    txRef.current?.oncomplete?.();
    await putPromise;
    expect(settled).toBe(true);

    const abortPromise = backend.cachePut({ key: 'k2', value: 'v2', revision: 2, updatedAt: 2 });
    await new Promise((r) => setTimeout(r, 10));
    txRef.current?.onabort?.();
    await expect(abortPromise).rejects.toThrow('IndexedDB transaction aborted');
  });

  it('guards NaN revisions in resolveConflict, normalizes maxAttempts: 0, and enforces MAX_QUEUED_MUTATIONS', async () => {
    const res = resolveConflict(
      { revision: Number.NaN, updatedAt: 100 },
      { revision: 1, updatedAt: 50 },
    );
    expect(res.winner).toBe('remote');

    const store = createLocalStore({ backend: createMemoryBackend() });
    await store.enqueueMutation({
      id: 'm1',
      entityType: 'vault',
      entityId: 'e1',
      operation: 'update',
      payload: { a: 1 },
    });
    const summary = await store.replayQueue(async () => ({ status: 'retryable-error' }), {
      maxAttempts: 0,
    });
    expect(summary.failed).toBe(1);
    expect(summary.remaining).toBe(1);
    await store.clearQueue();

    for (let i = 0; i < MAX_QUEUED_MUTATIONS; i += 1) {
      await store.enqueueMutation({
        id: `q-${i}`,
        entityType: 'vault',
        entityId: `e-${i}`,
        operation: 'create',
        payload: i,
      });
    }
    await expect(
      store.enqueueMutation({
        id: 'q-0',
        entityType: 'vault',
        entityId: 'e-0',
        operation: 'update',
        payload: 'updated',
      }),
    ).resolves.toMatchObject({ id: 'q-0' });

    await expect(
      store.enqueueMutation({
        id: 'q-overflow',
        entityType: 'vault',
        entityId: 'e-overflow',
        operation: 'create',
        payload: 1,
      }),
    ).rejects.toThrow('Offline mutation queue limit reached');
  });
});

describe('vault-sync cache preservation, cursor guard, and concurrency cap', () => {
  it('merges adopted mobile ciphers into identityItemsCache so incremental sync retains them', async () => {
    const cryptoKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    const bridgeKey = new Uint8Array(64).fill(9);
    const identity = createIdentity('id-1', 'https://app.example.test');
    const cipherPayload = await encryptBwLoginCipherPayload(
      {
        label: 'Mobile Entry',
        username: 'user@example.test',
        password: ['pw', 'mobile', '1'].join('-'),
        url: 'https://app.example.test/login',
      },
      bridgeKey,
      { id: 'cipher-1', origin: identity.origin },
    );

    const revisions = createRevisionStore();
    const loadedIdentities = new Set<string>();
    const backfilledIds = new Set<string>();
    const identityItemsCache = new Map<string, DecryptedVaultItem[]>();
    const enqueueIdentity = createKeyedAsyncQueue<string>();

    const createdItem: VaultItemDTO = {
      id: 'cipher-1',
      identityId: identity.id,
      kind: 'password',
      blob: { v: 1, iv: 'AA==', ciphertext: 'AA==', aadVersion: 2 } as unknown as VaultItemDTO['blob'],
      revision: 2,
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      bwSynced: true,
    };

    let adoptedOnce = false;
    const client: VaultSyncApi = {
      vaultDelta: vi.fn(async (_identityId?: string, _since = 0, includePending = false) => {
        if (includePending) {
          if (adoptedOnce) {
            return { items: [], deletedIds: [], revision: 2, pendingSyncCiphers: [] };
          }
          adoptedOnce = true;
          return {
            items: [],
            deletedIds: [],
            revision: 2,
            pendingSyncCiphers: [{ cipher: cipherPayload, revision: 2 }],
          } as unknown as VaultSyncDeltaDTO;
        }
        return { items: [], deletedIds: [], revision: 1 };
      }),
      createVaultItem: vi.fn(async () => ({ item: createdItem, count: 1 })),
      updateVaultItem: vi.fn(),
    };

    const first = await syncAllVaultIdentities({
      cryptoKey,
      identities: [identity],
      existingItems: [],
      identityItemsCache,
      accountId: 'acct-1',
      bridgeSymmetricKey: bridgeKey,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });
    expect(first.items.map((e) => e.item.id)).toEqual(['cipher-1']);
    expect(identityItemsCache.get(identity.id)?.map((e) => e.item.id)).toEqual(['cipher-1']);

    const second = await syncAllVaultIdentities({
      cryptoKey,
      identities: [identity],
      existingItems: [],
      identityItemsCache,
      accountId: 'acct-1',
      bridgeSymmetricKey: bridgeKey,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });
    expect(second.items.map((e) => e.item.id)).toEqual(['cipher-1']);
  });

  it('does not advance persisted revision past bridge_required items and decrypts once bridge unlocks', async () => {
    const cryptoKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    const bridgeKey = new Uint8Array(64).fill(5);
    const identity = createIdentity('id-stale', 'https://stale.example.test');
    const cipherPayload = await encryptBwLoginCipherPayload(
      {
        label: 'Updated On Mobile',
        username: 'alice@example.test',
        password: ['pw', 'stale', '2'].join('-'),
      },
      bridgeKey,
      { id: 'item-stale', origin: identity.origin },
    );

    const staleItem: VaultItemDTO = {
      id: 'item-stale',
      identityId: identity.id,
      kind: 'password',
      blob: { v: 1, iv: 'AA==', ciphertext: 'AA==', aadVersion: 2 } as unknown as VaultItemDTO['blob'],
      revision: 5,
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      nativeStale: true,
      syncCipher: cipherPayload as unknown as VaultItemDTO['syncCipher'],
    };

    const revisions = createRevisionStore();
    const loadedIdentities = new Set<string>();
    const backfilledIds = new Set<string>();
    const enqueueIdentity = createKeyedAsyncQueue<string>();
    const seenSince: number[] = [];

    const client: VaultSyncApi = {
      vaultDelta: vi.fn(async (identityId?: string, since = 0, includePending = false) => {
        if (includePending) return { items: [], deletedIds: [], revision: 5, pendingSyncCiphers: [] };
        if (identityId === identity.id) seenSince.push(since);
        return { items: since < 5 ? [staleItem] : [], deletedIds: [], revision: 5 };
      }),
      createVaultItem: vi.fn(),
      updateVaultItem: vi.fn(async (_id, input) => ({
        item: { ...staleItem, blob: input.blob, nativeStale: false, revision: 6 },
        count: 1,
      })),
    };

    const lockedRun = await syncAllVaultIdentities({
      cryptoKey,
      identities: [identity],
      existingItems: [],
      accountId: 'acct-1',
      bridgeSymmetricKey: null,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });
    expect(lockedRun.items[0]?.error).toContain('mobile sync bridge');
    expect(revisions.read(identity.id)).toBe(0);

    const unlockedRun = await syncAllVaultIdentities({
      cryptoKey,
      identities: [identity],
      existingItems: lockedRun.items,
      accountId: 'acct-1',
      bridgeSymmetricKey: bridgeKey,
      loadedIdentities,
      backfilledIds,
      revisions,
      enqueueIdentity,
      client,
    });
    expect(seenSince).toEqual([0, 0]);
    expect(unlockedRun.items[0]?.error).toBeNull();
    expect(unlockedRun.items[0]?.plaintext?.label).toBe('Updated On Mobile');
    expect(revisions.read(identity.id)).toBe(5);
  });

  it('caps concurrent identity sync operations to at most 4', async () => {
    const cryptoKey = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    const identities = Array.from({ length: 10 }, (_, idx) =>
      createIdentity(`id-${idx}`, `https://s${idx}.example.test`),
    );
    let active = 0;
    let maxActive = 0;

    const client: VaultSyncApi = {
      vaultDelta: vi.fn(async () => {
        active += 1;
        if (active > maxActive) maxActive = active;
        await new Promise((r) => setTimeout(r, 10));
        active -= 1;
        return { items: [], deletedIds: [], revision: 1 };
      }),
      createVaultItem: vi.fn(),
      updateVaultItem: vi.fn(),
    };

    await syncAllVaultIdentities({
      cryptoKey,
      identities,
      existingItems: [],
      accountId: 'acct-1',
      bridgeSymmetricKey: null,
      loadedIdentities: new Set<string>(),
      backfilledIds: new Set<string>(),
      revisions: createRevisionStore(),
      enqueueIdentity: createKeyedAsyncQueue<string>(),
      client,
    });

    expect(maxActive).toBeGreaterThan(1);
    expect(maxActive).toBeLessThanOrEqual(4);
  });
});

describe('webauthn fail-closed validation and base64url credential IDs', () => {
  function stubWebAuthn(
    createImpl: (...args: unknown[]) => Promise<unknown>,
    getImpl: (...args: unknown[]) => Promise<unknown>,
  ) {
    vi.stubGlobal('window', {
      PublicKeyCredential: class {},
      location: { hostname: 'clavis.test' },
    });
    vi.stubGlobal('navigator', {
      userAgent: 'TestAgent',
      credentials: {
        create: vi.fn(createImpl),
        get: vi.fn(getImpl),
      },
    });
  }

  it('rejects blank challenge, missing getPublicKeyAlgorithm, and non-ES256 algorithms', async () => {
    stubWebAuthn(
      async () => ({
        rawId: new Uint8Array([1, 2, 3]).buffer,
        response: {
          getPublicKey: () => new Uint8Array([4, 5, 6]).buffer,
          clientDataJSON: new Uint8Array([7, 8, 9]).buffer,
        },
      }),
      async () => null,
    );

    await expect(registerBiometricPasskey('owner@example.test', '   ')).rejects.toThrow(
      'Server challenge is required',
    );
    await expect(registerBiometricPasskey('owner@example.test', 'challenge-1')).rejects.toThrow(
      'ES256 (-7) is required',
    );

    stubWebAuthn(
      async () => ({
        rawId: new Uint8Array([1, 2, 3]).buffer,
        response: {
          getPublicKey: () => new Uint8Array([4, 5, 6]).buffer,
          getPublicKeyAlgorithm: () => -257,
          clientDataJSON: new Uint8Array([7, 8, 9]).buffer,
        },
      }),
      async () => null,
    );
    await expect(registerBiometricPasskey('owner@example.test', 'challenge-1')).rejects.toThrow(
      'Unsupported authenticator algorithm (-257)',
    );
  });

  it('decodes unpadded base64url credential IDs, deduplicates them, and rejects empty challenge or signature', async () => {
    const rawCredBytes = new Uint8Array([0xfb, 0xff, 0xfe, 0x01, 0x02]);
    const b64UrlId = bytesToBase64Url(rawCredBytes);
    let capturedAllowIds: Uint8Array[] = [];

    stubWebAuthn(
      async () => null,
      async (rawOpts: unknown) => {
        const opts = rawOpts as { publicKey: { allowCredentials: Array<{ id: Uint8Array }> } };
        capturedAllowIds = opts.publicKey.allowCredentials.map((c) => new Uint8Array(c.id));
        return {
          rawId: new Uint8Array([1, 2]).buffer,
          response: {
            authenticatorData: new Uint8Array([3, 4]).buffer,
            clientDataJSON: new Uint8Array([5, 6]).buffer,
            signature: new Uint8Array([7, 8]).buffer,
          },
        };
      },
    );

    await expect(signBiometricApproval('  ', [b64UrlId])).rejects.toThrow('Challenge is required');

    const signed = await signBiometricApproval('challenge-ok', [
      ` ${b64UrlId} `,
      b64UrlId,
      '   ',
    ]);
    expect(signed.signature.length).toBeGreaterThan(0);
    expect(capturedAllowIds).toHaveLength(1);
    expect(Array.from(capturedAllowIds[0] ?? [])).toEqual(Array.from(rawCredBytes));

    stubWebAuthn(
      async () => null,
      async () => ({
        rawId: new Uint8Array([1, 2]).buffer,
        response: {
          authenticatorData: new Uint8Array([3, 4]).buffer,
          clientDataJSON: new Uint8Array([5, 6]).buffer,
          signature: new Uint8Array(0).buffer,
        },
      }),
    );
    await expect(signBiometricApproval('challenge-ok', [b64UrlId])).rejects.toThrow(
      'incomplete assertion data',
    );
  });
});

describe('VaultProvider and RealtimeProvider async race contracts', () => {
  it('zeroizes bridgeSymmetricKey and discards unlock state when lock() races unlock()', async () => {
    vi.resetModules();

    const stateSlots: unknown[] = [];
    const refSlots: Array<{ current: unknown }> = [];
    const effects: Array<() => void | (() => void)> = [];
    const cleanups: Array<() => void> = [];
    let stateIdx = 0;
    let refIdx = 0;
    let latestValue: Record<string, unknown> | null = null;

    vi.doMock('react', () => ({
      createContext: () => ({ Provider: ({ value }: { value: Record<string, unknown> }) => {
        latestValue = value;
        return null;
      } }),
      useContext: () => latestValue,
      useState: (initial: unknown) => {
        const idx = stateIdx++;
        if (!(idx in stateSlots)) {
          stateSlots[idx] = typeof initial === 'function' ? (initial as () => unknown)() : initial;
        }
        const setState = (next: unknown) => {
          stateSlots[idx] =
            typeof next === 'function' ? (next as (prev: unknown) => unknown)(stateSlots[idx]) : next;
        };
        return [stateSlots[idx], setState];
      },
      useRef: (initial: unknown) => {
        const idx = refIdx++;
        if (!(idx in refSlots)) refSlots[idx] = { current: initial };
        return refSlots[idx];
      },
      useCallback: (fn: unknown) => fn,
      useMemo: (fn: () => unknown) => fn(),
      useEffect: (fn: () => void | (() => void)) => {
        effects.push(fn);
      },
    }));

    vi.doMock('../src/lib/session', () => ({
      useSession: () => ({
        session: { authenticated: true, owner: { id: 'owner-1', email: 'owner@example.test' } },
      }),
    }));

    vi.doMock('../src/lib/api', () => ({
      api: {
        getVaultKey: async () => ({
          kdf: { alg: 'argon2id' },
          check: { v: 1, iv: 'AA==', ct: 'AA==' },
        }),
      },
    }));

    const leakedBridgeKey = new Uint8Array(64).fill(0xab);
    const fakeCryptoKey = { type: 'secret' } as CryptoKey;
    let markUnlockStarted!: () => void;
    const unlockStarted = new Promise<void>((resolve) => {
      markUnlockStarted = resolve;
    });
    let resolveUnlock!: (v: unknown) => void;
    const unlockMaterialPromise = new Promise((resolve) => {
      resolveUnlock = resolve;
    });

    vi.doMock('@clavis/shared', () => ({
      zeroize: (...buffers: Array<Uint8Array | null | undefined>) => {
        for (const buf of buffers) {
          if (buf instanceof Uint8Array) buf.fill(0);
        }
      },
      unlockVaultMaterial: () => {
        markUnlockStarted();
        return unlockMaterialPromise;
      },
    }));

    vi.stubGlobal('window', {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      setInterval: vi.fn(() => 1),
      clearInterval: vi.fn(),
    });

    const { VaultProvider } = await import('../src/lib/vault');
    const render = () => {
      stateIdx = 0;
      refIdx = 0;
      effects.length = 0;
      const el = VaultProvider({ children: null }) as unknown as {
        type: (props: { value: Record<string, unknown> }) => null;
        props: { value: Record<string, unknown> };
      };
      el.type(el.props);
      for (const eff of effects) {
        const cleanup = eff();
        if (typeof cleanup === 'function') cleanups.push(cleanup);
      }
      return latestValue as {
        key: CryptoKey | null;
        unlocked: boolean;
        bridgeSymmetricKey: Uint8Array | null;
        unlock: (passphrase: string) => Promise<void>;
        lock: () => void;
      };
    };

    const vault = render();
    const unlockPromise = vault.unlock(['pass', 'phrase'].join('-'));
    await unlockStarted;
    vault.lock();
    resolveUnlock({
      key: fakeCryptoKey,
      accountId: 'owner-1',
      bridgeSymmetricKey: leakedBridgeKey,
    });
    await unlockPromise;

    const afterRace = render();
    expect(afterRace.key).toBeNull();
    expect(afterRace.unlocked).toBe(false);
    expect(afterRace.bridgeSymmetricKey).toBeNull();
    expect(leakedBridgeKey.every((b) => b === 0)).toBe(true);

    for (const cleanup of cleanups) cleanup();
  });

  it('cancels pending retry timers on offline, drops stale in-flight tickets, and isolates throwing subscribers', async () => {
    vi.resetModules();

    const refSlots: Array<{ current: unknown }> = [];
    const effects: Array<() => void | (() => void)> = [];
    const cleanups: Array<() => void> = [];
    let refIdx = 0;
    type TestRealtimeHub = {
      subscribe: (fn: (event: unknown) => void) => () => void;
      getStatus: () => { status: string; retryCount: number; lastEventAt: number | null };
      subscribeStatus: (fn: () => void) => () => void;
    };
    const hubRef: { current: TestRealtimeHub | null } = { current: null };

    vi.doMock('react', () => ({
      createContext: () => ({
        Provider: ({ value }: { value: TestRealtimeHub | null }) => {
          hubRef.current = value;
          return null;
        },
      }),
      useContext: () => hubRef.current,
      useState: (initial: unknown) => [
        typeof initial === 'function' ? (initial as () => unknown)() : initial,
        vi.fn(),
      ],
      useRef: (initial: unknown) => {
        const idx = refIdx++;
        if (!(idx in refSlots)) refSlots[idx] = { current: initial };
        return refSlots[idx];
      },
      useEffect: (fn: () => void | (() => void)) => {
        effects.push(fn);
      },
    }));

    vi.doMock('../src/lib/session', () => ({
      useSession: () => ({
        session: { authenticated: true },
      }),
    }));

    let ticketCall = 0;
    let resolveSecondTicket!: (v: { ticket: string; expiresAt: string }) => void;
    vi.doMock('../src/lib/api', () => ({
      ApiError,
      api: {
        realtimeTicket: vi.fn(() => {
          ticketCall += 1;
          if (ticketCall === 1) {
            return Promise.resolve({ ticket: 't1', expiresAt: '2026-01-01T00:00:00Z' });
          }
          return new Promise((resolve) => {
            resolveSecondTicket = resolve;
          });
        }),
      },
    }));

    const windowListeners = new Map<string, () => void>();
    const scheduledTimeouts = new Map<number, () => void>();
    let nextTimerId = 1;
    const clearTimeoutSpy = vi.fn((id: number) => {
      scheduledTimeouts.delete(id);
    });

    vi.stubGlobal('window', {
      addEventListener: (event: string, fn: () => void) => windowListeners.set(event, fn),
      removeEventListener: (event: string) => windowListeners.delete(event),
      setTimeout: (fn: () => void) => {
        const id = nextTimerId++;
        scheduledTimeouts.set(id, fn);
        return id;
      },
      clearTimeout: clearTimeoutSpy,
      setInterval: vi.fn(() => 99),
      clearInterval: vi.fn(),
    });
    vi.stubGlobal('navigator', { onLine: true });

    const createdSources: Array<{
      url: string;
      readyState: number;
      onmessage: ((e: { data: string }) => void) | null;
      onerror: (() => void) | null;
      close: ReturnType<typeof vi.fn>;
    }> = [];

    class FakeEventSource {
      static CLOSED = 2;
      url: string;
      readyState = 1;
      onmessage: ((e: { data: string }) => void) | null = null;
      onerror: (() => void) | null = null;
      close = vi.fn(() => {
        this.readyState = 2;
      });
      constructor(url: string) {
        this.url = url;
        createdSources.push(this);
      }
    }
    vi.stubGlobal('EventSource', FakeEventSource);

    const { RealtimeProvider } = await import('../src/lib/realtime');
    const el = RealtimeProvider({ children: null }) as unknown as {
      type: (props: { value: TestRealtimeHub | null }) => null;
      props: { value: TestRealtimeHub | null };
    };
    el.type(el.props);
    for (const eff of effects) {
      const cleanup = eff();
      if (typeof cleanup === 'function') cleanups.push(cleanup);
    }

    await Promise.resolve();
    await Promise.resolve();
    expect(createdSources).toHaveLength(1);

    const received: unknown[] = [];
    hubRef.current?.subscribe(() => {
      throw new Error('subscriber failure');
    });
    hubRef.current?.subscribe((event) => {
      received.push(event);
    });

    createdSources[0]?.onmessage?.({ data: JSON.stringify({ type: 'ready' }) });
    expect(received).toEqual([{ type: 'ready' }]);

    createdSources[0]?.onerror?.();
    expect(scheduledTimeouts.size).toBe(1);

    windowListeners.get('offline')?.();
    expect(hubRef.current?.getStatus().status).toBe('offline');
    expect(clearTimeoutSpy).toHaveBeenCalled();
    expect(scheduledTimeouts.size).toBe(0);

    windowListeners.get('online')?.();
    expect(ticketCall).toBe(2);

    windowListeners.get('offline')?.();
    expect(hubRef.current?.getStatus().status).toBe('offline');

    resolveSecondTicket({ ticket: 't2', expiresAt: '2026-01-01T00:00:00Z' });
    await Promise.resolve();
    await Promise.resolve();
    expect(createdSources).toHaveLength(1);

    for (const cleanup of cleanups) cleanup();
  });
});
