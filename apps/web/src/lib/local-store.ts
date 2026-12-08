import { useCallback, useEffect, useState } from 'react';

export const MAX_QUEUED_MUTATIONS = 500;

export type LocalEntityType = 'vault' | 'mail' | 'gateway' | 'identity';
export type LocalMutationOp = 'create' | 'update' | 'delete' | 'toggle';

export interface CachedRecord<T = unknown> {
  key: string;
  value: T;
  revision: number;
  updatedAt: number;
}

export interface QueuedMutation<TPayload = unknown> {
  id: string;
  entityType: LocalEntityType;
  entityId: string;
  operation: LocalMutationOp;
  payload: TPayload;
  baseRevision: number;
  createdAt: number;
  attempts: number;
  lastError?: string;
}

export interface EnqueueMutationInput<TPayload = unknown> {
  id?: string;
  entityType: LocalEntityType;
  entityId: string;
  operation: LocalMutationOp;
  payload: TPayload;
  baseRevision?: number;
}

export interface ConflictCandidate {
  revision?: number;
  updatedAt?: string | number | null;
}

export interface ConflictResolution<T extends ConflictCandidate> {
  winner: 'local' | 'remote';
  value: T;
  conflicted: boolean;
}

export type ConflictStrategy = 'revision-lww' | 'remote-wins' | 'local-wins';

function toEpochMs(value: string | number | null | undefined): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.length > 0) {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return 0;
}

function toFiniteRevision(value: number | undefined): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

export function resolveConflict<T extends ConflictCandidate>(
  local: T,
  remote: T,
  strategy: ConflictStrategy = 'revision-lww',
): ConflictResolution<T> {
  const localRev = toFiniteRevision(local.revision);
  const remoteRev = toFiniteRevision(remote.revision);
  const localTs = toEpochMs(local.updatedAt);
  const remoteTs = toEpochMs(remote.updatedAt);
  const conflicted = localRev !== remoteRev || localTs !== remoteTs;

  if (strategy === 'remote-wins') {
    return { winner: 'remote', value: remote, conflicted };
  }
  if (strategy === 'local-wins') {
    return { winner: 'local', value: local, conflicted };
  }

  if (localRev !== remoteRev) {
    return localRev > remoteRev
      ? { winner: 'local', value: local, conflicted }
      : { winner: 'remote', value: remote, conflicted };
  }
  if (localTs !== remoteTs) {
    return localTs > remoteTs
      ? { winner: 'local', value: local, conflicted }
      : { winner: 'remote', value: remote, conflicted };
  }
  return { winner: 'remote', value: remote, conflicted: false };
}

export interface LocalStoreBackend {
  cacheGet<T>(key: string): Promise<CachedRecord<T> | null>;
  cachePut<T>(record: CachedRecord<T>): Promise<void>;
  cacheDelete(key: string): Promise<void>;
  cacheClear(): Promise<void>;
  mutationPut(mutation: QueuedMutation): Promise<void>;
  mutationList(): Promise<QueuedMutation[]>;
  mutationDelete(id: string): Promise<void>;
  mutationClear(): Promise<void>;
}

export function createMemoryBackend(): LocalStoreBackend {
  const cache = new Map<string, CachedRecord>();
  const mutations = new Map<string, QueuedMutation>();
  return {
    async cacheGet<T>(key: string) {
      return (cache.get(key) as CachedRecord<T> | undefined) ?? null;
    },
    async cachePut<T>(record: CachedRecord<T>) {
      cache.set(record.key, record);
    },
    async cacheDelete(key: string) {
      cache.delete(key);
    },
    async cacheClear() {
      cache.clear();
    },
    async mutationPut(mutation: QueuedMutation) {
      mutations.set(mutation.id, mutation);
    },
    async mutationList() {
      return [...mutations.values()].sort((a, b) => a.createdAt - b.createdAt);
    },
    async mutationDelete(id: string) {
      mutations.delete(id);
    },
    async mutationClear() {
      mutations.clear();
    },
  };
}

export function createIndexedDbBackend(dbName: string): LocalStoreBackend {
  const CACHE_STORE = 'cache';
  const MUTATIONS_STORE = 'mutations';
  let dbPromise: Promise<IDBDatabase> | null = null;

  const openDb = (): Promise<IDBDatabase> => {
    if (dbPromise) return dbPromise;
    const pending = new Promise<IDBDatabase>((resolve, reject) => {
      try {
        const req = indexedDB.open(dbName, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(CACHE_STORE)) {
            db.createObjectStore(CACHE_STORE, { keyPath: 'key' });
          }
          if (!db.objectStoreNames.contains(MUTATIONS_STORE)) {
            db.createObjectStore(MUTATIONS_STORE, { keyPath: 'id' });
          }
        };
        req.onblocked = () => reject(new Error('IndexedDB open blocked'));
        req.onsuccess = () => {
          const db = req.result;
          db.onversionchange = () => {
            dbPromise = null;
            db.close();
          };
          db.onclose = () => {
            dbPromise = null;
          };
          resolve(db);
        };
        req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB'));
      } catch (err) {
        reject(err);
      }
    }).catch((err) => {
      dbPromise = null;
      throw err;
    });
    dbPromise = pending;
    return pending;
  };

  const runTx = async <T>(
    storeName: string,
    mode: IDBTransactionMode,
    fn: (store: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> => {
    const db = await openDb();
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      const finishResolve = (value: T) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const finishReject = (err: unknown) => {
        if (settled) return;
        settled = true;
        if (err && typeof err === 'object' && (err as { name?: string }).name === 'InvalidStateError') {
          dbPromise = null;
        }
        reject(err);
      };
      let tx: IDBTransaction;
      try {
        tx = db.transaction(storeName, mode);
      } catch (err) {
        dbPromise = null;
        finishReject(err);
        return;
      }
      let result = undefined as T;
      tx.onabort = () => finishReject(tx.error ?? new Error('IndexedDB transaction aborted'));
      tx.onerror = () => finishReject(tx.error ?? new Error('IndexedDB transaction failed'));
      if (mode === 'readwrite') {
        tx.oncomplete = () => finishResolve(result);
      }
      try {
        const req = fn(tx.objectStore(storeName));
        req.onsuccess = () => {
          result = req.result;
          if (mode !== 'readwrite') {
            finishResolve(result);
          }
        };
        req.onerror = () => finishReject(req.error ?? new Error('IndexedDB transaction failed'));
      } catch (err) {
        finishReject(err);
      }
    });
  };

  return {
    async cacheGet<T>(key: string) {
      const result = await runTx<CachedRecord<T> | undefined>(CACHE_STORE, 'readonly', (s) =>
        s.get(key),
      );
      return result ?? null;
    },
    async cachePut<T>(record: CachedRecord<T>) {
      await runTx(CACHE_STORE, 'readwrite', (s) => s.put(record));
    },
    async cacheDelete(key: string) {
      await runTx(CACHE_STORE, 'readwrite', (s) => s.delete(key));
    },
    async cacheClear() {
      await runTx(CACHE_STORE, 'readwrite', (s) => s.clear());
    },
    async mutationPut(mutation: QueuedMutation) {
      await runTx(MUTATIONS_STORE, 'readwrite', (s) => s.put(mutation));
    },
    async mutationList() {
      const all = await runTx<QueuedMutation[]>(MUTATIONS_STORE, 'readonly', (s) => s.getAll());
      return all.sort((a, b) => a.createdAt - b.createdAt);
    },
    async mutationDelete(id: string) {
      await runTx(MUTATIONS_STORE, 'readwrite', (s) => s.delete(id));
    },
    async mutationClear() {
      await runTx(MUTATIONS_STORE, 'readwrite', (s) => s.clear());
    },
  };
}

export interface ReplayMutationResult {
  status: 'ok' | 'conflict' | 'retryable-error' | 'fatal-error';
  remoteRevision?: number;
  error?: string;
}

export interface ReplayQueueSummary {
  replayed: number;
  conflicts: number;
  failed: number;
  remaining: number;
}

export interface LocalStore {
  cacheGet: <T>(key: string) => Promise<CachedRecord<T> | null>;
  cachePut: <T>(key: string, value: T, revision?: number) => Promise<CachedRecord<T>>;
  cacheDelete: (key: string) => Promise<void>;
  cacheClear: () => Promise<void>;
  enqueueMutation: <TPayload>(input: EnqueueMutationInput<TPayload>) => Promise<QueuedMutation<TPayload>>;
  listQueuedMutations: () => Promise<QueuedMutation[]>;
  getQueueCount: () => Promise<number>;
  removeMutation: (id: string) => Promise<void>;
  clearQueue: () => Promise<void>;
  replayQueue: (
    executor: (mutation: QueuedMutation) => Promise<ReplayMutationResult | void>,
    options?: { maxAttempts?: number },
  ) => Promise<ReplayQueueSummary>;
  subscribe: (listener: () => void) => () => void;
}

function makeMutationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `mut_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
}

export function createLocalStore(options?: {
  dbName?: string;
  backend?: LocalStoreBackend;
}): LocalStore {
  const initialBackend: LocalStoreBackend =
    options?.backend ??
    (typeof indexedDB !== 'undefined'
      ? createIndexedDbBackend(options?.dbName ?? 'clavis-local-v1')
      : createMemoryBackend());
  let activeBackend: LocalStoreBackend = initialBackend;
  let fallbackBackend: LocalStoreBackend | null = null;
  let inFlightReplay: Promise<ReplayQueueSummary> | null = null;

  const getFallback = (): LocalStoreBackend => {
    if (!fallbackBackend) {
      fallbackBackend = createMemoryBackend();
    }
    activeBackend = fallbackBackend;
    return fallbackBackend;
  };

  const withBackend = async <T>(fn: (store: LocalStoreBackend) => Promise<T>): Promise<T> => {
    const current = activeBackend;
    try {
      return await fn(current);
    } catch (err) {
      if (fallbackBackend && current === fallbackBackend) {
        throw err;
      }
      return fn(getFallback());
    }
  };

  const listeners = new Set<() => void>();
  const notify = () => {
    for (const listener of listeners) {
      try {
        listener();
      } catch (err) {
        void err;
      }
    }
  };

  return {
    cacheGet: (key) => withBackend((store) => store.cacheGet(key)),
    async cachePut<T>(key: string, value: T, revision = 0): Promise<CachedRecord<T>> {
      const existing = await withBackend((store) => store.cacheGet<T>(key));
      const next: CachedRecord<T> = {
        key,
        value,
        revision: Math.max(revision, existing?.revision ?? 0),
        updatedAt: Date.now(),
      };
      await withBackend((store) => store.cachePut(next));
      return next;
    },
    cacheDelete: (key) => withBackend((store) => store.cacheDelete(key)),
    cacheClear: () => withBackend((store) => store.cacheClear()),

    async enqueueMutation<TPayload>(
      input: EnqueueMutationInput<TPayload>,
    ): Promise<QueuedMutation<TPayload>> {
      const mutation: QueuedMutation<TPayload> = {
        id: input.id ?? makeMutationId(),
        entityType: input.entityType,
        entityId: input.entityId,
        operation: input.operation,
        payload: input.payload,
        baseRevision: input.baseRevision ?? 0,
        createdAt: Date.now(),
        attempts: 0,
      };
      const existing = await withBackend((store) => store.mutationList());
      const alreadyQueued = existing.some((entry) => entry.id === mutation.id);
      if (!alreadyQueued && existing.length >= MAX_QUEUED_MUTATIONS) {
        throw new Error('Offline mutation queue limit reached');
      }
      await withBackend((store) => store.mutationPut(mutation));
      notify();
      return mutation;
    },

    listQueuedMutations: () => withBackend((store) => store.mutationList()),

    async getQueueCount(): Promise<number> {
      const items = await withBackend((store) => store.mutationList());
      return items.length;
    },

    async removeMutation(id: string): Promise<void> {
      await withBackend((store) => store.mutationDelete(id));
      notify();
    },

    async clearQueue(): Promise<void> {
      await withBackend((store) => store.mutationClear());
      notify();
    },

    replayQueue(executor, opts): Promise<ReplayQueueSummary> {
      if (inFlightReplay) return inFlightReplay;
      const run = (async (): Promise<ReplayQueueSummary> => {
        const maxAttempts =
          typeof opts?.maxAttempts === 'number' &&
          Number.isFinite(opts.maxAttempts) &&
          opts.maxAttempts >= 1
            ? Math.trunc(opts.maxAttempts)
            : 5;
        const queued = await withBackend((store) => store.mutationList());
        let replayed = 0;
        let conflicts = 0;
        let failed = 0;

        for (const item of queued) {
          try {
            const outcome = (await executor(item)) ?? { status: 'ok' as const };
            if (outcome.status === 'ok') {
              await withBackend((store) => store.mutationDelete(item.id));
              replayed += 1;
            } else if (outcome.status === 'conflict') {
              const resolution = resolveConflict(
                { revision: item.baseRevision, updatedAt: item.createdAt },
                { revision: outcome.remoteRevision ?? item.baseRevision + 1, updatedAt: Date.now() },
                'revision-lww',
              );
              conflicts += 1;
              if (resolution.winner === 'remote') {
                await withBackend((store) => store.mutationDelete(item.id));
              } else {
                await withBackend((store) =>
                  store.mutationPut({
                    ...item,
                    attempts: item.attempts + 1,
                    lastError: outcome.error ?? 'Revision conflict',
                  }),
                );
              }
            } else if (outcome.status === 'fatal-error' || item.attempts + 1 >= maxAttempts) {
              await withBackend((store) => store.mutationDelete(item.id));
              failed += 1;
            } else {
              await withBackend((store) =>
                store.mutationPut({
                  ...item,
                  attempts: item.attempts + 1,
                  lastError: outcome.error ?? 'Retryable replay error',
                }),
              );
              failed += 1;
            }
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            if (item.attempts + 1 >= maxAttempts) {
              await withBackend((store) => store.mutationDelete(item.id));
            } else {
              await withBackend((store) =>
                store.mutationPut({
                  ...item,
                  attempts: item.attempts + 1,
                  lastError: message,
                }),
              );
            }
            failed += 1;
          }
        }

        const remaining = (await withBackend((store) => store.mutationList())).length;
        notify();
        return { replayed, conflicts, failed, remaining };
      })().finally(() => {
        if (inFlightReplay === run) {
          inFlightReplay = null;
        }
      });
      inFlightReplay = run;
      return run;
    },

    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

export const localStore: LocalStore = createLocalStore();

export function readNavigatorOnline(): boolean {
  if (typeof navigator === 'undefined' || typeof navigator.onLine !== 'boolean') return true;
  return navigator.onLine;
}

export function useOnlineStatus(): boolean {
  const [online, setOnline] = useState<boolean>(readNavigatorOnline);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onOnline = () => setOnline(true);
    const onOffline = () => setOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  return online;
}

export function useLocalQueueStatus(store: LocalStore = localStore) {
  const online = useOnlineStatus();
  const [pendingCount, setPendingCount] = useState(0);

  const refresh = useCallback(async () => {
    try {
      const count = await store.getQueueCount();
      setPendingCount(count);
    } catch (err) {
      void err;
    }
  }, [store]);

  useEffect(() => {
    void refresh();
    return store.subscribe(() => {
      void refresh();
    });
  }, [refresh, store]);

  return { online, pendingCount, refresh };
}
