import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FormEvent } from 'react';
import type { ExtensionRequest, ExtensionStatus } from '../src/lib/messages';

interface HookHarness {
  reset: () => void;
  mount: <T>(useHook: () => T) => {
    readonly current: T;
    rerender: () => void;
    unmount: () => void;
  };
}

const hookRuntime = vi.hoisted(() => {
  let states: unknown[] = [];
  let refs: Array<{ current: unknown }> = [];
  let memos: Array<{ deps: unknown[] | undefined; value: unknown }> = [];
  let effects: Array<{ deps: unknown[] | undefined; cleanup?: (() => void) | void }> = [];
  let stateIdx = 0;
  let refIdx = 0;
  let memoIdx = 0;
  let effectIdx = 0;
  let activeRender: (() => void) | null = null;
  let rendering = false;
  let pendingRerender = false;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next || prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i += 1) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  function triggerRerender(): void {
    if (!activeRender) return;
    if (rendering) {
      pendingRerender = true;
      return;
    }
    activeRender();
  }

  const reactMock = {
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateIdx++;
      if (!(idx in states)) {
        states[idx] = typeof initial === 'function' ? (initial as () => T)() : initial;
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const prev = states[idx] as T;
        const resolved = typeof next === 'function' ? (next as (p: T) => T)(prev) : next;
        if (!Object.is(prev, resolved)) {
          states[idx] = resolved;
          triggerRerender();
        }
      };
      return [states[idx] as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = refIdx++;
      if (!refs[idx]) refs[idx] = { current: initial };
      return refs[idx] as { current: T };
    },
    useMemo<T>(factory: () => T, deps?: unknown[]): T {
      const idx = memoIdx++;
      const prev = memos[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        const value = factory();
        memos[idx] = { deps, value };
        return value;
      }
      return prev.value as T;
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]): T {
      return reactMock.useMemo(() => fn, deps);
    },
    useEffect(effect: () => void | (() => void), deps?: unknown[]): void {
      const idx = effectIdx++;
      const prev = effects[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        pendingEffects.push({ idx, effect, deps, prevCleanup: prev?.cleanup });
      }
    },
  };

  let pendingEffects: Array<{
    idx: number;
    effect: () => void | (() => void);
    deps: unknown[] | undefined;
    prevCleanup?: (() => void) | void;
  }> = [];

  const harness: HookHarness = {
    reset() {
      for (const entry of effects) {
        if (typeof entry?.cleanup === 'function') entry.cleanup();
      }
      states = [];
      refs = [];
      memos = [];
      effects = [];
      pendingEffects = [];
      activeRender = null;
      rendering = false;
      pendingRerender = false;
    },
    mount<T>(useHook: () => T) {
      let current!: T;
      const runRender = () => {
        rendering = true;
        try {
          do {
            pendingRerender = false;
            stateIdx = 0;
            refIdx = 0;
            memoIdx = 0;
            effectIdx = 0;
            pendingEffects = [];
            current = useHook();
            const toRun = pendingEffects;
            pendingEffects = [];
            for (const item of toRun) {
              if (typeof item.prevCleanup === 'function') item.prevCleanup();
              const cleanup = item.effect();
              effects[item.idx] = { deps: item.deps, cleanup };
            }
          } while (pendingRerender);
        } finally {
          rendering = false;
        }
      };
      activeRender = runRender;
      runRender();
      return {
        get current() {
          return current;
        },
        rerender: runRender,
        unmount() {
          activeRender = null;
          for (const entry of effects) {
            if (typeof entry?.cleanup === 'function') entry.cleanup();
          }
          effects = [];
        },
      };
    },
  };

  return { reactMock, harness };
});

vi.mock('react', () => hookRuntime.reactMock);

import {
  applyStorageChangesToStatus,
  useExtensionSession,
} from '../src/lib/use-extension-session';

const UNPAIRED_STATUS: ExtensionStatus = {
  paired: false,
  ownerEmail: null,
  apiBaseUrl: null,
  label: null,
  vaultUnlocked: false,
  copilotMode: false,
  localePreference: 'auto',
  realtimeConnected: false,
  lastError: null,
};

const PAIRED_LOCKED_STATUS: ExtensionStatus = {
  paired: true,
  ownerEmail: 'owner@example.com',
  apiBaseUrl: 'https://clavis.example',
  label: 'Chrome on Linux',
  vaultUnlocked: false,
  copilotMode: false,
  localePreference: 'auto',
  realtimeConnected: true,
  lastError: null,
};

const PAIRED_UNLOCKED_STATUS: ExtensionStatus = {
  ...PAIRED_LOCKED_STATUS,
  vaultUnlocked: true,
};

function fakeFormEvent(): FormEvent {
  return { preventDefault: vi.fn() } as unknown as FormEvent;
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await Promise.resolve();
  }
}

describe('useExtensionSession live sync and zero redundant GET_STATUS roundtrips', () => {
  let runtimeListeners: Set<(message: unknown) => void>;
  let storageListeners: Set<
    (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void
  >;
  let sentRequests: ExtensionRequest[];
  let currentServerStatus: ExtensionStatus;

  beforeEach(() => {
    hookRuntime.harness.reset();
    runtimeListeners = new Set();
    storageListeners = new Set();
    sentRequests = [];
    currentServerStatus = { ...UNPAIRED_STATUS };

    (globalThis as unknown as { chrome: unknown }).chrome = {
      permissions: {
        request: vi.fn(async () => true),
      },
      runtime: {
        sendMessage: vi.fn(async (req: ExtensionRequest) => {
          sentRequests.push(req);
          switch (req.type) {
            case 'GET_STATUS':
              return { ok: true, data: { ...currentServerStatus } };
            case 'PAIR':
              currentServerStatus = {
                ...PAIRED_LOCKED_STATUS,
                apiBaseUrl: req.apiBaseUrl,
                label: req.label,
              };
              return { ok: true, data: { ...currentServerStatus } };
            case 'UNLOCK':
              currentServerStatus = { ...currentServerStatus, vaultUnlocked: true };
              return { ok: true, data: { ...currentServerStatus } };
            case 'LOCK':
              currentServerStatus = { ...currentServerStatus, vaultUnlocked: false };
              return { ok: true, data: { ...currentServerStatus } };
            case 'SET_COPILOT_MODE':
              currentServerStatus = { ...currentServerStatus, copilotMode: req.enabled };
              return { ok: true, data: { ...currentServerStatus } };
            case 'SET_LOCALE':
              currentServerStatus = { ...currentServerStatus, localePreference: req.locale };
              return { ok: true, data: { ...currentServerStatus } };
            case 'UNPAIR':
              currentServerStatus = { ...UNPAIRED_STATUS };
              return { ok: true, data: { ...currentServerStatus } };
            default:
              return { ok: true, data: { opened: true } };
          }
        }),
        onMessage: {
          addListener: vi.fn((fn: (message: unknown) => void) => {
            runtimeListeners.add(fn);
          }),
          removeListener: vi.fn((fn: (message: unknown) => void) => {
            runtimeListeners.delete(fn);
          }),
        },
      },
      storage: {
        onChanged: {
          addListener: vi.fn(
            (fn: (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void) => {
              storageListeners.add(fn);
            },
          ),
          removeListener: vi.fn(
            (fn: (changes: Record<string, chrome.storage.StorageChange>, areaName: string) => void) => {
              storageListeners.delete(fn);
            },
          ),
        },
      },
    };
  });

  afterEach(() => {
    hookRuntime.harness.reset();
    delete (globalThis as { chrome?: unknown }).chrome;
    vi.restoreAllMocks();
  });

  it('consumes ExtensionStatus directly from PAIR, UNLOCK, LOCK, and UNPAIR with zero extra GET_STATUS roundtrips', async () => {
    const onRefreshExtra = vi.fn(async () => undefined);
    const view = hookRuntime.harness.mount(() =>
      useExtensionSession({ onRefreshExtra, notices: true }),
    );
    await flushMicrotasks();

    expect(view.current.loading).toBe(false);
    expect(view.current.status).toEqual(UNPAIRED_STATUS);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS']);
    expect(onRefreshExtra).toHaveBeenCalledTimes(1);

    // PAIR -> consumes returned status directly, refreshes extra once, no GET_STATUS
    view.current.handleSmartPairInput('https://clavis.example ABCD-1234', 'url');
    await view.current.pair(fakeFormEvent());
    await flushMicrotasks();

    expect(view.current.status?.paired).toBe(true);
    expect(view.current.code).toBe('');
    expect(onRefreshExtra).toHaveBeenCalledTimes(2);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS', 'PAIR']);

    // UNLOCK -> consumes returned status directly, no GET_STATUS, no unnecessary extra refresh
    view.current.setPassphrase('master-passphrase');
    await view.current.unlock(fakeFormEvent());
    await flushMicrotasks();

    expect(view.current.status?.vaultUnlocked).toBe(true);
    expect(view.current.passphrase).toBe('');
    expect(onRefreshExtra).toHaveBeenCalledTimes(2);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS', 'PAIR', 'UNLOCK']);

    // LOCK -> consumes returned status directly, no GET_STATUS
    await view.current.lock();
    await flushMicrotasks();

    expect(view.current.status?.vaultUnlocked).toBe(false);
    expect(onRefreshExtra).toHaveBeenCalledTimes(2);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS', 'PAIR', 'UNLOCK', 'LOCK']);

    // UNPAIR -> consumes returned status directly, runs onRefreshExtra once, no GET_STATUS
    view.current.setConfirmUnpair(true);
    await view.current.unpair();
    await flushMicrotasks();

    expect(view.current.status?.paired).toBe(false);
    expect(view.current.confirmUnpair).toBe(false);
    expect(onRefreshExtra).toHaveBeenCalledTimes(3);
    expect(sentRequests.map((r) => r.type)).toEqual([
      'GET_STATUS',
      'PAIR',
      'UNLOCK',
      'LOCK',
      'UNPAIR',
    ]);
  });

  it('stays live-synced via CLAVIS_STATUS pushes and chrome.storage.onChanged without calling GET_STATUS', async () => {
    currentServerStatus = { ...PAIRED_UNLOCKED_STATUS };
    const onRefreshExtra = vi.fn(async () => undefined);
    const view = hookRuntime.harness.mount(() => useExtensionSession({ onRefreshExtra }));
    await flushMicrotasks();

    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS']);
    expect(view.current.status?.vaultUnlocked).toBe(true);
    expect(runtimeListeners.size).toBe(1);
    expect(storageListeners.size).toBe(1);

    // 1. SW auto-locks and broadcasts CLAVIS_STATUS to open extension views
    for (const listener of runtimeListeners) {
      listener({ type: 'CLAVIS_STATUS', status: PAIRED_LOCKED_STATUS });
    }
    await flushMicrotasks();
    expect(view.current.status?.vaultUnlocked).toBe(false);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS']);

    // Duplicate identical CLAVIS_STATUS push is a no-op
    for (const listener of runtimeListeners) {
      listener({ type: 'CLAVIS_STATUS', status: PAIRED_LOCKED_STATUS });
    }
    await flushMicrotasks();
    expect(onRefreshExtra).toHaveBeenCalledTimes(1);

    // 2. Another view unlocks the vault (updates chrome.storage.session)
    for (const listener of storageListeners) {
      listener({ 'clavis:vault-key': { newValue: 'raw-base64-key' } }, 'session');
    }
    await flushMicrotasks();
    expect(view.current.status?.vaultUnlocked).toBe(true);

    // 3. Another view enables co-pilot mode and switches locale (chrome.storage.local)
    for (const listener of storageListeners) {
      listener(
        {
          'clavis:copilot-mode': { newValue: true },
          'clavis:locale': { newValue: 'ja' },
        },
        'local',
      );
    }
    await flushMicrotasks();
    expect(view.current.status?.copilotMode).toBe(true);
    expect(view.current.status?.localePreference).toBe('ja');

    // 4. Another view unpairs (removes clavis:config) -> syncs state & runs onRefreshExtra
    for (const listener of storageListeners) {
      listener({ 'clavis:config': { oldValue: { token: 'x' }, newValue: undefined } }, 'local');
    }
    await flushMicrotasks();
    expect(view.current.status?.paired).toBe(false);
    expect(view.current.status?.vaultUnlocked).toBe(false);
    expect(onRefreshExtra).toHaveBeenCalledTimes(2);
    expect(sentRequests.map((r) => r.type)).toEqual(['GET_STATUS']);

    // 5. Unmount cleans up both listeners
    view.unmount();
    expect(runtimeListeners.size).toBe(0);
    expect(storageListeners.size).toBe(0);
  });

  it('ignores unrelated storage keys in applyStorageChangesToStatus', () => {
    expect(
      applyStorageChangesToStatus(
        PAIRED_LOCKED_STATUS,
        { 'clavis:latest:id-1': { newValue: { id: 'm-1' } } },
        'session',
      ),
    ).toBeNull();
    expect(
      applyStorageChangesToStatus(
        PAIRED_LOCKED_STATUS,
        { 'clavis:tab-urls': { newValue: { '1': 'https://example.com' } } },
        'session',
      ),
    ).toBeNull();
    expect(
      applyStorageChangesToStatus(
        PAIRED_LOCKED_STATUS,
        { 'clavis:vault-key': { newValue: 'raw' } },
        'sync',
      ),
    ).toBeNull();
  });
});
