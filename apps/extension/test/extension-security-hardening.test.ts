import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  API_PREFIX,
  BW_KDF_ARGON2ID,
  createBwInitialKeyMaterial,
  createVaultCheck,
  createVaultKdf,
  deriveVaultKey,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  vaultBridgeAad,
  vaultItemAadV2,
  wrapRawSecret,
  type VaultItemDTO,
  type VaultItemPlaintext,
} from '@clavis/shared';
import chromeManifest from '../public/manifest.json';
import {
  broadcastStatus,
  handleMessage,
  resetBackgroundStateForTest,
} from '../src/background';
import { ensureActiveTabContentScript, isInjectableHttpUrl } from '../src/lib/content-injector';
import {
  DEFAULT_EXTENSION_REQUEST_TIMEOUT_MS,
  ExtensionApiError,
  extensionApi,
  pairExtension,
} from '../src/lib/api';
import {
  assertSameExtensionSender,
  isTrustedExtensionUiSender,
  requireKeyCaptureOrigin,
  requireTopFrameOriginMatch,
} from '../src/lib/sender-trust';
import { getVaultCache, setConfig, type ClavisConfig } from '../src/lib/storage';
import { findCredential, lockVault, unlockVault } from '../src/lib/vault';

const EXT_ID = 'clavisexttestid1234567890abcdef';
const EXT_ORIGIN = `chrome-extension://${EXT_ID}`;

function makeSyntheticToken(suffix = '9876543210'): string {
  return ['clv', 'ext', 'test', 'token', suffix].join('_');
}

function makeSyntheticPairingCode(suffix = '55443322'): string {
  return ['pair', 'code', 'test', suffix].join('-');
}

const originalFetch = globalThis.fetch;
const originalChrome = (globalThis as { chrome?: unknown }).chrome;

beforeEach(() => {
  (globalThis as { chrome?: unknown }).chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (path = '') => `${EXT_ORIGIN}/${path.replace(/^\/+/, '')}`,
    },
  };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  if (originalChrome === undefined) {
    delete (globalThis as { chrome?: unknown }).chrome;
  } else {
    (globalThis as { chrome?: unknown }).chrome = originalChrome;
  }
  vi.restoreAllMocks();
});

describe('Extension API client security hardening', () => {
  it('fails closed on invalid or tampered apiBaseUrl without calling fetch', async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const badBases = [
      'http://evil.example.com',
      'javascript:alert(1)',
      'https://user:pass@clavis.example.com',
      '',
    ];

    for (const apiBaseUrl of badBases) {
      const config: ClavisConfig = {
        apiBaseUrl,
        token: makeSyntheticToken(),
        ownerEmail: 'test@example.com',
        label: 'Test Extension',
        pairedAt: '2026-01-01T00:00:00.000Z',
      };
      const err = await extensionApi.getVaultKey(config).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ExtensionApiError);
      const apiErr = err as ExtensionApiError;
      expect(apiErr.status).toBe(400);
      expect(apiErr.code).toBe('invalid_config');
    }

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('fails closed on tokens containing whitespace, CRLF, or control characters', async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const baseToken = makeSyntheticToken();

    const badTokens = [
      '',
      '   ',
      `${baseToken} extra`,
      `${baseToken}\r\nX-Injected: 1`,
      `${baseToken}\n`,
      `${baseToken}\x00`,
      `${baseToken}\x7f`,
    ];

    for (const token of badTokens) {
      const config: ClavisConfig = {
        apiBaseUrl: 'https://clavis.example.com',
        token,
        ownerEmail: 'test@example.com',
        label: 'Test Extension',
        pairedAt: '2026-01-01T00:00:00.000Z',
      };
      const err = await extensionApi.getVaultKey(config).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ExtensionApiError);
      const apiErr = err as ExtensionApiError;
      expect(apiErr.status).toBe(400);
      expect(apiErr.code).toBe('invalid_config');
      expect(apiErr.message).toBe('Invalid Clavis authentication token');
    }

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('scrubs echoed bearer tokens from server error messages in extensionApi', async () => {
    const token = makeSyntheticToken('echo112233');
    globalThis.fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'unauthorized',
            message: `Invalid session token ${token} from upstream`,
          },
        }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    const config: ClavisConfig = {
      apiBaseUrl: 'https://clavis.example.com',
      token,
      ownerEmail: 'test@example.com',
      label: 'Test Extension',
      pairedAt: '2026-01-01T00:00:00.000Z',
    };

    const err = await extensionApi.getVaultKey(config).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ExtensionApiError);
    const apiErr = err as ExtensionApiError;
    expect(apiErr.status).toBe(401);
    expect(apiErr.message).not.toContain(token);
    expect(apiErr.message).toContain('[REDACTED_BY_CLAVIS]');
  });

  it('scrubs echoed pairing codes from server error messages in pairExtension', async () => {
    const code = makeSyntheticPairingCode('88990011');
    globalThis.fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'pair_failed',
            message: `Pairing code ${code} is invalid or expired`,
          },
        }),
        { status: 400, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    const err = await pairExtension('https://clavis.example.com', code, 'Chrome Desktop').catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(ExtensionApiError);
    const apiErr = err as ExtensionApiError;
    expect(apiErr.status).toBe(400);
    expect(apiErr.message).not.toContain(code);
    expect(apiErr.message).toContain('[REDACTED_BY_CLAVIS]');
  });

  it('throws ExtensionApiError(200, invalid_json) on malformed 200 JSON responses', async () => {
    const token = makeSyntheticToken('badjson99');
    globalThis.fetch = vi.fn(async () =>
      new Response('<html>not json</html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      }),
    ) as unknown as typeof fetch;

    const config: ClavisConfig = {
      apiBaseUrl: 'https://clavis.example.com',
      token,
      ownerEmail: 'test@example.com',
      label: 'Test Extension',
      pairedAt: '2026-01-01T00:00:00.000Z',
    };

    const err = await extensionApi.getVaultKey(config).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ExtensionApiError);
    const apiErr = err as ExtensionApiError;
    expect(apiErr.status).toBe(200);
    expect(apiErr.code).toBe('invalid_json');
    expect(apiErr.message).toBe('Server returned malformed JSON response');
  });
});

describe('isTrustedExtensionUiSender fail-closed hardening', () => {
  it('rejects empty sender object', () => {
    expect(isTrustedExtensionUiSender({} as chrome.runtime.MessageSender)).toBe(false);
  });

  it('rejects non-UI extension paths and foreign extension origins', () => {
    expect(
      isTrustedExtensionUiSender({
        id: EXT_ID,
        url: `${EXT_ORIGIN}/background.js`,
      } as chrome.runtime.MessageSender),
    ).toBe(false);

    expect(
      isTrustedExtensionUiSender({
        id: EXT_ID,
        url: 'chrome-extension://foreignextensionid999999999999/popup.html',
      } as chrome.runtime.MessageSender),
    ).toBe(false);

    expect(
      isTrustedExtensionUiSender({
        id: 'foreignextensionid999999999999',
        url: `${EXT_ORIGIN}/popup.html`,
      } as chrome.runtime.MessageSender),
    ).toBe(false);
  });

  it('accepts valid popup and options senders', () => {
    expect(
      isTrustedExtensionUiSender({
        id: EXT_ID,
        url: `${EXT_ORIGIN}/popup.html`,
      } as chrome.runtime.MessageSender),
    ).toBe(true);

    expect(
      isTrustedExtensionUiSender({
        id: EXT_ID,
        url: `${EXT_ORIGIN}/options.html`,
      } as chrome.runtime.MessageSender),
    ).toBe(true);

    expect(
      isTrustedExtensionUiSender({
        id: EXT_ID,
        tab: { id: 42 } as chrome.tabs.Tab,
        url: `${EXT_ORIGIN}/options.html`,
      } as chrome.runtime.MessageSender),
    ).toBe(true);
  });
});

const EXT_TEST_DIR = dirname(fileURLToPath(import.meta.url));

function findUnguardedHoverLines(cssText: string): string[] {
  const unguarded: string[] = [];
  let inHoverMedia = false;
  let braceDepth = 0;
  for (const rawLine of cssText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!inHoverMedia && /@media\s*\(hover:\s*hover\)\s*and\s*\(pointer:\s*fine\)/.test(line)) {
      inHoverMedia = true;
      braceDepth = (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
      if (braceDepth <= 0) inHoverMedia = false;
      continue;
    }
    if (inHoverMedia) {
      braceDepth += (line.match(/\{/g) ?? []).length - (line.match(/\}/g) ?? []).length;
      if (braceDepth <= 0) inHoverMedia = false;
      continue;
    }
    if (/:hover\b/.test(line)) {
      unguarded.push(line);
    }
  }
  return unguarded;
}

describe('MV3 least-privilege manifest, on-demand scripting, CSS & a11y hardening', () => {
  it('removes unconditional site-wide content_scripts and host_permissions from manifest.json', () => {
    const raw = chromeManifest as Record<string, unknown>;
    expect(raw.content_scripts).toBeUndefined();
    expect(raw.host_permissions).toBeUndefined();
    expect(chromeManifest.permissions).toEqual(['storage', 'alarms', 'activeTab', 'scripting']);
  });

  it('injects content.js on demand only for valid http(s) tabs and fails closed on restricted URLs', async () => {
    const executeScript = vi.fn(async () => []);
    (globalThis as { chrome?: unknown }).chrome = {
      ...((globalThis as { chrome?: Record<string, unknown> }).chrome ?? {}),
      scripting: { executeScript },
    };

    expect(isInjectableHttpUrl('https://github.com/login')).toBe(true);
    expect(isInjectableHttpUrl('http://localhost:3000/login')).toBe(true);
    expect(isInjectableHttpUrl('chrome://extensions')).toBe(false);
    expect(isInjectableHttpUrl('chrome-extension://abc/popup.html')).toBe(false);
    expect(isInjectableHttpUrl('javascript:alert(1)')).toBe(false);
    expect(isInjectableHttpUrl('file:///etc/passwd')).toBe(false);
    expect(isInjectableHttpUrl(undefined)).toBe(false);

    expect(await ensureActiveTabContentScript({ id: 7, url: 'chrome://settings' })).toBe(false);
    expect(await ensureActiveTabContentScript({ id: -1, url: 'https://github.com' })).toBe(false);
    expect(await ensureActiveTabContentScript({ url: 'https://github.com' })).toBe(false);
    expect(executeScript).not.toHaveBeenCalled();

    expect(await ensureActiveTabContentScript({ id: 42, url: 'https://github.com/login' })).toBe(
      true,
    );
    expect(executeScript).toHaveBeenCalledTimes(1);
    expect(executeScript).toHaveBeenCalledWith({
      target: { tabId: 42, allFrames: false },
      files: ['content.js'],
    });
  });

  it('has zero !important and zero unguarded bare :hover rules across all extension stylesheets', () => {
    const styleFiles = [
      '../src/styles.css',
      '../src/lib/shadow-tokens.ts',
      '../src/overlay/styles.ts',
      '../src/lib/key-capture-styles.ts',
    ];
    let totalHoverMatches = 0;
    for (const rel of styleFiles) {
      const text = readFileSync(resolve(EXT_TEST_DIR, rel), 'utf8');
      expect(text, `${rel} must not contain !important`).not.toContain('!important');
      expect(findUnguardedHoverLines(text), `${rel} has unguarded :hover`).toEqual([]);
      totalHoverMatches += (text.match(/:hover\b/g) ?? []).length;
    }
    expect(totalHoverMatches).toBe(13);
  });

  it('declares aria-live polite status and assertive error alerts in Popup and Options UI', () => {
    const popupSrc = readFileSync(resolve(EXT_TEST_DIR, '../src/popup/Popup.tsx'), 'utf8');
    const optionsSrc = readFileSync(resolve(EXT_TEST_DIR, '../src/options/Options.tsx'), 'utf8');
    for (const [name, src] of [
      ['Popup.tsx', popupSrc],
      ['Options.tsx', optionsSrc],
    ] as const) {
      expect(src, `${name} missing aria-live="polite"`).toContain('aria-live="polite"');
      expect(src, `${name} missing role="status"`).toContain('role="status"');
      expect(src, `${name} missing role="alert"`).toContain('role="alert"');
    }
  });
});

function installFullChromeMock() {
  const localStore = new Map<string, unknown>();
  const sessionStore = new Map<string, unknown>();
  const tabsList: Array<{ id: number; url?: string }> = [];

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
      for (const [k, v] of Object.entries(entries)) store.set(k, v);
    }),
    remove: vi.fn(async (keys: string | string[]) => {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    }),
  });

  const runtimeSendMessage = vi.fn(async () => undefined);
  const tabsQuery = vi.fn(async () => tabsList);
  const tabsSendMessage = vi.fn(async () => undefined);

  (globalThis as unknown as { chrome: unknown }).chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (path = '') => `${EXT_ORIGIN}/${path.replace(/^\/+/, '')}`,
      sendMessage: runtimeSendMessage,
      onMessage: { addListener: vi.fn() },
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
    },
    action: {
      setBadgeText: vi.fn(async () => undefined),
      setBadgeBackgroundColor: vi.fn(async () => undefined),
    },
    storage: {
      local: makeArea(localStore),
      session: makeArea(sessionStore),
    },
    alarms: {
      create: vi.fn(async () => undefined),
      clear: vi.fn(async () => true),
      onAlarm: { addListener: vi.fn() },
    },
    tabs: {
      query: tabsQuery,
      sendMessage: tabsSendMessage,
      create: vi.fn(async () => undefined),
      onUpdated: { addListener: vi.fn() },
      onRemoved: { addListener: vi.fn() },
    },
  };

  return { localStore, sessionStore, tabsList, runtimeSendMessage, tabsQuery, tabsSendMessage };
}

describe('MV3 sender-origin, API timeout/redaction, and vault-sync concurrency hardening', () => {
  let mock: ReturnType<typeof installFullChromeMock>;

  beforeEach(() => {
    mock = installFullChromeMock();
    resetBackgroundStateForTest();
  });

  afterEach(async () => {
    vi.useRealTimers();
    await lockVault().catch(() => undefined);
    resetBackgroundStateForTest();
  });

  it('rejects foreign extension senders in handleMessage and enforces top-frame origin binding on FILL_CREDENTIAL and GENERATE_PASSWORD', async () => {
    await setConfig({
      apiBaseUrl: 'https://clavis.example',
      token: makeSyntheticToken(crypto.randomUUID()),
      ownerEmail: 'owner@example.com',
      label: 'Chrome Hardening',
      pairedAt: '2026-12-01T00:00:00.000Z',
    });

    const foreignSender: chrome.runtime.MessageSender = {
      id: 'foreign-extension-id',
      url: 'https://github.com/login',
      frameId: 0,
      tab: { id: 1, url: 'https://github.com/login' } as chrome.tabs.Tab,
    };

    expect(() => assertSameExtensionSender(foreignSender)).toThrowError(ExtensionApiError);
    await expect(handleMessage({ type: 'GET_STATUS' }, foreignSender)).rejects.toMatchObject({
      status: 403,
      code: 'forbidden_sender',
    });

    const crossOriginTabSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: 'https://evil.example/phish',
      frameId: 0,
      tab: { id: 2, url: 'https://evil.example/phish' } as chrome.tabs.Tab,
    };

    await expect(
      handleMessage(
        { type: 'FILL_CREDENTIAL', identityId: 'id-1', origin: 'https://github.com' },
        crossOriginTabSender,
      ),
    ).rejects.toMatchObject({
      status: 403,
      code: 'origin_mismatch',
    });

    await expect(
      handleMessage(
        { type: 'GENERATE_PASSWORD', identityId: 'id-1', origin: 'https://github.com' },
        crossOriginTabSender,
      ),
    ).rejects.toMatchObject({
      status: 403,
      code: 'origin_mismatch',
    });

    const subframeSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: 'https://github.com/embed',
      frameId: 4,
      tab: { id: 3, url: 'https://github.com/login' } as chrome.tabs.Tab,
    };

    await expect(
      handleMessage(
        { type: 'FILL_CREDENTIAL', identityId: 'id-1', origin: 'https://github.com' },
        subframeSender,
      ),
    ).rejects.toMatchObject({
      status: 403,
      code: 'subframe_not_allowed',
    });

    await expect(
      handleMessage(
        { type: 'GENERATE_PASSWORD', identityId: 'id-1', origin: 'https://github.com' },
        subframeSender,
      ),
    ).rejects.toMatchObject({
      status: 403,
      code: 'subframe_not_allowed',
    });

    const popupSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: `${EXT_ORIGIN}/popup.html`,
    };
    expect(requireTopFrameOriginMatch(popupSender, 'https://github.com/login')).toBe(
      'https://github.com',
    );
    expect(() => requireTopFrameOriginMatch(popupSender, 'javascript:alert(1)')).toThrowError(
      expect.objectContaining({ status: 400, code: 'invalid_origin' }),
    );
  });

  it('continues broadcastStatus delivery to remaining tabs when one tabs.sendMessage throws synchronously', async () => {
    await setConfig({
      apiBaseUrl: 'https://clavis.example',
      token: makeSyntheticToken(crypto.randomUUID()),
      ownerEmail: 'owner@example.com',
      label: 'Chrome Hardening',
      pairedAt: '2026-12-01T00:00:00.000Z',
    });
    mock.tabsList.push(
      { id: 101, url: 'https://github.com' },
      { id: 102, url: 'https://example.com' },
    );
    mock.tabsSendMessage.mockImplementationOnce(() => {
      throw new Error('sync tab failure');
    });

    const status = await broadcastStatus();
    expect(status.paired).toBe(true);
    expect(mock.tabsSendMessage).toHaveBeenCalledTimes(2);
    expect(mock.tabsSendMessage).toHaveBeenNthCalledWith(1, 101, {
      type: 'CLAVIS_STATUS',
      status,
    });
    expect(mock.tabsSendMessage).toHaveBeenNthCalledWith(2, 102, {
      type: 'CLAVIS_STATUS',
      status,
    });
  });

  it('hardens requireKeyCaptureOrigin against cross-origin iframes, foreign extensions, and untrusted non-tab callers', () => {
    const trustedTabTopFrame: chrome.runtime.MessageSender = {
      id: EXT_ID,
      frameId: 0,
      url: 'https://platform.openai.com/api-keys',
      tab: { id: 10, url: 'https://platform.openai.com/api-keys' } as chrome.tabs.Tab,
    };
    expect(() => requireKeyCaptureOrigin(trustedTabTopFrame, { allowNonTab: false })).not.toThrow();

    const crossOriginIframeInTrustedTab: chrome.runtime.MessageSender = {
      id: EXT_ID,
      frameId: 0,
      url: 'https://evil.example/iframe',
      tab: { id: 10, url: 'https://platform.openai.com/api-keys' } as chrome.tabs.Tab,
    };
    expect(() =>
      requireKeyCaptureOrigin(crossOriginIframeInTrustedTab, { allowNonTab: false }),
    ).toThrowError(expect.objectContaining({ status: 403, code: 'origin_not_allowed' }));

    const subframeInTrustedTab: chrome.runtime.MessageSender = {
      id: EXT_ID,
      frameId: 2,
      url: 'https://platform.openai.com/api-keys',
      tab: { id: 10, url: 'https://platform.openai.com/api-keys' } as chrome.tabs.Tab,
    };
    expect(() =>
      requireKeyCaptureOrigin(subframeInTrustedTab, { allowNonTab: true }),
    ).toThrowError(expect.objectContaining({ status: 403, code: 'origin_not_allowed' }));

    const foreignExtSender: chrome.runtime.MessageSender = {
      id: 'evil-ext',
      url: 'chrome-extension://evil-ext/popup.html',
    };
    expect(() => requireKeyCaptureOrigin(foreignExtSender, { allowNonTab: true })).toThrowError(
      expect.objectContaining({ status: 403, code: 'forbidden_sender' }),
    );

    const untrustedNonTabSender: chrome.runtime.MessageSender = {
      url: 'https://evil.example/worker.js',
    };
    expect(() =>
      requireKeyCaptureOrigin(untrustedNonTabSender, { allowNonTab: true }),
    ).toThrowError(expect.objectContaining({ status: 403, code: 'forbidden_sender' }));

    const trustedPopupSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: `${EXT_ORIGIN}/popup.html`,
    };
    expect(() => requireKeyCaptureOrigin(trustedPopupSender, { allowNonTab: true })).not.toThrow();
    expect(() => requireKeyCaptureOrigin(trustedPopupSender, { allowNonTab: false })).toThrowError(
      expect.objectContaining({ status: 403, code: 'origin_not_allowed' }),
    );
  });

  it('times out stalled fetch calls into ExtensionApiError(408, request_timeout) and scrubs echoed secretValue on captureGatewayCredential errors', async () => {
    const config: ClavisConfig = {
      apiBaseUrl: 'https://clavis.example',
      token: makeSyntheticToken(crypto.randomUUID()),
      ownerEmail: 'owner@example.com',
      label: 'Chrome Hardening',
      pairedAt: '2026-12-01T00:00:00.000Z',
    };

    vi.useFakeTimers();
    let fetchAborted = false;
    globalThis.fetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          fetchAborted = true;
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    }) as unknown as typeof fetch;

    const pending = extensionApi.listGatewayAgents(config);
    const assertion = expect(pending).rejects.toMatchObject({
      status: 408,
      code: 'request_timeout',
    });
    await vi.advanceTimersByTimeAsync(DEFAULT_EXTENSION_REQUEST_TIMEOUT_MS + 50);
    await assertion;
    expect(fetchAborted).toBe(true);

    vi.useRealTimers();
    const syntheticCapturedSecret = ['sk', 'synth', crypto.randomUUID().replace(/-/g, '')].join(
      '_',
    );
    globalThis.fetch = vi.fn(async () =>
      Response.json(
        {
          error: {
            code: 'validation_failed',
            message: `Rejected credential ${syntheticCapturedSecret} for token ${config.token}`,
          },
        },
        { status: 422 },
      ),
    ) as unknown as typeof fetch;

    let caught: unknown;
    try {
      await extensionApi.captureGatewayCredential(config, {
        service: 'openai',
        label: 'Test Key',
        ownerMode: 'human',
        allowedDomains: ['api.openai.com'],
        secretValue: syntheticCapturedSecret,
      });
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(ExtensionApiError);
    const apiErr = caught as ExtensionApiError;
    expect(apiErr.status).toBe(422);
    expect(apiErr.code).toBe('validation_failed');
    expect(apiErr.message).not.toContain(syntheticCapturedSecret);
    expect(apiErr.message).not.toContain(config.token);
  });

  it('prevents reconcile-only PATCH in findCredential from repopulating cache after lockVault or advancing contiguous delta cursor', async () => {
    const config: ClavisConfig = {
      apiBaseUrl: 'https://clavis.example',
      token: makeSyntheticToken(crypto.randomUUID()),
      ownerEmail: 'owner@example.com',
      label: 'Chrome Hardening',
      pairedAt: '2026-12-01T00:00:00.000Z',
    };
    const accountId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const masterPass = ['master', 'pass', crypto.randomUUID()].join('-');
    const mobilePass = ['mobile', 'pass', crypto.randomUUID()].join('-');
    const oldCred = ['old', 'cred', crypto.randomUUID()].join('-');
    const newCred = ['new', 'cred', crypto.randomUUID()].join('-');

    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(masterPass, kdf);
    const check = await createVaultCheck(key);
    const bwMat = await createBwInitialKeyMaterial('owner@example.com', mobilePass, {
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
      password: oldCred,
      url: 'https://app.example',
    };
    const mobilePlain: VaultItemPlaintext = {
      ...oldPlain,
      password: newCred,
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

    let resolvePatch!: () => void;
    let patchRevisionToReturn = 7;

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(typeof input === 'string' ? input : input.toString());
      if (url.pathname === `${API_PREFIX}/vault/key`) {
        return Response.json({
          accountId,
          kdf,
          check,
          createdAt: '2026-12-01T00:00:00.000Z',
          bridgeKey,
        });
      }
      if (url.pathname === `${API_PREFIX}/vault/delta`) {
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
      if (url.pathname === `${API_PREFIX}/vault/${itemId}` && init?.method === 'PATCH') {
        const parsed = JSON.parse(String(init.body)) as { blob: VaultItemDTO['blob'] };
        return new Promise<Response>((resolve) => {
          resolvePatch = () =>
            resolve(
              Response.json({
                item: {
                  id: itemId,
                  identityId,
                  kind: 'password',
                  blob: parsed.blob,
                  revision: patchRevisionToReturn,
                  bwSynced: true,
                  createdAt: '2026-12-01T00:00:00.000Z',
                  updatedAt: '2026-12-01T00:02:05.000Z',
                } satisfies VaultItemDTO,
                count: 1,
              }),
            );
        });
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    await unlockVault(config, masterPass);
    const found = await findCredential(config, identityId, 'https://app.example');
    expect(found).toEqual({ username: 'alice@example.com', password: newCred });

    resolvePatch();
    await new Promise((r) => setTimeout(r, 20));

    const cacheAfterReconcile = await getVaultCache(identityId);
    expect(cacheAfterReconcile?.revision).toBe(3);
    expect(cacheAfterReconcile?.items[0]?.nativeStale).toBeUndefined();
    expect(cacheAfterReconcile?.items[0]?.revision).toBe(7);

    await lockVault();
    expect(await getVaultCache(identityId)).toBeNull();

    patchRevisionToReturn = 9;
    await unlockVault(config, masterPass);
    const foundAgain = await findCredential(config, identityId, 'https://app.example');
    expect(foundAgain).toEqual({ username: 'alice@example.com', password: newCred });

    await lockVault();
    resolvePatch();
    await new Promise((r) => setTimeout(r, 20));

    expect(await getVaultCache(identityId)).toBeNull();
  });
});
