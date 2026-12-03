import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  API_PREFIX,
  createVaultCheck,
  createVaultKdf,
  deriveVaultKey,
  type IdentityDTO,
  type MailSummaryDTO,
  type RealtimeEvent,
} from '@clavis/shared';
import { ExtensionApiError } from '../src/lib/api';
import {
  getConfig,
  getLatestMail,
  setConfig,
  type ClavisConfig,
} from '../src/lib/storage';
import {
  handleMessage,
  handleTabRemoved,
  handleTabUpdated,
  isTrustedExtensionUiSender,
  onMailReceived,
  resetBackgroundStateForTest,
  shouldDeliverMailToTabUrl,
} from '../src/background';

interface MockChromeEnv {
  setBadgeText: ReturnType<typeof vi.fn>;
  setBadgeBackgroundColor: ReturnType<typeof vi.fn>;
  tabsQuery: ReturnType<typeof vi.fn>;
  tabsSendMessage: ReturnType<typeof vi.fn>;
  tabsList: Array<{ id: number; url?: string }>;
  localStore: Map<string, unknown>;
  sessionStore: Map<string, unknown>;
}

const EXT_ID = 'clavis-test-extension-id';
const EXT_ORIGIN = `chrome-extension://${EXT_ID}`;

const TEST_CONFIG: ClavisConfig = {
  apiBaseUrl: 'https://clavis.example',
  token: 'ext-live-secret-token',
  ownerEmail: 'owner@example.com',
  label: 'Chrome on Linux',
  pairedAt: '2026-12-01T00:00:00.000Z',
};

const GITHUB_IDENTITY: IdentityDTO = {
  id: 'id-github',
  label: 'GitHub',
  site: 'github.com',
  origin: 'https://github.com',
  registrableDomain: 'github.com',
  alias: 'gh.abc123@clavis.test',
  status: 'active',
  createdAt: '2026-12-01T00:00:00.000Z',
  updatedAt: '2026-12-01T00:00:00.000Z',
  messageCount: 1,
  lastReceivedAt: null,
  vaultItemCount: 0,
};

function makeMailEvent(identityId = GITHUB_IDENTITY.id): Extract<RealtimeEvent, { type: 'mail.received' }> {
  const message: MailSummaryDTO = {
    id: 'mail-1',
    identityId,
    from: { address: 'noreply@github.com', name: 'GitHub' },
    to: GITHUB_IDENTITY.alias,
    subject: 'Your verification code',
    receivedAt: '2026-12-03T12:00:00.000Z',
    trust: 'verified',
    senderAlignment: 'aligned',
    auth: {
      present: true,
      trusted: true,
      authservId: 'mx.cloudflare.net',
      spf: 'pass',
      spfDomain: 'github.com',
      dkim: 'pass',
      dkimDomain: 'github.com',
      dmarc: 'pass',
      dmarcDomain: 'github.com',
      untrustedHeaderCount: 0,
      raw: null,
    },
    otp: { code: '849201', confidence: 98 },
    linkCount: 1,
    links: [
      {
        url: 'https://github.com/sessions/magic?token=secret-magic-link',
        host: 'github.com',
        anchorText: 'Sign in',
        confidence: 95,
        source: 'html',
        requiresUserAction: true,
      },
    ],
    snippet: 'Your code is 849201',
    readAt: null,
    archivedAt: null,
    hasHtml: true,
    attachmentCount: 0,
  };
  return {
    type: 'mail.received',
    identityId,
    identityAlias: GITHUB_IDENTITY.alias,
    message,
  };
}

function installChromeMock(): MockChromeEnv {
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

  const setBadgeText = vi.fn(async () => undefined);
  const setBadgeBackgroundColor = vi.fn(async () => undefined);
  const tabsQuery = vi.fn(async () => tabsList);
  const tabsSendMessage = vi.fn(async () => undefined);

  (globalThis as unknown as { chrome: unknown }).chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (path: string) => `${EXT_ORIGIN}/${path.replace(/^\//, '')}`,
      onMessage: { addListener: vi.fn() },
      onInstalled: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
    },
    action: {
      setBadgeText,
      setBadgeBackgroundColor,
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

  return {
    setBadgeText,
    setBadgeBackgroundColor,
    tabsQuery,
    tabsSendMessage,
    tabsList,
    localStore,
    sessionStore,
  };
}

describe('extension background security and UX hardening (P0-4)', () => {
  let mock: MockChromeEnv;

  beforeEach(() => {
    mock = installChromeMock();
    resetBackgroundStateForTest();
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
    resetBackgroundStateForTest();
  });

  it('clears toolbar badge on GET_STATUS only when !sender.tab (content scripts preserve badges)', async () => {
    const contentSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: 'https://github.com/login',
      tab: { id: 10, url: 'https://github.com/login' } as chrome.tabs.Tab,
    };
    await handleMessage({ type: 'GET_STATUS' }, contentSender);
    expect(mock.setBadgeText).not.toHaveBeenCalled();

    const popupSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: `${EXT_ORIGIN}/popup.html`,
    };
    await handleMessage({ type: 'GET_STATUS' }, popupSender);
    expect(mock.setBadgeText).toHaveBeenCalledTimes(1);
    expect(mock.setBadgeText).toHaveBeenCalledWith({ text: '' });
  });

  it('rejects content-script senders on all popup/options-only actions while allowing popup and own options page', async () => {
    await setConfig(TEST_CONFIG);

    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('vault-passphrase-123', kdf);
    const check = await createVaultCheck(key);

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === `${API_PREFIX}/auth/pair`) {
          return Response.json({
            token: 'new-token',
            expiresAt: '2027-01-01T00:00:00.000Z',
            apiBaseUrl: TEST_CONFIG.apiBaseUrl,
            ownerEmail: TEST_CONFIG.ownerEmail,
          });
        }
        if (url.pathname === `${API_PREFIX}/vault/key`) {
          return Response.json({
            accountId: 'acc-1',
            kdf,
            check,
            createdAt: '2026-12-01T00:00:00.000Z',
            bridgeKey: null,
          });
        }
        if (url.pathname === `${API_PREFIX}/gateway/approvals`) {
          return Response.json({ items: [] });
        }
        if (url.pathname === `${API_PREFIX}/auth/logout`) {
          return Response.json({ ok: true });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    const untrustedSenders: chrome.runtime.MessageSender[] = [
      {
        id: EXT_ID,
        url: 'https://evil.example/login',
        tab: { id: 1, url: 'https://evil.example/login' } as chrome.tabs.Tab,
      },
      {
        tab: { id: 2 } as chrome.tabs.Tab,
      },
      {
        id: 'other-extension-id',
        url: 'chrome-extension://other-extension-id/options.html',
        tab: { id: 3, url: 'chrome-extension://other-extension-id/options.html' } as chrome.tabs.Tab,
      },
    ];

    const privilegedRequests = [
      { type: 'PAIR', apiBaseUrl: TEST_CONFIG.apiBaseUrl, code: 'ABCD1234', label: 'Bad' },
      { type: 'UNPAIR' },
      { type: 'UNLOCK', passphrase: 'vault-passphrase-123' },
      { type: 'LOCK' },
      { type: 'SET_COPILOT_MODE', enabled: true },
      { type: 'SET_LOCALE', locale: 'ja' },
      { type: 'GATEWAY_LIST_APPROVALS' },
    ] as const;

    for (const sender of untrustedSenders) {
      expect(isTrustedExtensionUiSender(sender)).toBe(false);
      for (const req of privilegedRequests) {
        await expect(handleMessage(req, sender)).rejects.toMatchObject({
          status: 403,
          code: 'forbidden_sender',
        });
      }
    }

    // Config must remain intact after rejected UNPAIR attempts
    expect(await getConfig()).toEqual(TEST_CONFIG);

    // Popup sender (!sender.tab) is allowed
    const popupSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: `${EXT_ORIGIN}/popup.html`,
    };
    expect(isTrustedExtensionUiSender(popupSender)).toBe(true);
    await expect(handleMessage({ type: 'SET_COPILOT_MODE', enabled: true }, popupSender)).resolves.toMatchObject({
      copilotMode: true,
    });
    await expect(handleMessage({ type: 'SET_LOCALE', locale: 'ja' }, popupSender)).resolves.toMatchObject({
      localePreference: 'ja',
    });
    await expect(handleMessage({ type: 'GATEWAY_LIST_APPROVALS' }, popupSender)).resolves.toEqual({
      items: [],
    });
    await expect(handleMessage({ type: 'UNLOCK', passphrase: 'vault-passphrase-123' }, popupSender)).resolves.toEqual({
      unlocked: true,
    });
    await expect(handleMessage({ type: 'LOCK' }, popupSender)).resolves.toEqual({
      unlocked: false,
    });

    // Own options page hosted in a browser tab (Chrome options_page / Firefox open_in_tab) is also allowed
    const optionsTabSender: chrome.runtime.MessageSender = {
      id: EXT_ID,
      url: `${EXT_ORIGIN}/options.html`,
      tab: { id: 99, url: `${EXT_ORIGIN}/options.html` } as chrome.tabs.Tab,
    };
    expect(isTrustedExtensionUiSender(optionsTabSender)).toBe(true);
    await expect(handleMessage({ type: 'SET_COPILOT_MODE', enabled: false }, optionsTabSender)).resolves.toMatchObject({
      copilotMode: false,
    });

    // Foreign extension origin with same /options.html path MUST fail even if sender.id is absent
    expect(
      isTrustedExtensionUiSender({
        url: 'chrome-extension://foreign-ext/options.html',
        tab: { id: 100 } as chrome.tabs.Tab,
      }),
    ).toBe(false);
  });

  it('revokes server token via POST /api/v1/auth/logout before clearing local config on UNPAIR', async () => {
    await setConfig(TEST_CONFIG);
    const events: string[] = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(typeof input === 'string' ? input : input.toString());
      events.push(`fetch:${init?.method}:${url.pathname}`);
      expect(await getConfig()).toEqual(TEST_CONFIG);
      const authHeader = new Headers(init?.headers).get('authorization');
      expect(authHeader).toBe(`Bearer ${TEST_CONFIG.token}`);
      return Response.json({ ok: true });
    });
    vi.stubGlobal('fetch', fetchMock);

    const popupSender: chrome.runtime.MessageSender = { id: EXT_ID, url: `${EXT_ORIGIN}/popup.html` };
    const result = await handleMessage({ type: 'UNPAIR' }, popupSender);
    expect(result).toEqual({ ok: true });
    expect(events).toEqual([`fetch:POST:${API_PREFIX}/auth/logout`]);
    expect(await getConfig()).toBeNull();
  });

  it('still completes local UNPAIR cleanly when offline or logout times out', async () => {
    // 1. Offline network error
    await setConfig(TEST_CONFIG);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      }),
    );

    const popupSender: chrome.runtime.MessageSender = { id: EXT_ID, url: `${EXT_ORIGIN}/popup.html` };
    await expect(handleMessage({ type: 'UNPAIR' }, popupSender)).resolves.toEqual({ ok: true });
    expect(await getConfig()).toBeNull();

    // 2. Hanging server request aborted by short timeout
    vi.useFakeTimers();
    await setConfig(TEST_CONFIG);
    let aborted = false;
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            aborted = true;
            reject(new DOMException('Aborted', 'AbortError'));
          });
        });
      }),
    );

    const pendingUnpair = handleMessage({ type: 'UNPAIR' }, popupSender);
    await vi.advanceTimersByTimeAsync(3100);
    await expect(pendingUnpair).resolves.toEqual({ ok: true });
    expect(aborted).toBe(true);
    expect(await getConfig()).toBeNull();
  });

  it('scopes CLAVIS_MAIL delivery strictly to tabs matching the alias origin or registrable domain', async () => {
    await setConfig(TEST_CONFIG);
    const mailEvent = makeMailEvent();

    // Prime identity target via LOOKUP (also covers CONTINUE caching path)
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === `${API_PREFIX}/identities/lookup`) {
          return Response.json({ match: 'exact', identity: GITHUB_IDENTITY });
        }
        return new Response('not found', { status: 404 });
      }),
    );

    await handleMessage(
      { type: 'LOOKUP', origin: 'https://github.com' },
      {
        id: EXT_ID,
        url: 'https://github.com/login',
        tab: { id: 1, url: 'https://github.com/login' } as chrome.tabs.Tab,
      },
    );

    mock.tabsList.push(
      { id: 1, url: 'https://github.com/login' }, // exact origin -> DELIVER
      { id: 2, url: 'https://auth.github.com/two-factor' }, // sibling subdomain -> DELIVER
      { id: 3, url: 'https://evil.example/steal-otp' }, // unrelated site -> SKIP
      { id: 4, url: 'https://mygithub.com/login' }, // lookalike domain -> SKIP
      { id: 5, url: 'http://github.com/login' }, // HTTP downgrade -> SKIP
      { id: 6, url: 'chrome://settings' }, // browser page -> SKIP
      { id: 7 }, // unknown tab URL -> SKIP
    );

    await onMailReceived(mailEvent);

    const deliveredTabIds = mock.tabsSendMessage.mock.calls.map((call) => call[0]);
    expect(deliveredTabIds).toEqual([1, 2]);
    expect(mock.setBadgeText).toHaveBeenCalledWith({ text: '•' });
    expect(await getLatestMail(GITHUB_IDENTITY.id)).toEqual(mailEvent.message);
  });

  it('scopes CLAVIS_MAIL via observed sender URLs when tabs.query omits tab.url, and fetches uncached identities on demand', async () => {
    await setConfig(TEST_CONFIG);
    const mailEvent = makeMailEvent();

    const getIdentityCalls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(typeof input === 'string' ? input : input.toString());
        if (url.pathname === `${API_PREFIX}/identities/${GITHUB_IDENTITY.id}`) {
          getIdentityCalls.push(url.pathname);
          return Response.json(GITHUB_IDENTITY);
        }
        return new Response('not found', { status: 404 });
      }),
    );

    // Content scripts report their browser-authenticated sender.url during GET_STATUS
    await handleMessage(
      { type: 'GET_STATUS' },
      { id: EXT_ID, url: 'https://github.com/session', tab: { id: 11 } as chrome.tabs.Tab },
    );
    await handleMessage(
      { type: 'GET_STATUS' },
      { id: EXT_ID, url: 'https://unrelated.example/', tab: { id: 12 } as chrome.tabs.Tab },
    );

    // Simulate Chrome without "tabs" permission: tabs.query returns ids without url
    mock.tabsList.push({ id: 11 }, { id: 12 }, { id: 13 });

    await onMailReceived(mailEvent);

    expect(getIdentityCalls).toEqual([`${API_PREFIX}/identities/${GITHUB_IDENTITY.id}`]);
    expect(mock.tabsSendMessage.mock.calls.map((call) => call[0])).toEqual([11]);

    // Once tab 11 starts navigating away (or closes), stale observed URL is evicted immediately
    mock.tabsSendMessage.mockClear();
    handleTabUpdated(11, { status: 'loading' });
    await onMailReceived(mailEvent);
    expect(mock.tabsSendMessage).not.toHaveBeenCalled();

    // Updating tab 12 URL to sibling subdomain enables delivery; removing tab 12 revokes it
    handleTabUpdated(12, { url: 'https://auth.github.com/otp' });
    await onMailReceived(mailEvent);
    expect(mock.tabsSendMessage.mock.calls.map((call) => call[0])).toEqual([12]);

    mock.tabsSendMessage.mockClear();
    handleTabRemoved(12);
    await onMailReceived(mailEvent);
    expect(mock.tabsSendMessage).not.toHaveBeenCalled();
  });

  it('fails closed (delivers CLAVIS_MAIL to zero tabs) when identity target cannot be resolved', async () => {
    await setConfig(TEST_CONFIG);
    const mailEvent = makeMailEvent('unknown-identity');

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('offline', { status: 503 })),
    );

    mock.tabsList.push(
      { id: 1, url: 'https://github.com/login' },
      { id: 2, url: 'https://evil.example/' },
    );

    await onMailReceived(mailEvent);

    expect(mock.tabsSendMessage).not.toHaveBeenCalled();
    expect(mock.setBadgeText).toHaveBeenCalledWith({ text: '•' });
    expect(await getLatestMail('unknown-identity')).toEqual(mailEvent.message);
  });

  it('validates shouldDeliverMailToTabUrl edge cases cleanly', () => {
    const target = {
      origin: 'https://github.com',
      registrableDomain: 'github.com',
      site: 'github.com',
    };
    expect(shouldDeliverMailToTabUrl('https://github.com/login', target)).toBe(true);
    expect(shouldDeliverMailToTabUrl('https://gist.github.com/abc', target)).toBe(true);
    expect(shouldDeliverMailToTabUrl('http://github.com/login', target)).toBe(false);
    expect(shouldDeliverMailToTabUrl('https://github.com:8443/login', target)).toBe(false);
    expect(shouldDeliverMailToTabUrl('https://evil-github.com/', target)).toBe(false);
    expect(shouldDeliverMailToTabUrl(undefined, target)).toBe(false);
    expect(shouldDeliverMailToTabUrl('https://github.com', null)).toBe(false);
    expect(new ExtensionApiError(403, 'forbidden_sender', 'denied').code).toBe('forbidden_sender');
  });
});
