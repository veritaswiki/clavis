import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExtensionApiError, extensionApi, pairExtension } from '../src/lib/api';
import { isTrustedExtensionUiSender } from '../src/lib/sender-trust';
import type { ClavisConfig } from '../src/lib/storage';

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
