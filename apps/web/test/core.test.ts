import { afterEach, describe, expect, it, vi } from 'vitest';
import { resolveSafeNextPath } from '@clavis/shared';
import { ApiError, query, requestJson } from '../src/lib/api';
import { gatewayApi } from '../src/lib/gateway-api';
import { parseRouteUrl, resolveLegacyRouteRedirect } from '../src/lib/router';
import { resolveThemeMode } from '../src/lib/theme';
import { registerBiometricPasskey } from '../src/lib/webauthn';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('web canonical transport (requestJson & gatewayApi)', () => {
  it('always sends credentials same-origin and cache no-store, and parses JSON', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const data = await requestJson<{ ok: boolean }>('/health', {
      method: 'POST',
      json: { ping: 1 },
    });

    expect(data).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/api/v1/health');
    expect(init.credentials).toBe('same-origin');
    expect(init.cache).toBe('no-store');
    expect(init.body).toBe(JSON.stringify({ ping: 1 }));
    expect(new Headers(init.headers).get('content-type')).toBe('application/json');
  });

  it('dispatches clavis:unauthorized on 401 across both api and gatewayApi (B4 regression)', async () => {
    const windowTarget = new EventTarget();
    const unauthorizedEvents: Event[] = [];
    windowTarget.addEventListener('clavis:unauthorized', (e) => unauthorizedEvents.push(e));
    vi.stubGlobal('window', windowTarget);

    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'unauthorized',
            message: 'Session expired',
            details: { reason: 'expired' },
          },
        }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    await expect(gatewayApi.summary()).rejects.toMatchObject({
      name: 'ApiError',
      status: 401,
      code: 'unauthorized',
      message: 'Session expired',
      details: { reason: 'expired' },
    });
    expect(unauthorizedEvents).toHaveLength(1);

    // Secondary credential 401 (e.g., Bitwarden passphrase rotation check) must NOT clear web session
    const secondaryFetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: { code: 'invalid_credentials', message: 'Current sync passphrase is incorrect' },
        }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', secondaryFetch);
    await expect(requestJson('/bitwarden/rotate', { method: 'POST' })).rejects.toMatchObject({
      status: 401,
      code: 'invalid_credentials',
    });
    expect(unauthorizedEvents).toHaveLength(1);
  });

  it('handles 204 No Content and non-JSON error responses cleanly', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response('Bad Gateway', { status: 502 }));
    vi.stubGlobal('fetch', fetchMock);

    const empty = await requestJson<void>('/items/1', { method: 'DELETE' });
    expect(empty).toBeUndefined();

    await expect(requestJson('/items/1')).rejects.toBeInstanceOf(ApiError);
  });

  it('builds clean query strings ignoring undefined and empty values', () => {
    expect(query({ limit: 50, cursor: undefined, q: '', status: 'active' })).toBe(
      '?limit=50&status=active',
    );
    expect(query({ a: undefined, b: '' })).toBe('');
  });
});

describe('web theme SSOT resolution', () => {
  it('resolves explicit preferences regardless of system preference', () => {
    expect(resolveThemeMode('light', false)).toBe('light');
    expect(resolveThemeMode('light', true)).toBe('light');
    expect(resolveThemeMode('dark', false)).toBe('dark');
    expect(resolveThemeMode('dark', true)).toBe('dark');
  });

  it('resolves system preference to light or dark deterministically', () => {
    expect(resolveThemeMode('system', true)).toBe('light');
    expect(resolveThemeMode('system', false)).toBe('dark');
  });
});

describe('web router URL parsing', () => {
  it('preserves query parameters, strips hashes, and normalizes trailing slashes', () => {
    expect(parseRouteUrl('/mail/?identity=id_123&filter=unread#top')).toEqual({
      path: '/mail',
      search: '?identity=id_123&filter=unread',
      full: '/mail?identity=id_123&filter=unread',
    });
    expect(parseRouteUrl('/')).toEqual({ path: '/', search: '', full: '/' });
    expect(parseRouteUrl('settings?')).toEqual({ path: '/settings', search: '', full: '/settings' });
    expect(parseRouteUrl('/vault/')).toEqual({ path: '/vault', search: '', full: '/vault' });
  });

  it('redirects legacy /identities/:id notification links to /mail?identity=:id', () => {
    expect(resolveLegacyRouteRedirect('/identities/abc-123')).toBe('/mail?identity=abc-123');
    expect(resolveLegacyRouteRedirect('/identities/id%20with%20space')).toBe(
      '/mail?identity=id%20with%20space',
    );
    expect(resolveLegacyRouteRedirect('/mail')).toBeNull();
    expect(resolveLegacyRouteRedirect('/identities/a/extra')).toBeNull();
  });

  it('rejects protocol-relative, backslash, and ASCII control characters in resolveSafeNextPath', () => {
    expect(resolveSafeNextPath('/mail?identity=abc#top')).toBe('/mail?identity=abc#top');
    expect(resolveSafeNextPath('/gateway')).toBe('/gateway');
    expect(resolveSafeNextPath(null)).toBe('/');
    expect(resolveSafeNextPath('')).toBe('/');
    expect(resolveSafeNextPath('https://evil.example')).toBe('/');
    expect(resolveSafeNextPath('//evil.example/path')).toBe('/');
    expect(resolveSafeNextPath('/\\evil.example/path')).toBe('/');
    expect(resolveSafeNextPath('/mail\u0000evil')).toBe('/');
    expect(resolveSafeNextPath('/mail\r\nSet-Cookie: a=1')).toBe('/');
    expect(resolveSafeNextPath('/mail\n/evil')).toBe('/');
    expect(resolveSafeNextPath('/mail\tfoo')).toBe('/');
    expect(resolveSafeNextPath('/mail\u001fbar')).toBe('/');
    expect(resolveSafeNextPath('/mail\u007fbaz')).toBe('/');
  });
});

describe('WebAuthn roaming passkey options & gateway credential API transport', () => {
  it('omits authenticatorAttachment so YubiKey / roaming passkeys work alongside platform biometrics', async () => {
    const createMock = vi.fn(async (_opts?: CredentialCreationOptions) => ({
      rawId: new Uint8Array([1, 2, 3, 4]).buffer,
      response: {
        clientDataJSON: new Uint8Array([5, 6, 7, 8]).buffer,
        getPublicKey: () => new Uint8Array([9, 10, 11, 12]).buffer,
        getPublicKeyAlgorithm: () => -7,
        getTransports: () => ['usb', 'nfc'],
      },
    }));
    vi.stubGlobal('window', {
      PublicKeyCredential: function PublicKeyCredential() {},
      location: { hostname: 'clavis.example.com' },
    });
    vi.stubGlobal('navigator', {
      credentials: {
        create: createMock,
        get: vi.fn(),
      },
    });

    const payload = await registerBiometricPasskey(
      'owner@example.com',
      'server-challenge-123',
      'stable-user-id',
    );

    expect(createMock).toHaveBeenCalledTimes(1);
    const callArg = createMock.mock.calls[0]?.[0];
    expect(callArg?.publicKey?.authenticatorSelection).toEqual({
      residentKey: 'preferred',
      userVerification: 'required',
    });
    expect(callArg?.publicKey?.authenticatorSelection?.authenticatorAttachment).toBeUndefined();
    expect(callArg?.publicKey?.pubKeyCredParams).toEqual([{ type: 'public-key', alg: -7 }]);
    expect(payload.transports).toEqual(['usb', 'nfc']);
  });

  it('sends allowedPaths, deniedPaths, and full authInjection in createCredential and updateCredential', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(JSON.stringify({ id: 'cred-1' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    await gatewayApi.createCredential({
      service: 'Cloudflare R2',
      ownerMode: 'shared',
      label: 'R2 Buckets',
      allowedDomains: ['acct.r2.cloudflarestorage.com'],
      allowedPaths: ['/assets/**'],
      deniedPaths: ['/assets/private/**'],
      authInjection: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAEXAMPLE123',
        awsRegion: 'auto',
        awsService: 's3',
        envVarName: 'R2_SECRET_ACCESS_KEY',
      },
      secretValue: 'super-secret-key',
    });

    await gatewayApi.updateCredential('cred-1', {
      allowedPaths: ['/v1/**'],
      deniedPaths: ['/v1/refunds/**'],
      authInjection: {
        mode: 'hmac-sha256',
        signatureHeader: 'X-Hub-Sig',
        timestampHeader: 'X-Hub-Ts',
        timestampFormat: 'rfc3339',
        encoding: 'base64',
        keyEncoding: 'hex',
      },
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [, createInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(createInit.body))).toMatchObject({
      allowedPaths: ['/assets/**'],
      deniedPaths: ['/assets/private/**'],
      authInjection: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAEXAMPLE123',
        awsRegion: 'auto',
        awsService: 's3',
        envVarName: 'R2_SECRET_ACCESS_KEY',
      },
    });
    const [, updateInit] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(JSON.parse(String(updateInit.body))).toMatchObject({
      allowedPaths: ['/v1/**'],
      deniedPaths: ['/v1/refunds/**'],
      authInjection: {
        mode: 'hmac-sha256',
        signatureHeader: 'X-Hub-Sig',
        timestampHeader: 'X-Hub-Ts',
        timestampFormat: 'rfc3339',
        encoding: 'base64',
        keyEncoding: 'hex',
      },
    });
  });
});
