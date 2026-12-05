import { beforeEach, describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';
import type { CustomDomainSettingsDTO, GatewaySummaryDTO, PairResponseDTO } from '@clavis/shared';
import { checkCustomDomainReachability } from '../src/email/dns';
import {
  resolveEffectiveCustomDomain,
  resolveEffectiveMailDomain,
  resolveRequestAppContext,
} from '../src/lib/domain';
import {
  api,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

beforeEach(async () => {
  await resetState();
});

async function fetchAsHost(
  hostOrigin: string,
  path: string,
  options: {
    method?: string;
    cookie?: string;
    origin?: string | null;
    body?: unknown;
  } = {},
): Promise<Response> {
  const headers = new Headers();
  const origin = options.origin === undefined ? hostOrigin : options.origin;
  if (origin) headers.set('origin', origin);
  if (options.cookie) headers.set('cookie', options.cookie);
  if (options.body !== undefined) headers.set('content-type', 'application/json');
  return SELF.fetch(`${hostOrigin}${path}`, {
    method: options.method ?? (options.body !== undefined ? 'POST' : 'GET'),
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
}

describe('custom domain settings API & origin handling', () => {
  it('requires authenticated web console session (blocks unauthenticated and extension tokens)', async () => {
    const anon = await api('/api/v1/settings/domain');
    expect(anon.status).toBe(401);

    const { cookie } = await seedOwner();
    const pairCodeRes = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    const { code } = await readJson<{ code: string }>(pairCodeRes);
    const pairedRes = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavistestextension',
      body: { code, label: 'Test Ext' },
    });
    const { token } = await readJson<{ token: string }>(pairedRes);

    const extGet = await api('/api/v1/settings/domain', { bearer: token });
    expect(extGet.status).toBe(403);
    const extPut = await api('/api/v1/settings/domain', {
      method: 'PUT',
      bearer: token,
      body: { customDomain: 'clavis.example.com' },
    });
    expect(extPut.status).toBe(403);
  });

  it('saves, canonicalizes, exposes in setup state, audits, and clears custom domains', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    const initial = await api('/api/v1/settings/domain', { cookie });
    expect(initial.status).toBe(200);
    const initialBody = await readJson<CustomDomainSettingsDTO>(initial);
    expect(initialBody.customDomain).toBeNull();
    expect(initialBody.status).toBe('unconfigured');
    expect(initialBody.mailDomain).toBe('example.com');
    expect(initialBody.mailDomainMxOk).toBe(true);
    expect(initialBody.deployCommand).toBe('pnpm run deploy -- --mail-domain example.com');

    // Reject malformed inputs
    for (const bad of [
      'https://clavis.example.com',
      'clavis.example.com:8443',
      '*.example.com',
      '127.0.0.1',
      'clavis.demo.workers.dev',
      'clavis.example.com/setup',
    ]) {
      const res = await api('/api/v1/settings/domain', {
        method: 'PUT',
        cookie,
        body: { customDomain: bad },
      });
      expect(res.status, `expected 400 for ${bad}`).toBe(400);
      const err = await readJson<{ error: { code: string } }>(res);
      expect(err.error.code).toBe('invalid_custom_domain');
    }

    // Save canonicalized custom domain
    const savedRes = await api('/api/v1/settings/domain', {
      method: 'PUT',
      cookie,
      body: { customDomain: '  Clavis.Example.COM. ' },
    });
    expect(savedRes.status).toBe(200);
    const saved = await readJson<CustomDomainSettingsDTO>(savedRes);
    expect(saved.customDomain).toBe('clavis.example.com');
    expect(saved.customOrigin).toBe('https://clavis.example.com');
    expect(saved.source).toBe('settings');
    expect(saved.activeOnCurrentHost).toBe(false);
    expect(saved.status).toBe('pending');
    expect(saved.deployCommand).toBe(
      'pnpm run deploy -- --domain clavis.example.com --mail-domain example.com',
    );

    // Reflected in /setup/status
    const setupStatus = await readJson<{ setup: { customDomain?: string | null } }>(
      await api('/api/v1/setup/status'),
    );
    expect(setupStatus.setup.customDomain).toBe('clavis.example.com');

    // Clear via DELETE
    const clearedRes = await api('/api/v1/settings/domain', { method: 'DELETE', cookie });
    expect(clearedRes.status).toBe(200);
    const cleared = await readJson<CustomDomainSettingsDTO>(clearedRes);
    expect(cleared.customDomain).toBeNull();
    expect(cleared.status).toBe('unconfigured');

    // Verify audit entries recorded
    const audit = await readJson<{ items: Array<{ event: string }> }>(
      await api('/api/v1/audit?limit=10', { cookie }),
    );
    const events = audit.items.map((item) => item.event);
    expect(events).toContain('settings.custom_domain_updated');
    expect(events).toContain('settings.custom_domain_cleared');
  });

  it('recognizes the bound custom domain when accessed through it while keeping workers.dev usable', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    await api('/api/v1/settings/domain', {
      method: 'PUT',
      cookie,
      body: { customDomain: 'clavis.example.com' },
    });

    // Accessed via custom domain -> active
    const onCustom = await fetchAsHost('https://clavis.example.com', '/api/v1/settings/domain', {
      cookie,
    });
    expect(onCustom.status).toBe(200);
    const customDto = await readJson<CustomDomainSettingsDTO>(onCustom);
    expect(customDto.activeOnCurrentHost).toBe(true);
    expect(customDto.status).toBe('active');
    expect(customDto.onWorkersDev).toBe(false);
    expect(customDto.currentOrigin).toBe('https://clavis.example.com');

    // Accessed via workers.dev -> still works (no lockout), reports pending
    const onWorkersDev = await fetchAsHost(
      'https://clavis.demo.workers.dev',
      '/api/v1/settings/domain',
      { cookie },
    );
    expect(onWorkersDev.status).toBe(200);
    const workersDto = await readJson<CustomDomainSettingsDTO>(onWorkersDev);
    expect(workersDto.activeOnCurrentHost).toBe(false);
    expect(workersDto.status).toBe('pending');
    expect(workersDto.onWorkersDev).toBe(true);
    expect(workersDto.currentOrigin).toBe('https://clavis.demo.workers.dev');

    // Gateway MCP URL, WebAuthn challenge RP ID, pairing apiBaseUrl, and OIDC issuer follow the bound host
    const summaryOnCustom = await readJson<GatewaySummaryDTO>(
      await fetchAsHost('https://clavis.example.com', '/api/v1/gateway/summary', { cookie }),
    );
    expect(summaryOnCustom.mcpUrl).toBe('https://clavis.example.com/mcp');

    const challengeOnCustom = await readJson<{ rpId: string; origin: string }>(
      await fetchAsHost('https://clavis.example.com', '/api/v1/gateway/webauthn/challenges', {
        method: 'POST',
        cookie,
        body: { purpose: 'register' },
      }),
    );
    expect(challengeOnCustom.rpId).toBe('clavis.example.com');
    expect(challengeOnCustom.origin).toBe('https://clavis.example.com');

    const challengeOnWorkers = await readJson<{ rpId: string; origin: string }>(
      await fetchAsHost('https://clavis.demo.workers.dev', '/api/v1/gateway/webauthn/challenges', {
        method: 'POST',
        cookie,
        body: { purpose: 'register' },
      }),
    );
    expect(challengeOnWorkers.rpId).toBe('clavis.demo.workers.dev');
    expect(challengeOnWorkers.origin).toBe('https://clavis.demo.workers.dev');

    const pairTokenRes = await fetchAsHost('https://clavis.example.com', '/api/v1/auth/pairing-token', {
      method: 'POST',
      cookie,
    });
    const { code } = await readJson<{ code: string }>(pairTokenRes);
    const paired = await readJson<PairResponseDTO>(
      await fetchAsHost('https://clavis.example.com', '/api/v1/auth/pair', {
        method: 'POST',
        origin: 'chrome-extension://clavistestextension',
        body: { code, label: 'Custom Domain Ext' },
      }),
    );
    expect(paired.apiBaseUrl).toBe('https://clavis.example.com');

    // Foreign cross-origin state-changing request is still rejected on custom domain
    const crossOrigin = await fetchAsHost('https://clavis.example.com', '/api/v1/settings/domain', {
      method: 'PUT',
      cookie,
      origin: 'https://evil.example',
      body: { customDomain: 'hijack.example.com' },
    });
    expect(crossOrigin.status).toBe(403);
  });
});

describe('deploy-time domain precedence helpers', () => {
  it('resolves env APP_DOMAIN / CUSTOM_DOMAIN, settings override, and explicit clear', () => {
    expect(
      resolveEffectiveCustomDomain(
        { APP_DOMAIN: 'Clavis.Example.com' },
        { customDomain: null, customDomainClearedEnv: null },
      ),
    ).toEqual({
      customDomain: 'clavis.example.com',
      source: 'env',
      envDomain: 'clavis.example.com',
    });

    expect(
      resolveEffectiveCustomDomain(
        { CUSTOM_DOMAIN: 'fallback.example.com' },
        { customDomain: 'override.example.com', customDomainClearedEnv: null },
      ),
    ).toEqual({
      customDomain: 'override.example.com',
      source: 'settings',
      envDomain: 'fallback.example.com',
    });

    // Clearing suppresses the cleared env domain
    expect(
      resolveEffectiveCustomDomain(
        { APP_DOMAIN: 'old.example.com' },
        { customDomain: null, customDomainClearedEnv: 'old.example.com' },
      ),
    ).toEqual({
      customDomain: null,
      source: null,
      envDomain: 'old.example.com',
    });

    // Redeploying with a new APP_DOMAIN takes effect cleanly
    expect(
      resolveEffectiveCustomDomain(
        { APP_DOMAIN: 'new.example.com' },
        { customDomain: null, customDomainClearedEnv: 'old.example.com' },
      ),
    ).toEqual({
      customDomain: 'new.example.com',
      source: 'env',
      envDomain: 'new.example.com',
    });

    // Effective mail domain falls back to MAIL_DOMAIN when AccountDO has none yet
    expect(resolveEffectiveMailDomain({ MAIL_DOMAIN: 'Example.com' }, null)).toBe('example.com');
    expect(resolveEffectiveMailDomain({ MAIL_DOMAIN: 'Example.com' }, 'custom.org')).toBe('custom.org');

    const ctx = resolveRequestAppContext('https://clavis.example.com/settings', 'clavis.example.com');
    expect(ctx.activeOnCurrentHost).toBe(true);
    expect(ctx.expectedOrigin).toBe('https://clavis.example.com');
    expect(ctx.expectedRpId).toBe('clavis.example.com');
    expect(ctx.onWorkersDev).toBe(false);
  });
});

describe('SSRF-safe custom domain reachability verification', () => {
  it('blocks DNS records pointing to private/loopback/link-local IPs before any HTTP fetch', async () => {
    const calledUrls: string[] = [];
    const fakeFetch = (async (url: string | URL) => {
      const str = String(url);
      calledUrls.push(str);
      if (str.includes('type=A')) {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '169.254.169.254' }] }),
        );
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [] }));
    }) as unknown as typeof fetch;

    const result = await checkCustomDomainReachability('metadata.example.com', {
      currentHost: 'clavis.demo.workers.dev',
      fetchImpl: fakeFetch,
    });
    expect(result.checked).toBe(true);
    expect(result.resolves).toBe(false);
    expect(result.httpsReachable).toBe(false);
    expect(result.error).toContain('private or reserved IP');
    // Must NEVER probe https://metadata.example.com/healthz!
    expect(calledUrls.every((u) => u.startsWith('https://cloudflare-dns.com/'))).toBe(true);
  });

  it('verifies DNS + Clavis /healthz when accessed from another host and rejects redirects', async () => {
    const okFetch = (async (url: string | URL) => {
      const str = String(url);
      if (str.includes('cloudflare-dns.com') && str.includes('type=A')) {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '104.21.12.34' }] }),
        );
      }
      if (str.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [] }));
      }
      expect(str).toBe('https://clavis.example.com/healthz');
      return new Response(JSON.stringify({ ok: true, version: '0.1.2' }), { status: 200 });
    }) as unknown as typeof fetch;

    const okResult = await checkCustomDomainReachability('clavis.example.com', {
      currentHost: 'clavis.demo.workers.dev',
      fetchImpl: okFetch,
    });
    expect(okResult.checked).toBe(true);
    expect(okResult.resolves).toBe(true);
    expect(okResult.records).toEqual(['104.21.12.34']);
    expect(okResult.httpsReachable).toBe(true);
    expect(okResult.clavisDetected).toBe(true);
    expect(okResult.error).toBeNull();

    // Redirect on /healthz must not be followed
    const redirectFetch = (async (url: string | URL) => {
      const str = String(url);
      if (str.includes('cloudflare-dns.com') && str.includes('type=A')) {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '104.21.12.34' }] }),
        );
      }
      if (str.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [] }));
      }
      return new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/secret' } });
    }) as unknown as typeof fetch;

    const redirectResult = await checkCustomDomainReachability('clavis.example.com', {
      currentHost: 'clavis.demo.workers.dev',
      fetchImpl: redirectFetch,
    });
    expect(redirectResult.httpsReachable).toBe(false);
    expect(redirectResult.error).toContain('redirect');
  });

  it('skips self-loopback HTTP probe when already serving on the target custom domain', async () => {
    const calledUrls: string[] = [];
    const fakeFetch = (async (url: string | URL) => {
      const str = String(url);
      calledUrls.push(str);
      if (str.includes('type=A')) {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '172.67.15.20' }] }),
        );
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [] }));
    }) as unknown as typeof fetch;

    const result = await checkCustomDomainReachability('clavis.example.com', {
      currentHost: 'clavis.example.com',
      fetchImpl: fakeFetch,
    });
    expect(result.resolves).toBe(true);
    expect(result.httpsReachable).toBe(true);
    expect(result.clavisDetected).toBe(true);
    expect(result.error).toBeNull();
    expect(calledUrls.every((u) => u.startsWith('https://cloudflare-dns.com/'))).toBe(true);
  });

  it('returns 404 for removed /api/v1/cloudflare/discover and /api/v1/cloudflare/connect routes', async () => {
    const anonDiscover = await api('/api/v1/cloudflare/discover', {
      method: 'POST',
      body: { cfToken: 'dummy-token' },
    });
    expect(anonDiscover.status).toBe(404);

    const anonConnect = await api('/api/v1/cloudflare/connect', {
      method: 'POST',
      body: {
        cfToken: 'dummy-token',
        accountId: 'acc_1',
        zoneId: 'zone_1',
        zoneName: 'example.com',
        workerName: 'clavis',
      },
    });
    expect(anonConnect.status).toBe(404);

    const { cookie } = await seedOwner();
    const ownerDiscover = await api('/api/v1/cloudflare/discover', {
      method: 'POST',
      cookie,
      body: { cfToken: 'dummy-token' },
    });
    expect(ownerDiscover.status).toBe(404);

    const ownerConnect = await api('/api/v1/cloudflare/connect', {
      method: 'POST',
      cookie,
      body: {
        cfToken: 'dummy-token',
        accountId: 'acc_1',
        zoneId: 'zone_1',
        zoneName: 'example.com',
        workerName: 'clavis',
      },
    });
    expect(ownerConnect.status).toBe(404);
  });
});
