import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  CloudflareConnectResponseDTO,
  CloudflareDiscoverResponseDTO,
  SetupStateDTO,
} from '@clavis/shared';
import {
  applyCloudflareDomainConnect,
  discoverCloudflareResources,
  inferWorkerNameFromHost,
} from '../src/lib/cloudflare-connect';
import { api, readJson, resetState, seedOwner } from './helpers';

const TEST_ACCOUNT_ID = '0123456789abcdef0123456789abcdef';
const TEST_ZONE_ID = 'fedcba9876543210fedcba9876543210';
const TEST_SENDING_SUB_ID = '11112222333344445555666677778888';
const TEST_TOKEN = 'cf_test_ephemeral_token_value_1234567890';

function cfJson(result: unknown, ok = true, status = 200, errors: Array<{ code: number; message: string }> = []) {
  return new Response(
    JSON.stringify({
      success: ok,
      result: ok ? result : null,
      errors: ok ? [] : errors,
      messages: [],
    }),
    { status, headers: { 'content-type': 'application/json' } },
  );
}

beforeEach(async () => {
  await resetState();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('cloudflare-connect pure engine', () => {
  it('infers worker name from workers.dev host and falls back to clavis', () => {
    expect(inferWorkerNameFromHost('my-clavis.demo.workers.dev')).toBe('my-clavis');
    expect(inferWorkerNameFromHost('clavis.ejo24.workers.dev')).toBe('clavis');
    expect(inferWorkerNameFromHost('vault.example.com')).toBe('clavis');
  });

  it('discovers active zones, worker scripts, email routing status, and scrubs token on errors', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/zones?status=active&per_page=50')) {
        return cfJson([
          {
            id: TEST_ZONE_ID,
            name: 'cardo.wiki',
            status: 'active',
            account: { id: TEST_ACCOUNT_ID, name: 'Demo Account' },
          },
        ]);
      }
      if (url.endsWith(`/accounts/${TEST_ACCOUNT_ID}/workers/scripts`)) {
        return cfJson([{ id: 'clavis-site' }, { id: 'clavis' }]);
      }
      if (url.endsWith(`/zones/${TEST_ZONE_ID}/email/routing`)) {
        return cfJson({ enabled: false });
      }
      return cfJson(null, false, 404, [{ code: 1000, message: 'Not found' }]);
    });

    const discovered = await discoverCloudflareResources(
      TEST_TOKEN,
      'clavis.demo.workers.dev',
      fetchMock,
    );
    expect(discovered).toEqual({
      zones: [
        {
          id: TEST_ZONE_ID,
          name: 'cardo.wiki',
          accountId: TEST_ACCOUNT_ID,
          accountName: 'Demo Account',
          emailRoutingEnabled: false,
        },
      ],
      workers: [
        { id: 'clavis-site', accountId: TEST_ACCOUNT_ID },
        { id: 'clavis', accountId: TEST_ACCOUNT_ID },
      ],
      suggestedWorkerName: 'clavis',
    });

    // Token must be scrubbed if upstream error echoes it
    const badFetch = vi.fn(async () =>
      cfJson(null, false, 403, [{ code: 10000, message: `Bad token ${TEST_TOKEN}` }]),
    );
    await expect(
      discoverCloudflareResources(TEST_TOKEN, 'clavis.demo.workers.dev', badFetch),
    ).rejects.toThrow(/\[REDACTED\]/);

    // Custom domain requestHost resolves exact bound Worker instead of defaulting to "clavis"
    const customHostFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/zones?status=active&per_page=50')) {
        return cfJson([
          {
            id: TEST_ZONE_ID,
            name: 'cardo.wiki',
            status: 'active',
            account: { id: TEST_ACCOUNT_ID, name: 'Demo Account' },
          },
        ]);
      }
      if (url.endsWith(`/accounts/${TEST_ACCOUNT_ID}/workers/scripts`)) {
        return cfJson([{ id: 'clavis' }, { id: 'clavis-staging' }]);
      }
      if (url.endsWith(`/accounts/${TEST_ACCOUNT_ID}/workers/domains`)) {
        return cfJson([{ hostname: 'staging.cardo.wiki', service: 'clavis-staging' }]);
      }
      if (url.endsWith(`/zones/${TEST_ZONE_ID}/email/routing`)) {
        return cfJson({ enabled: true });
      }
      return cfJson(null, false, 404);
    });
    const customDiscovered = await discoverCloudflareResources(
      TEST_TOKEN,
      'staging.cardo.wiki',
      customHostFetch,
    );
    expect(customDiscovered.suggestedWorkerName).toBe('clavis-staging');
  });

  it('attaches custom domain, enables email routing + catch-all, and disables 7-day email preview', async () => {
    const calls: Array<{ method: string; path: string; body: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
      calls.push({ method, path: url.pathname, body });

      if (method === 'PUT' && url.pathname.endsWith(`/accounts/${TEST_ACCOUNT_ID}/workers/domains`)) {
        return cfJson({ id: 'dom1', hostname: 'clavis.cardo.wiki', service: 'clavis' });
      }
      if (method === 'POST' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/routing/dns`)) {
        return cfJson({ enabled: true });
      }
      if (method === 'POST' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/routing/enable`)) {
        return cfJson({ enabled: true });
      }
      if (method === 'PUT' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/routing/rules/catch_all`)) {
        return cfJson({ enabled: true });
      }
      if (method === 'POST' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/sending/subdomains`)) {
        return cfJson({ id: TEST_SENDING_SUB_ID, name: 'cardo.wiki', preview_enabled: true });
      }
      if (
        method === 'PATCH' &&
        url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/sending/subdomains/${TEST_SENDING_SUB_ID}`)
      ) {
        return cfJson({ id: TEST_SENDING_SUB_ID, name: 'cardo.wiki', preview_enabled: false });
      }
      return cfJson(null, false, 404);
    });

    const result = await applyCloudflareDomainConnect(
      {
        cfToken: TEST_TOKEN,
        accountId: TEST_ACCOUNT_ID,
        zoneId: TEST_ZONE_ID,
        zoneName: 'cardo.wiki',
        hostname: 'clavis.cardo.wiki',
        workerName: 'clavis',
        configureEmailRouting: true,
        configureEmailSending: true,
      },
      fetchMock,
    );

    expect(result.ok).toBe(true);
    expect(result.customDomain).toBe('clavis.cardo.wiki');
    expect(result.mailDomain).toBe('cardo.wiki');
    expect(result.steps.every((s) => s.status === 'ok')).toBe(true);

    const domainCall = calls.find((c) => c.path.endsWith('/workers/domains'));
    expect(domainCall?.body).toEqual({
      hostname: 'clavis.cardo.wiki',
      service: 'clavis',
      zone_id: TEST_ZONE_ID,
      environment: 'production',
    });
    const catchAllCall = calls.find((c) => c.path.endsWith('/email/routing/rules/catch_all'));
    expect(catchAllCall?.body).toMatchObject({
      enabled: true,
      actions: [{ type: 'worker', value: ['clavis'] }],
    });
    const previewPatch = calls.find(
      (c) => c.method === 'PATCH' && c.path.includes('/email/sending/subdomains/'),
    );
    expect(previewPatch?.body).toEqual({ enabled: true, preview_enabled: false });
  });

  it('rejects domain outside selected zone and degrades Email Sending gracefully to warning', async () => {
    await expect(
      applyCloudflareDomainConnect({
        cfToken: TEST_TOKEN,
        accountId: TEST_ACCOUNT_ID,
        zoneId: TEST_ZONE_ID,
        zoneName: 'cardo.wiki',
        hostname: 'clavis.other.wiki',
        workerName: 'clavis',
        configureEmailRouting: true,
        configureEmailSending: true,
      }),
    ).rejects.toThrow(/must belong to zone/);

    const partialFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? 'GET';
      if (method === 'PUT' && url.pathname.endsWith('/workers/domains')) {
        return cfJson({ id: 'dom1', hostname: 'clavis.cardo.wiki', service: 'clavis' });
      }
      if (url.pathname.includes('/email/routing/')) {
        return cfJson({ enabled: true });
      }
      // Simulate token without Email Sending permission
      return cfJson(null, false, 403, [{ code: 10000, message: 'Authentication error' }]);
    });

    const res = await applyCloudflareDomainConnect(
      {
        cfToken: TEST_TOKEN,
        accountId: TEST_ACCOUNT_ID,
        zoneId: TEST_ZONE_ID,
        zoneName: 'cardo.wiki',
        hostname: 'clavis.cardo.wiki',
        workerName: 'clavis',
        configureEmailRouting: true,
        configureEmailSending: true,
      },
      partialFetch,
    );
    expect(res.ok).toBe(true);
    expect(res.steps.find((s) => s.step === 'custom_domain')?.status).toBe('ok');
    expect(res.steps.find((s) => s.step === 'email_catch_all')?.status).toBe('ok');
    expect(res.steps.find((s) => s.step === 'email_sending')?.status).toBe('warning');
  });

  it('skips POST /email/routing/dns and /enable when Email Routing is already ready', async () => {
    const calledPaths: string[] = [];
    const readyFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const method = init?.method ?? 'GET';
      calledPaths.push(`${method} ${url.pathname}`);
      if (method === 'PUT' && url.pathname.endsWith('/workers/domains')) {
        return cfJson({ id: 'dom1', hostname: 'app.clavis.wiki', service: 'clavis' });
      }
      if (method === 'GET' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/routing`)) {
        return cfJson({ enabled: true, synced: true, status: 'ready' });
      }
      if (method === 'PUT' && url.pathname.endsWith(`/zones/${TEST_ZONE_ID}/email/routing/rules/catch_all`)) {
        return cfJson({ enabled: true });
      }
      return cfJson(null, false, 403, [{ code: 10000, message: 'Forbidden' }]);
    });

    const res = await applyCloudflareDomainConnect(
      {
        cfToken: TEST_TOKEN,
        accountId: TEST_ACCOUNT_ID,
        zoneId: TEST_ZONE_ID,
        zoneName: 'clavis.wiki',
        hostname: 'app.clavis.wiki',
        workerName: 'clavis',
        configureEmailRouting: true,
        configureEmailSending: false,
      },
      readyFetch,
    );

    expect(res.ok).toBe(true);
    expect(res.steps.find((s) => s.step === 'email_routing')?.status).toBe('ok');
    expect(res.steps.find((s) => s.step === 'email_catch_all')?.status).toBe('ok');
    expect(calledPaths.some((p) => p.includes('/email/routing/dns'))).toBe(false);
    expect(calledPaths.some((p) => p.includes('/email/routing/enable'))).toBe(false);
  });
});

describe('cloudflare-connect HTTP routes & auth boundaries', () => {
  function mockCloudflareFetch() {
    const origFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (!url.startsWith('https://api.cloudflare.com/client/v4/')) {
        return origFetch(input, init);
      }
      const method = init?.method ?? 'GET';
      if (url.endsWith('/zones?status=active&per_page=50')) {
        return cfJson([
          {
            id: TEST_ZONE_ID,
            name: 'cardo.wiki',
            status: 'active',
            account: { id: TEST_ACCOUNT_ID, name: 'Demo' },
          },
        ]);
      }
      if (url.endsWith(`/accounts/${TEST_ACCOUNT_ID}/workers/scripts`)) {
        return cfJson([{ id: 'clavis' }]);
      }
      if (method === 'PUT' && url.endsWith('/workers/domains')) {
        return cfJson({ id: 'dom1', hostname: 'clavis.cardo.wiki', service: 'clavis' });
      }
      if (url.includes('/email/routing')) {
        return cfJson({ enabled: true });
      }
      if (method === 'POST' && url.endsWith('/email/sending/subdomains')) {
        return cfJson({ id: TEST_SENDING_SUB_ID, name: 'cardo.wiki', preview_enabled: true });
      }
      if (method === 'PATCH' && url.includes('/email/sending/subdomains/')) {
        return cfJson({ id: TEST_SENDING_SUB_ID, name: 'cardo.wiki', preview_enabled: false });
      }
      return cfJson(null, false, 404);
    });
  }

  it('allows pre-setup discover + connect on fresh instances and pre-fills AccountDO domain state', async () => {
    mockCloudflareFetch();

    const discRes = await api('/api/v1/cloudflare/discover', {
      method: 'POST',
      body: { cfToken: TEST_TOKEN },
    });
    expect(discRes.status).toBe(200);
    const disc = await readJson<CloudflareDiscoverResponseDTO>(discRes);
    expect(disc.zones[0]?.name).toBe('cardo.wiki');
    expect(disc.suggestedWorkerName).toBe('clavis');

    const connRes = await api('/api/v1/cloudflare/connect', {
      method: 'POST',
      body: {
        cfToken: TEST_TOKEN,
        accountId: TEST_ACCOUNT_ID,
        zoneId: TEST_ZONE_ID,
        zoneName: 'cardo.wiki',
        subdomainPrefix: 'clavis',
        workerName: 'clavis',
      },
    });
    expect(connRes.status).toBe(200);
    const conn = await readJson<CloudflareConnectResponseDTO>(connRes);
    expect(conn.ok).toBe(true);
    expect(conn.customDomain).toBe('clavis.cardo.wiki');
    expect(conn.mailDomain).toBe('cardo.wiki');
    expect(conn.steps.find((s) => s.step === 'clavis_settings')?.status).toBe('ok');

    // Verify setup status immediately reflects saved mail domain without ever storing cfToken
    const statusRes = await api('/api/v1/setup/status');
    expect(statusRes.status).toBe(200);
    const { setup } = await readJson<{ setup: SetupStateDTO }>(statusRes);
    expect(setup.domain).toBe('cardo.wiki');
    expect(setup.domainMxOk).toBe(true);
    expect(setup.ownerCreated).toBe(false);

    // Completing /setup for the same domain must preserve domainMxOk: true instead of resetting it to false
    const finishRes = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@cardo.wiki',
        secret: 'StrongPassphrase!2026',
        domain: 'cardo.wiki',
      },
    });
    expect(finishRes.status).toBe(201);
    const finishJson = await readJson<{ session: { setup: SetupStateDTO } }>(finishRes);
    expect(finishJson.session.setup.domain).toBe('cardo.wiki');
    expect(finishJson.session.setup.domainMxOk).toBe(true);
  });

  it('locks down cloudflare connect endpoints after owner creation (requires web owner session)', async () => {
    const owner = await seedOwner();
    mockCloudflareFetch();

    // Unauthenticated rejected once owner exists
    const unauth = await api('/api/v1/cloudflare/discover', {
      method: 'POST',
      body: { cfToken: TEST_TOKEN },
    });
    expect(unauth.status).toBe(401);

    // Authenticated web owner succeeds
    const authed = await api('/api/v1/cloudflare/discover', {
      method: 'POST',
      cookie: owner.cookie,
      body: { cfToken: TEST_TOKEN },
    });
    expect(authed.status).toBe(200);
  });
});
