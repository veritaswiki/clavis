import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  GATEWAY_LEASE_PATH,
  normalizeClavisUrl,
  registerClavisPlugin,
  validateClavisToken,
  type VarlockDataTypeDef,
  type VarlockErrorOptions,
  type VarlockPluginApi,
  type VarlockPluginCache,
  type VarlockPluginCacheTtl,
  type VarlockPluginLib,
  type VarlockResolvedValue,
  type VarlockResolver,
  type VarlockResolverDef,
  type VarlockRootDecoratorDef,
} from '../src/index';

class MockVarlockError extends Error {
  readonly tip?: string | string[];
  constructor(message: string, opts?: VarlockErrorOptions) {
    super(message);
    this.tip = opts?.tip;
  }
}
class MockSchemaError extends MockVarlockError {
  override name = 'SchemaError';
}
class MockResolutionError extends MockVarlockError {
  override name = 'ResolutionError';
}
class MockValidationError extends MockVarlockError {
  override name = 'ValidationError';
}
class MockCoercionError extends MockVarlockError {
  override name = 'CoercionError';
}

function staticResolver(value: VarlockResolvedValue): VarlockResolver {
  return {
    isStatic: true,
    staticValue: value,
    async resolve() {
      return value;
    },
  };
}

function dynamicResolver(fn: () => Promise<VarlockResolvedValue> | VarlockResolvedValue): VarlockResolver {
  return {
    isStatic: false,
    staticValue: undefined,
    async resolve() {
      return await fn();
    },
  };
}

interface TestHarness {
  lib: VarlockPluginLib;
  plugin: VarlockPluginApi;
  rootDecorators: Map<string, VarlockRootDecoratorDef<any>>;
  dataTypes: Map<string, VarlockDataTypeDef>;
  resolvers: Map<string, VarlockResolverDef<any>>;
  cacheEntries: Map<string, { value: unknown; ttlMs: number }>;
  initClavis(objArgs?: Record<string, VarlockResolver>): Promise<void>;
  callClavis(
    arrArgs: VarlockResolver[],
    objArgs?: Record<string, VarlockResolver>,
  ): Promise<VarlockResolvedValue>;
}

function createHarness(
  runtime: Parameters<typeof registerClavisPlugin>[1] = {},
  opts: { withCache?: boolean } = {},
): TestHarness {
  const rootDecorators = new Map<string, VarlockRootDecoratorDef<any>>();
  const dataTypes = new Map<string, VarlockDataTypeDef>();
  const resolvers = new Map<string, VarlockResolverDef<any>>();
  const cacheEntries = new Map<string, { value: unknown; ttlMs: number }>();

  const cache: VarlockPluginCache | undefined = opts.withCache
    ? {
        async get(key) {
          return cacheEntries.get(key)?.value;
        },
        async set(key, value, ttl) {
          cacheEntries.set(key, { value, ttlMs: typeof ttl === 'number' ? ttl : 60_000 });
        },
        delete(key) {
          cacheEntries.delete(key);
        },
        async getOrSet<T>(key: string, ttl: VarlockPluginCacheTtl, producer: () => Promise<T> | T) {
          if (cacheEntries.has(key)) {
            return cacheEntries.get(key)!.value as T;
          }
          const value = await producer();
          const rawTtl = typeof ttl === 'function' ? ttl(value) : ttl;
          const ttlMs = typeof rawTtl === 'number' ? rawTtl : 60_000;
          if (ttlMs > 0) {
            cacheEntries.set(key, { value, ttlMs });
          }
          return value;
        },
      }
    : undefined;

  const plugin: VarlockPluginApi = {
    name: '',
    version: '0.1.2',
    debug: () => {},
    cache,
    ERRORS: {
      SchemaError: MockSchemaError,
      ResolutionError: MockResolutionError,
      ValidationError: MockValidationError,
      CoercionError: MockCoercionError,
    },
    registerRootDecorator(def) {
      rootDecorators.set(def.name, def);
    },
    registerDataType(def) {
      dataTypes.set(def.name, def);
    },
    registerResolverFunction(def) {
      resolvers.set(def.name, def);
    },
  };

  const lib: VarlockPluginLib = {
    plugin,
    parseTtl(ttl) {
      if (typeof ttl === 'number') return ttl;
      if (ttl === 'forever') return Infinity;
      const m = /^(\d+)(s|m|h)$/.exec(ttl);
      if (!m) throw new Error(`Bad ttl: ${ttl}`);
      const mult = m[2] === 's' ? 1_000 : m[2] === 'm' ? 60_000 : 3_600_000;
      return Number(m[1]) * mult;
    },
    async resolveCacheTtl(resolver) {
      if (!resolver) return undefined;
      const val = await resolver.resolve();
      if (val === undefined || val === null || val === false || val === '') return undefined;
      return val as string | number;
    },
  };

  registerClavisPlugin(lib, runtime);

  return {
    lib,
    plugin,
    rootDecorators,
    dataTypes,
    resolvers,
    cacheEntries,
    async initClavis(objArgs = {}) {
      const def = rootDecorators.get('initClavis')!;
      const argResolver: VarlockResolver = {
        isStatic: false,
        staticValue: undefined,
        objArgs,
        async resolve() {
          return undefined;
        },
      };
      const processed = await def.process!(argResolver);
      await def.execute!(processed);
    },
    async callClavis(arrArgs, objArgs) {
      const def = resolvers.get('clavis')!;
      const ctx: VarlockResolver = {
        isStatic: false,
        staticValue: undefined,
        arrArgs,
        objArgs,
        async resolve() {
          return undefined;
        },
      };
      const state = def.process!.call(ctx);
      return await def.resolve.call(ctx, state);
    },
  };
}

describe('clavis-varlock-plugin', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'clavis-varlock-plugin-test-'));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('registers plugin metadata, @initClavis, clavis(), clavisToken, and clavisUrl', () => {
    const h = createHarness();
    expect(h.plugin.name).toBe('clavis');
    expect(h.plugin.standardVars?.initDecorator).toBe('@initClavis');
    expect(h.rootDecorators.has('initClavis')).toBe(true);
    expect(h.resolvers.has('clavis')).toBe(true);
    expect(h.resolvers.get('clavis')?.impliesSensitive).toBe(true);
    expect(h.dataTypes.has('clavisToken')).toBe(true);
    expect(h.dataTypes.has('clavisUrl')).toBe(true);

    const tokenType = h.dataTypes.get('clavisToken')!;
    expect(tokenType.sensitive).toBe(true);
    expect(tokenType.internal).toBe(true);
    expect(tokenType.validate!('clv_ag_valid_token_1234')).toBe(true);
    expect(tokenType.validate!('clv_cap_capability_1234')).toBeInstanceOf(MockValidationError);
    expect(tokenType.validate!('sk-wrong-key')).toBeInstanceOf(MockValidationError);
    expect(tokenType.generatePlaceholder!('abc')).toBe('clv_ag_placeholder_abc');

    const urlType = h.dataTypes.get('clavisUrl')!;
    expect(urlType.internal).toBe(true);
    expect(urlType.validate!('https://clavis.example.com/')).toBe(true);
    expect(urlType.validate!('http://localhost:8787')).toBe(true);
    expect(urlType.validate!('http://127.0.0.1:8787')).toBe(true);
    expect(urlType.validate!('http://remote.example.com')).toBeInstanceOf(MockValidationError);
    expect(urlType.validate!('https://user:pass@clavis.example.com')).toBeInstanceOf(
      MockValidationError,
    );
  });

  it('resolves a 200 JIT lease with custom TTL and supports ~/.config/clavis/config.json fallback', async () => {
    const configPath = join(tempDir, 'clavis', 'config.json');
    mkdirSync(join(tempDir, 'clavis'), { recursive: true });
    writeFileSync(
      configPath,
      JSON.stringify({
        baseUrl: 'https://clavis.example.com/',
        token: 'clv_ag_from_config_file_1234',
      }),
    );

    const seenRequests: Array<{ url: string; auth: string | null; body: Record<string, unknown> }> =
      [];
    const fakeFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      seenRequests.push({
        url: String(input),
        auth: headers.get('authorization'),
        body: JSON.parse(String(init?.body)) as Record<string, unknown>,
      });
      return Response.json({
        lease: {
          leaseId: 'lease-1',
          credentialId: 'cred-openai',
          service: 'OpenAI',
          envVarName: 'OPENAI_API_KEY',
          secretValue: 'sk-leased-ephemeral-secret',
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
        },
      });
    };

    const h = createHarness({
      env: { XDG_CONFIG_HOME: tempDir },
      fetchImpl: fakeFetch,
    });
    await h.initClavis({ ttl: staticResolver(600) });

    const value = await h.callClavis([staticResolver('OpenAI')], {
      ttl: staticResolver(300),
    });
    expect(value).toBe('sk-leased-ephemeral-secret');
    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0]).toEqual({
      url: `https://clavis.example.com${GATEWAY_LEASE_PATH}`,
      auth: 'Bearer clv_ag_from_config_file_1234',
      body: { service: 'OpenAI', ttlSeconds: 300 },
    });
  });

  it('handles 202 pending_approval -> polls status -> retries with approvalId when waitForApproval=true without leaking secrets', async () => {
    const stderrLog: string[] = [];
    const calls: string[] = [];
    const secretVal = 'sk-super-secret-value-never-log';
    const agentTok = 'clv_ag_agent_token_never_log';
    let pollCount = 0;

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      calls.push(`${init?.method ?? 'GET'} ${url}`);

      if (url.endsWith('/api/v1/gateway/lease')) {
        const body = JSON.parse(String(init?.body)) as { approvalId?: string };
        if (!body.approvalId) {
          return Response.json(
            {
              outcome: 'pending_approval',
              approval: {
                id: 'app-99',
                service: 'Stripe',
                scopeSummary: 'JIT env lease for Stripe',
                status: 'pending',
                expiresAt: new Date(Date.now() + 60_000).toISOString(),
              },
            },
            { status: 202 },
          );
        }
        expect(body.approvalId).toBe('app-99');
        return Response.json({
          lease: {
            leaseId: 'lease-99',
            credentialId: 'cred-stripe',
            service: 'Stripe',
            envVarName: 'STRIPE_API_KEY',
            secretValue: secretVal,
            expiresAt: new Date(Date.now() + 900_000).toISOString(),
          },
        });
      }

      if (url.endsWith('/api/v1/gateway/approvals/app-99/status')) {
        pollCount += 1;
        return Response.json({
          approval: {
            id: 'app-99',
            service: 'Stripe',
            status: pollCount >= 2 ? 'approved' : 'pending',
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          },
        });
      }

      throw new Error(`Unexpected URL: ${url}`);
    };

    const h = createHarness({
      env: {},
      fetchImpl: fakeFetch,
      sleep: async () => {},
      stderr: (s) => stderrLog.push(s),
    });

    await h.initClavis({
      url: staticResolver('https://clavis.example.com'),
      token: dynamicResolver(() => agentTok),
      waitForApproval: staticResolver(true),
    });

    const resolved = await h.callClavis([staticResolver('Stripe')]);
    expect(resolved).toBe(secretVal);
    expect(calls).toEqual([
      'POST https://clavis.example.com/api/v1/gateway/lease',
      'GET https://clavis.example.com/api/v1/gateway/approvals/app-99/status',
      'GET https://clavis.example.com/api/v1/gateway/approvals/app-99/status',
      'POST https://clavis.example.com/api/v1/gateway/lease',
    ]);
    const stderrText = stderrLog.join('');
    expect(stderrText).toContain('app-99');
    expect(stderrText).toContain('Stripe');
    expect(stderrText).not.toContain(secretVal);
    expect(stderrText).not.toContain(agentTok);
  });

  it('throws actionable error with approval ID on 202 when waitForApproval=false', async () => {
    const h = createHarness({
      env: {},
      fetchImpl: async () =>
        Response.json(
          {
            outcome: 'pending_approval',
            approval: {
              id: 'app-no-wait-42',
              service: 'Cloudflare',
              status: 'pending',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          },
          { status: 202 },
        ),
    });

    await h.initClavis({
      url: staticResolver('https://clavis.example.com'),
      token: staticResolver('clv_ag_tok_123456'),
    });

    await expect(h.callClavis([staticResolver('Cloudflare')])).rejects.toThrow(
      /app-no-wait-42/,
    );
  });

  it('handles 202 approval refused and expired statuses cleanly', async () => {
    for (const terminalStatus of ['refused', 'expired'] as const) {
      const h = createHarness({
        env: {},
        sleep: async () => {},
        stderr: () => {},
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith('/lease')) {
            return Response.json(
              {
                outcome: 'pending_approval',
                approval: {
                  id: `app-${terminalStatus}`,
                  service: 'GitHub',
                  status: 'pending',
                  expiresAt: new Date(Date.now() + 60_000).toISOString(),
                },
              },
              { status: 202 },
            );
          }
          return Response.json({
            approval: {
              id: `app-${terminalStatus}`,
              service: 'GitHub',
              status: terminalStatus,
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          });
        },
      });

      await h.initClavis({
        url: staticResolver('https://clavis.example.com'),
        token: staticResolver('clv_ag_tok_123456'),
        waitForApproval: staticResolver(true),
      });

      await expect(h.callClavis([staticResolver('GitHub')])).rejects.toThrow(
        new RegExp(`app-${terminalStatus}.*${terminalStatus}`, 'i'),
      );
    }
  });

  it('surfaces clear ResolutionError on 403 forbidden and 429 quota exceeded', async () => {
    const h403 = createHarness({
      env: {},
      fetchImpl: async () =>
        Response.json(
          { error: { code: 'lease_refused', message: 'JIT lease disabled for read-only tier' } },
          { status: 403 },
        ),
    });
    await h403.initClavis({
      url: staticResolver('https://clavis.example.com'),
      token: staticResolver('clv_ag_tok_123456'),
    });
    await expect(h403.callClavis([staticResolver('OpenAI')])).rejects.toThrow(
      /403.*JIT lease disabled for read-only tier/i,
    );

    const h429 = createHarness({
      env: {},
      fetchImpl: async () =>
        Response.json(
          { error: { code: 'quota_exceeded', message: 'Daily limit of 20 jit.lease calls reached' } },
          { status: 429 },
        ),
    });
    await h429.initClavis({
      url: staticResolver('https://clavis.example.com'),
      token: staticResolver('clv_ag_tok_123456'),
    });
    await expect(h429.callClavis([staticResolver('OpenAI')])).rejects.toThrow(
      /429.*Daily limit of 20 jit\.lease calls reached/i,
    );
  });

  it('supports multiple named Clavis instances and rejects unknown/duplicate IDs', async () => {
    const h = createHarness({
      env: {},
      fetchImpl: async (input) => {
        const host = new URL(String(input)).hostname;
        return Response.json({
          lease: {
            leaseId: `lease-${host}`,
            credentialId: 'c1',
            service: 'OpenAI',
            envVarName: 'OPENAI_API_KEY',
            secretValue: host.includes('prod') ? 'sk-prod-key' : 'sk-dev-key',
            expiresAt: new Date(Date.now() + 600_000).toISOString(),
          },
        });
      },
    });

    await h.initClavis({
      id: staticResolver('dev'),
      url: staticResolver('https://dev.clavis.example.com'),
      token: staticResolver('clv_ag_dev_1234'),
    });
    await h.initClavis({
      id: staticResolver('prod'),
      url: staticResolver('https://prod.clavis.example.com'),
      token: staticResolver('clv_ag_prod_1234'),
    });

    // Duplicate instance ID rejected
    await expect(
      h.initClavis({
        id: staticResolver('prod'),
        url: staticResolver('https://prod2.clavis.example.com'),
        token: staticResolver('clv_ag_prod_5678'),
      }),
    ).rejects.toThrow(/already initialized/i);

    expect(await h.callClavis([staticResolver('dev'), staticResolver('OpenAI')])).toBe('sk-dev-key');
    expect(await h.callClavis([staticResolver('prod'), staticResolver('OpenAI')])).toBe('sk-prod-key');

    // Calling without instance id when only named instances exist fails clearly
    await expect(h.callClavis([staticResolver('OpenAI')])).rejects.toThrow(/without id.*not found/i);
    await expect(
      h.callClavis([staticResolver('staging'), staticResolver('OpenAI')]),
    ).rejects.toThrow(/staging.*not found/i);
  });

  it('rejects insecure remote http:// and malformed Clavis URLs during @initClavis', async () => {
    expect(() => normalizeClavisUrl('http://clavis.example.com')).toThrow(/insecure http/i);
    expect(() => normalizeClavisUrl('http://127.example.com')).toThrow(/insecure http/i);
    expect(() => normalizeClavisUrl('ftp://clavis.example.com')).toThrow(/Unsupported.*scheme/i);
    expect(() => normalizeClavisUrl('https://user:pass@clavis.example.com')).toThrow(
      /embedded credentials/i,
    );
    expect(() => normalizeClavisUrl('https://clavis.example.com/api')).toThrow(
      /without path, query, or fragment/i,
    );
    expect(normalizeClavisUrl('http://localhost:8787/')).toBe('http://localhost:8787');
    expect(normalizeClavisUrl('http://127.0.0.1:8787')).toBe('http://127.0.0.1:8787');
    expect(normalizeClavisUrl('https://CLAVIS.EXAMPLE.COM/')).toBe('https://clavis.example.com');

    expect(() => validateClavisToken('clv_cap_123456')).toThrow(/capability tokens/i);

    const h = createHarness({ env: {} });
    await expect(
      h.initClavis({
        url: staticResolver('http://evil.example.com'),
        token: staticResolver('clv_ag_valid_1234'),
      }),
    ).rejects.toThrow(/insecure http/i);
  });

  it('caches leased secrets via plugin.cache and clamps cache TTL to actual lease expiry', async () => {
    let fetchCalls = 0;
    const baseNow = 1_700_000_000_000;
    const h = createHarness(
      {
        env: {},
        now: () => baseNow,
        fetchImpl: async () => {
          fetchCalls += 1;
          return Response.json({
            lease: {
              leaseId: 'lease-cache',
              credentialId: 'c-cache',
              service: 'OpenAI',
              envVarName: 'OPENAI_API_KEY',
              secretValue: 'sk-cached-secret',
              // Lease expires in 60s even though cacheTtl="1h"
              expiresAt: new Date(baseNow + 60_000).toISOString(),
            },
          });
        },
      },
      { withCache: true },
    );

    await h.initClavis({
      url: staticResolver('https://clavis.example.com'),
      token: staticResolver('clv_ag_tok_cache'),
      cacheTtl: staticResolver('1h'),
    });

    const first = await h.callClavis([staticResolver('OpenAI')]);
    const second = await h.callClavis([staticResolver('OpenAI')]);
    expect(first).toBe('sk-cached-secret');
    expect(second).toBe('sk-cached-secret');
    expect(fetchCalls).toBe(1);

    const stored = [...h.cacheEntries.values()][0]!;
    // Clamped to 60_000 - 5_000 safety margin = 55_000ms (not 1h = 3_600_000ms)
    expect(stored.ttlMs).toBe(55_000);
  });

  it('falls back to CLAVIS_URL/CLAVIS_TOKEN env vars, supports per-call waitForApproval, and times out stalled approvals', async () => {
    let clock = 1_700_000_000_000;
    const h = createHarness({
      env: {
        CLAVIS_URL: 'https://env.clavis.example.com',
        CLAVIS_TOKEN: 'clv_ag_env_fallback_1234',
      },
      now: () => clock,
      sleep: async (ms) => {
        clock += ms;
      },
      stderr: () => {},
      pollIntervalMs: 1_000,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/lease')) {
          return Response.json(
            {
              outcome: 'pending_approval',
              approval: {
                id: 'app-timeout-1',
                service: 'Anthropic',
                status: 'pending',
                expiresAt: new Date(clock + 60_000).toISOString(),
              },
            },
            { status: 202 },
          );
        }
        return Response.json({
          approval: {
            id: 'app-timeout-1',
            service: 'Anthropic',
            status: 'pending',
            expiresAt: new Date(clock + 60_000).toISOString(),
          },
        });
      },
    });

    await h.initClavis({ approvalTimeout: staticResolver('3s') });
    await expect(
      h.callClavis([staticResolver('Anthropic')], { waitForApproval: staticResolver(true) }),
    ).rejects.toThrow(/app-timeout-1.*expired/i);

    await expect(
      h.callClavis([staticResolver('Anthropic')], { bogusOption: staticResolver('x') }),
    ).rejects.toThrow(/Unknown clavis\(\) parameter "bogusOption"/i);
  });
});
