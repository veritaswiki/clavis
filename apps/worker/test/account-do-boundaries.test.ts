import { describe, expect, it, vi } from 'vitest';

const {
  migrateAccountSchemaMock,
  purgeExpiredIdempotencyKeysMock,
  purgeStaleAnomalySignalsMock,
  ensureVapidRecordMock,
  routeAccountRequestMock,
} = vi.hoisted(() => ({
  migrateAccountSchemaMock: vi.fn(),
  purgeExpiredIdempotencyKeysMock: vi.fn(),
  purgeStaleAnomalySignalsMock: vi.fn(),
  ensureVapidRecordMock: vi.fn(),
  routeAccountRequestMock: vi.fn(),
}));

vi.mock('cloudflare:workers', () => ({
  DurableObject: class {
    protected ctx: unknown;
    protected env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

vi.mock('../src/durable/account/schema', () => ({
  migrateAccountSchema: migrateAccountSchemaMock,
}));

vi.mock('../src/durable/account/idempotency-store', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/durable/account/idempotency-store')>();
  return { ...actual, purgeExpiredIdempotencyKeys: purgeExpiredIdempotencyKeysMock };
});

vi.mock('../src/durable/account/anomaly-guard', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/durable/account/anomaly-guard')>();
  return { ...actual, purgeStaleAnomalySignals: purgeStaleAnomalySignalsMock };
});

vi.mock('../src/durable/account/vapid-keys', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/durable/account/vapid-keys')>();
  return { ...actual, ensureVapidRecord: ensureVapidRecordMock };
});

vi.mock('../src/durable/account/router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/durable/account/router')>();
  return { ...actual, routeAccountRequest: routeAccountRequestMock };
});

import { AccountDO } from '../src/durable/account';
import type { Env } from '../src/env';

function makeAccountDO() {
  const blockConcurrencyWhile = vi.fn(async (fn: () => Promise<void>) => {
    await fn();
  });
  const ctx = {
    blockConcurrencyWhile,
    storage: {
      sql: {
        exec: vi.fn(() => ({ toArray: () => [] })),
      },
      transactionSync: vi.fn(<T>(fn: () => T) => fn()),
    },
  } as unknown as DurableObjectState;
  const env = {} as Env;
  return { doInstance: new AccountDO(ctx, env), blockConcurrencyWhile };
}

describe('AccountDO boundary & security invariants', () => {
  it('runs schema migration inside ctx.blockConcurrencyWhile and exposes RPC methods on prototype', () => {
    migrateAccountSchemaMock.mockClear();
    const { blockConcurrencyWhile } = makeAccountDO();
    expect(blockConcurrencyWhile).toHaveBeenCalledTimes(1);
    expect(migrateAccountSchemaMock).toHaveBeenCalledTimes(1);
    for (const method of [
      'validateSessionRpc',
      'createIdentityRpc',
      'setupOwnerRpc',
      'loginOwnerRpc',
      'redeemOidcTokenRpc',
      'getVapidPublicRpc',
    ] as const) {
      expect(typeof AccountDO.prototype[method]).toBe('function');
    }
  });

  it('returns 400 RpcJsonResult on malformed JSON payloads across JSON-dispatched RPC methods', async () => {
    const { doInstance } = makeAccountDO();
    const cases: Array<[Promise<{ ok: boolean; status: number; error?: string }>, string]> = [
      [doInstance.createIdentityRpc('{bad'), 'Invalid identity payload'],
      [doInstance.setupOwnerRpc('{bad'), 'Invalid setup payload'],
      [doInstance.loginOwnerRpc('{bad'), 'Invalid login payload'],
      [doInstance.redeemOidcTokenRpc('{bad'), 'Invalid OIDC token payload'],
      [doInstance.revokeOtherSessionsRpc('{bad'), 'Invalid revoke-others payload'],
    ];
    for (const [promise, expectedError] of cases) {
      const res = await promise;
      expect(res.ok).toBe(false);
      expect(res.status).toBe(400);
      expect(res.error).toBe(expectedError);
    }
  });

  it('strips private key fields in getVapidPublicRpc', async () => {
    ensureVapidRecordMock.mockResolvedValueOnce({
      publicKey: 'pub-key',
      privateKey: 'super-secret-private-key',
      subject: 'mailto:admin@example.com',
      source: 'managed',
    });
    const { doInstance } = makeAccountDO();
    const pub = await doInstance.getVapidPublicRpc('https://clavis.example.com');
    expect(pub).toEqual({
      publicKey: 'pub-key',
      subject: 'mailto:admin@example.com',
      source: 'managed',
    });
    expect('privateKey' in pub).toBe(false);
  });

  it('executes both purge routines in alarm() even if idempotency purge throws', async () => {
    purgeExpiredIdempotencyKeysMock.mockReset();
    purgeStaleAnomalySignalsMock.mockReset();
    purgeExpiredIdempotencyKeysMock.mockImplementationOnce(() => {
      throw new Error('idempotency purge error');
    });
    const { doInstance } = makeAccountDO();
    await expect(doInstance.alarm()).rejects.toThrow('idempotency purge error');
    expect(purgeStaleAnomalySignalsMock).toHaveBeenCalledTimes(1);
  });

  it('sanitizes unexpected router errors in fetch() to 500 internal_error without leaking details', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    routeAccountRequestMock.mockRejectedValueOnce(new Error('SQLITE_CORRUPT sensitive stack detail'));
    const { doInstance } = makeAccountDO();
    const res = await doInstance.fetch(new Request('https://clavis.internal/state'));
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).toContain('internal_error');
    expect(body).not.toContain('SQLITE_CORRUPT');
    errorSpy.mockRestore();
  });
});
