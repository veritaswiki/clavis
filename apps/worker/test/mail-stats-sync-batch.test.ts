import type { IdentityDTO } from '@clavis/shared';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Env } from '../src/env';
import { MAIL_STATS_SYNC_BATCH_LIMIT } from '../src/durable/account/identities';
import { runMailRetentionPurge } from '../src/lib/mail-ops';
import {
  buildEmail,
  createIdentity,
  deliverEmail,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

interface AccountFetchCall {
  method: string;
  path: string;
  body: unknown;
}

function getAccount(): DurableObjectStub {
  return env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
}

async function setRetentionDays(retentionDays: number): Promise<void> {
  const res = await getAccount().fetch('https://do/settings/mail-retention', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ retentionDays }),
  });
  expect(res.status).toBe(200);
}

async function fetchIdentity(id: string): Promise<IdentityDTO> {
  const res = await getAccount().fetch(`https://do/identities/${encodeURIComponent(id)}`);
  expect(res.status).toBe(200);
  return readJson<IdentityDTO>(res);
}

async function postSyncBatch(payload: unknown): Promise<Response> {
  return getAccount().fetch('https://do/identities/mail-stats/sync-batch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

async function waitPast(targetMs: number): Promise<void> {
  while (Date.now() <= targetMs) {
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
}

function createSpiedEnv(baseEnv: Env) {
  const accountCalls: AccountFetchCall[] = [];
  const onAccountFetch = vi.fn((call: AccountFetchCall) => {
    accountCalls.push(call);
  });

  const wrappedAccount = new Proxy(baseEnv.ACCOUNT, {
    get(target, prop) {
      if (prop === 'get') {
        return (id: DurableObjectId) => {
          const realStub = target.get(id);
          return new Proxy(realStub, {
            get(stubTarget, stubProp) {
              if (stubProp === 'fetch') {
                return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
                  const urlStr =
                    typeof input === 'string'
                      ? input
                      : input instanceof URL
                        ? input.toString()
                        : input.url;
                  const parsedUrl = new URL(urlStr);
                  const method = (
                    init?.method ??
                    (typeof input === 'object' && 'method' in input ? input.method : 'GET')
                  ).toUpperCase();
                  let body: unknown = undefined;
                  if (typeof init?.body === 'string') {
                    try {
                      body = JSON.parse(init.body);
                    } catch {
                      body = init.body;
                    }
                  }
                  onAccountFetch({ method, path: parsedUrl.pathname, body });
                  return stubTarget.fetch(input as RequestInfo, init);
                };
              }
              if (stubProp === 'syncMailStatsBatchRpc') {
                return async (payloadJson: string) => {
                  onAccountFetch({
                    method: 'POST',
                    path: '/identities/mail-stats/sync-batch',
                    body: JSON.parse(payloadJson),
                  });
                  return Reflect.apply(
                    (stubTarget as unknown as Record<string, (...a: unknown[]) => unknown>).syncMailStatsBatchRpc,
                    stubTarget,
                    [payloadJson],
                  );
                };
              }
              if (stubProp === 'syncMailStatsRpc') {
                return async (identityId: string, payloadJson: string) => {
                  onAccountFetch({
                    method: 'POST',
                    path: `/identities/${encodeURIComponent(identityId)}/mail-stats/sync`,
                    body: JSON.parse(payloadJson),
                  });
                  return Reflect.apply(
                    (stubTarget as unknown as Record<string, (...a: unknown[]) => unknown>).syncMailStatsRpc,
                    stubTarget,
                    [identityId, payloadJson],
                  );
                };
              }
              const value = Reflect.get(stubTarget, stubProp, stubTarget);
              if (typeof value === 'function') {
                return (...args: unknown[]) => Reflect.apply(value, stubTarget, args);
              }
              return value;
            },
          });
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });

  const spiedEnv = new Proxy(baseEnv, {
    get(target, prop) {
      if (prop === 'ACCOUNT') return wrappedAccount;
      return Reflect.get(target, prop, target);
    },
  });

  return { spiedEnv, accountCalls, onAccountFetch };
}

describe('mail stats batch sync', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('batches AccountDO mail-stats updates into 1 call during runMailRetentionPurge', async () => {
    const { cookie } = await seedOwner();
    await setRetentionDays(1);

    const id1 = await createIdentity(cookie, 'https://alpha.example', 'Alpha');
    const id2 = await createIdentity(cookie, 'https://beta.example', 'Beta');
    const id3 = await createIdentity(cookie, 'https://gamma.example', 'Gamma');
    const id4 = await createIdentity(cookie, 'https://delta.example', 'Delta');

    await deliverEmail(buildEmail({ to: id1.alias, subject: 'Alpha expired' }));
    await deliverEmail(buildEmail({ to: id2.alias, subject: 'Beta expired' }));
    await deliverEmail(buildEmail({ to: id3.alias, subject: 'Gamma expired' }));

    const [old1, old2, old3] = await Promise.all([
      fetchIdentity(id1.id),
      fetchIdentity(id2.id),
      fetchIdentity(id3.id),
    ]);
    const maxOldMs = Math.max(
      Date.parse(old1.lastReceivedAt!),
      Date.parse(old2.lastReceivedAt!),
      Date.parse(old3.lastReceivedAt!),
    );

    await waitPast(maxOldMs + 30);

    await deliverEmail(buildEmail({ to: id1.alias, subject: 'Alpha retained' }));
    await deliverEmail(buildEmail({ to: id4.alias, subject: 'Delta retained' }));

    const [before1, before4] = await Promise.all([
      fetchIdentity(id1.id),
      fetchIdentity(id4.id),
    ]);
    expect(before1.messageCount).toBe(2);
    expect(before4.messageCount).toBe(1);

    const minFreshMs = Math.min(
      Date.parse(before1.lastReceivedAt!),
      Date.parse(before4.lastReceivedAt!),
    );
    expect(minFreshMs).toBeGreaterThan(maxOldMs);

    const cutoffMs = Math.floor((maxOldMs + minFreshMs) / 2);
    const nowMs = cutoffMs + 24 * 60 * 60 * 1000;

    const { spiedEnv, accountCalls, onAccountFetch } = createSpiedEnv(env);
    const result = await runMailRetentionPurge(spiedEnv, {
      actor: 'cron',
      ip: null,
      nowMs,
    });

    expect(result.messagesDeleted).toBe(3);
    expect(result.identitiesScanned).toBe(4);
    expect(onAccountFetch).toHaveBeenCalled();

    const batchCalls = accountCalls.filter(
      (call) => call.method === 'POST' && call.path === '/identities/mail-stats/sync-batch',
    );
    const singleSyncCalls = accountCalls.filter((call) =>
      /^\/identities\/[^/]+\/mail-stats\/sync$/.test(call.path),
    );
    expect(batchCalls).toHaveLength(1);
    expect(singleSyncCalls).toHaveLength(0);

    const batchBody = batchCalls[0].body as { entries: Array<{ id: string }> };
    expect(batchBody.entries.map((entry) => entry.id).sort()).toEqual(
      [id1.id, id2.id, id3.id].sort(),
    );

    const [after1, after2, after3, after4] = await Promise.all([
      fetchIdentity(id1.id),
      fetchIdentity(id2.id),
      fetchIdentity(id3.id),
      fetchIdentity(id4.id),
    ]);

    expect(after1.messageCount).toBe(1);
    expect(after1.lastReceivedAt).toBe(before1.lastReceivedAt);
    expect(after2.messageCount).toBe(0);
    expect(after2.lastReceivedAt).toBeNull();
    expect(after3.messageCount).toBe(0);
    expect(after3.lastReceivedAt).toBeNull();
    expect(after4.messageCount).toBe(1);
    expect(after4.lastReceivedAt).toBe(before4.lastReceivedAt);
  });

  it('makes 0 sync calls when no identities have expired messages', async () => {
    const { cookie } = await seedOwner();
    await setRetentionDays(30);

    const id1 = await createIdentity(cookie, 'https://fresh-one.example', 'Fresh One');
    const id2 = await createIdentity(cookie, 'https://fresh-two.example', 'Fresh Two');
    await deliverEmail(buildEmail({ to: id1.alias, subject: 'Recent 1' }));
    await deliverEmail(buildEmail({ to: id2.alias, subject: 'Recent 2' }));

    const { spiedEnv, accountCalls } = createSpiedEnv(env);
    const result = await runMailRetentionPurge(spiedEnv, {
      actor: 'cron',
      ip: null,
      nowMs: Date.now(),
    });

    expect(result.messagesDeleted).toBe(0);
    expect(
      accountCalls.filter((call) => call.path === '/identities/mail-stats/sync-batch'),
    ).toHaveLength(0);
    expect(
      accountCalls.filter((call) => /^\/identities\/[^/]+\/mail-stats\/sync$/.test(call.path)),
    ).toHaveLength(0);
  });

  it('updates multiple identities atomically via POST /identities/mail-stats/sync-batch', async () => {
    const { cookie } = await seedOwner();
    const id1 = await createIdentity(cookie, 'https://one.example', 'One');
    const id2 = await createIdentity(cookie, 'https://two.example', 'Two');
    const id3 = await createIdentity(cookie, 'https://three.example', 'Three');

    const ts1 = '2026-03-01T10:00:00.000Z';
    const res = await postSyncBatch({
      entries: [
        { id: id1.id, messageCount: 5, lastReceivedAt: ts1 },
        { id: id2.id, messageCount: 0, lastReceivedAt: null },
        { id: id3.id, messageCount: 2 },
      ],
    });
    expect(res.status).toBe(200);
    expect(await readJson<{ ok: boolean; updated: number }>(res)).toEqual({
      ok: true,
      updated: 3,
    });

    const [after1, after2, after3] = await Promise.all([
      fetchIdentity(id1.id),
      fetchIdentity(id2.id),
      fetchIdentity(id3.id),
    ]);
    expect(after1.messageCount).toBe(5);
    expect(after1.lastReceivedAt).toBe(ts1);
    expect(after2.messageCount).toBe(0);
    expect(after2.lastReceivedAt).toBeNull();
    expect(after3.messageCount).toBe(2);
    expect(after3.lastReceivedAt).toBeNull();
  });

  it('returns { ok: true, updated: 0 } for an empty batch', async () => {
    await seedOwner();
    const res = await postSyncBatch({ entries: [] });
    expect(res.status).toBe(200);
    expect(await readJson<{ ok: boolean; updated: number }>(res)).toEqual({
      ok: true,
      updated: 0,
    });
  });

  it('rejects malformed batch payloads without partially modifying valid identities', async () => {
    const { cookie } = await seedOwner();
    const id1 = await createIdentity(cookie, 'https://guard-one.example', 'Guard One');
    const id2 = await createIdentity(cookie, 'https://guard-two.example', 'Guard Two');

    const initialTs = '2026-01-15T08:00:00.000Z';
    const seedRes = await postSyncBatch({
      entries: [{ id: id1.id, messageCount: 7, lastReceivedAt: initialTs }],
    });
    expect(seedRes.status).toBe(200);

    const oversized = Array.from({ length: MAIL_STATS_SYNC_BATCH_LIMIT + 1 }, (_, index) => ({
      id: index === 0 ? id1.id : `id-${index}`,
      messageCount: 1,
      lastReceivedAt: null,
    }));

    const invalidPayloads: unknown[] = [
      null,
      [],
      {},
      { entries: 'not-an-array' },
      {
        entries: [
          { id: id1.id, messageCount: 99, lastReceivedAt: null },
          { id: '   ', messageCount: 1, lastReceivedAt: null },
        ],
      },
      {
        entries: [
          { id: id1.id, messageCount: 99, lastReceivedAt: null },
          { id: id2.id, messageCount: -1, lastReceivedAt: null },
        ],
      },
      {
        entries: [
          { id: id1.id, messageCount: 99, lastReceivedAt: null },
          { id: id2.id, messageCount: 1.5, lastReceivedAt: null },
        ],
      },
      {
        entries: [
          { id: id1.id, messageCount: 99, lastReceivedAt: null },
          { id: id2.id, messageCount: 2, lastReceivedAt: 12345 },
        ],
      },
      { entries: oversized },
    ];

    for (const payload of invalidPayloads) {
      const res = await postSyncBatch(payload);
      expect(res.status).toBe(400);
      const body = await readJson<{ error: { code: string } }>(res);
      expect(body.error.code).toBe('invalid_request');
    }

    const after1 = await fetchIdentity(id1.id);
    expect(after1.messageCount).toBe(7);
    expect(after1.lastReceivedAt).toBe(initialTs);
  });

  it('preserves backward compatibility for POST /identities/:id/mail-stats/sync', async () => {
    const { cookie } = await seedOwner();
    const id1 = await createIdentity(cookie, 'https://legacy.example', 'Legacy');
    const ts = '2026-02-02T12:34:56.000Z';

    const res = await getAccount().fetch(
      `https://do/identities/${encodeURIComponent(id1.id)}/mail-stats/sync`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messageCount: 4, lastReceivedAt: ts }),
      },
    );
    expect(res.status).toBe(200);
    expect(await readJson<{ ok: boolean }>(res)).toEqual({ ok: true });

    const after = await fetchIdentity(id1.id);
    expect(after.messageCount).toBe(4);
    expect(after.lastReceivedAt).toBe(ts);
  });
});
