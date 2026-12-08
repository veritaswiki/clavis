import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import type { AccountDO } from '../src/durable/account';
import type { IdentityDORpc } from '../src/durable/rpc-contracts';
import { createQueryBatcher, DoSql } from '../src/lib/do-sql';
import { provisionIdentity } from '../src/lib/effects';
import { env, resetState, seedOwner } from './helpers';

describe('Schema Migrations (#15), Query Batching (#16), AccountDO Alarm, & Saga (#28)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('runs checksummed schema migrations idempotently and rejects checksum drift', async () => {
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(accountStub, (_inst, state) => {
      const db = new DoSql(state.storage.sql);
      const m1 = {
        version: 100,
        name: 'test_items_v1',
        checksum: 'sha256:test-items-v1',
        up: (tx: DoSql) => {
          tx.batch([
            { query: 'CREATE TABLE IF NOT EXISTS test_items (id TEXT PRIMARY KEY, val TEXT NOT NULL)' },
            { query: 'INSERT INTO test_items (id, val) VALUES (?, ?)', bindings: ['a', 'one'] },
          ]);
        },
      };

      const first = db.runSchemaMigrations([m1]);
      expect(first.applied).toEqual([100]);
      expect(first.currentVersion).toBe(100);

      // Second run skips v100 idempotently
      const second = db.runSchemaMigrations([m1]);
      expect(second.applied).toEqual([]);
      expect(second.skipped).toEqual([100]);

      // Mutated checksum throws drift error
      expect(() =>
        db.runSchemaMigrations([{ ...m1, checksum: 'sha256:tampered' }]),
      ).toThrow(/checksum mismatch/i);
    });
  });

  it('coalesces concurrent reads with createQueryBatcher into a single batch loader call', async () => {
    let loaderCalls = 0;
    const batcher = createQueryBatcher<string, number>(async (keys) => {
      loaderCalls += 1;
      const map = new Map<string, number>();
      for (const k of keys) map.set(k, k.length);
      return map;
    });

    const [a, b, c, dupA] = await Promise.all([
      batcher.load('alpha'),
      batcher.load('beta'),
      batcher.load('gamma'),
      batcher.load('alpha'),
    ]);

    expect(loaderCalls).toBe(1);
    expect([a, b, c, dupA]).toEqual([5, 4, 5, 5]);
  });

  it('cleans expired idempotency keys via AccountDO alarm maintenance', async () => {
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(accountStub, async (instance, state) => {
      const db = new DoSql(state.storage.sql);
      db.exec(
        `INSERT INTO idempotency_keys (key, fingerprint, status, created_at, expires_at)
         VALUES ('expired-k', 'fp', 'completed', '2020-01-01T00:00:00.000Z', '2020-01-02T00:00:00.000Z')`,
      );

      await (instance as unknown as AccountDO).alarm?.();

      expect(
        db.one<{ count: number }>("SELECT COUNT(*) AS count FROM idempotency_keys WHERE key = 'expired-k'")?.count,
      ).toBe(0);
    });
  });

  it('runs provisionIdentity Saga with LIFO compensation deleting AccountDO row when IdentityDO init fails', async () => {
    await seedOwner();
    const failingId = crypto.randomUUID();
    const brokenEnv = {
      ...env,
      IDENTITY: {
        idFromName: (name: string) => env.IDENTITY.idFromName(name),
        get: () =>
          ({
            fetch: async () =>
              Response.json(
                { error: { code: 'identity_init_boom', message: 'Simulated IdentityDO failure' } },
                { status: 500 },
              ),
            initIdentityRpc: async () => ({
              ok: false,
              status: 500,
              code: 'identity_init_boom',
              error: 'Simulated IdentityDO failure',
            }),
          }) as unknown as DurableObjectStub,
      } as unknown as DurableObjectNamespace<IdentityDORpc>,
    };

    await expect(
      provisionIdentity(brokenEnv, {
        buildAttempt: () => ({
          id: failingId,
          label: 'Saga Rollback',
          site: 'saga.example',
          origin: 'https://saga.example',
          registrableDomain: 'saga.example',
          alias: 'saga-test@mail.example',
          aliasLocalPart: 'saga-test',
        }),
      }),
    ).rejects.toThrow(/Simulated IdentityDO failure/);

    // Verify LIFO compensation deleted the identity from AccountDO
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const remaining = await runInDurableObject(accountStub, (_inst, state) =>
      new DoSql(state.storage.sql).one<{ id: string }>(
        'SELECT id FROM identities WHERE id = ?',
        failingId,
      ),
    );
    expect(remaining).toBeNull();
  });
});
