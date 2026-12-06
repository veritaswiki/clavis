import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  ConcurrencyConflictError,
  createSnapshot,
  createWorkflowState,
  EventUpcasterRegistry,
  type EventProjection,
} from '@clavis/shared';
import type { AccountDO } from '../src/durable/account';
import { SqliteEventStore } from '../src/durable/account/event-store';
import { SqliteWorkflowStore } from '../src/durable/account/workflow-store';
import type { IdentityDORpc } from '../src/durable/rpc-contracts';
import { createQueryBatcher, DoSql } from '../src/lib/do-sql';
import { provisionIdentity } from '../src/lib/effects';
import { env, resetState, seedOwner } from './helpers';

describe('Schema Migrations (#15), Query Batching (#16), Event Sourcing (#9), Workflow Alarm (#11,#20), & Saga (#28)', () => {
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

  it('persists versioned domain events with optimistic concurrency, snapshots, and upcasting replay', async () => {
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(accountStub, async (_inst, state) => {
      const db = new DoSql(state.storage.sql);
      const store = new SqliteEventStore(db, state.storage);

      const appended = await store.append(
        'agg-1',
        [
          {
            id: 'ev-1',
            aggregateId: 'agg-1',
            aggregateType: 'identity',
            type: 'identity.created',
            schemaVersion: 1,
            timestamp: '2026-01-01T00:00:00.000Z',
            payload: { alias: 'old@example.com' },
          },
          {
            id: 'ev-2',
            aggregateId: 'agg-1',
            aggregateType: 'identity',
            type: 'identity.renamed',
            schemaVersion: 1,
            timestamp: '2026-01-01T00:01:00.000Z',
            payload: { label: 'Work' },
          },
        ],
        0,
      );
      expect(appended.map((e) => e.seq)).toEqual([1, 2]);

      // Optimistic concurrency conflict when expectedVersion != 2
      await expect(
        store.append(
          'agg-1',
          [
            {
              id: 'ev-3',
              aggregateId: 'agg-1',
              aggregateType: 'identity',
              type: 'identity.paused',
              schemaVersion: 1,
              timestamp: '2026-01-01T00:02:00.000Z',
              payload: {},
            },
          ],
          1,
        ),
      ).rejects.toThrow(ConcurrencyConflictError);

      // Upcaster v1 -> v2 + projection + snapshot replay
      const upcasters = new EventUpcasterRegistry().register(
        'identity.created',
        1,
        2,
        (ev) => ({
          ...ev,
          schemaVersion: 2,
          payload: { ...(ev.payload as Record<string, unknown>), status: 'active' },
        }),
      );
      const projection: EventProjection<{ alias: string; label: string; status: string }> = {
        name: 'identity-summary',
        schemaVersion: 1,
        initialState: () => ({ alias: '', label: '', status: 'unknown' }),
        apply: (st, ev) => {
          const p = ev.payload as Record<string, string>;
          if (ev.type === 'identity.created') return { ...st, alias: p.alias ?? '', status: p.status ?? 'unknown' };
          if (ev.type === 'identity.renamed') return { ...st, label: p.label ?? '' };
          if (ev.type === 'identity.paused') return { ...st, status: 'paused' };
          return st;
        },
      };

      const firstReplay = await store.replay('agg-1', projection, upcasters);
      expect(firstReplay.usedSnapshot).toBe(false);
      expect(firstReplay.state).toEqual({ alias: 'old@example.com', label: 'Work', status: 'active' });

      await store.saveSnapshot(createSnapshot('agg-1', projection, firstReplay.state, firstReplay.lastSeq));

      await store.append(
        'agg-1',
        [
          {
            id: 'ev-3',
            aggregateId: 'agg-1',
            aggregateType: 'identity',
            type: 'identity.paused',
            schemaVersion: 1,
            timestamp: '2026-01-01T00:02:00.000Z',
            payload: {},
          },
        ],
        2,
      );

      const snapReplay = await store.replay('agg-1', projection, upcasters);
      expect(snapReplay.usedSnapshot).toBe(true);
      expect(snapReplay.appliedCount).toBe(1);
      expect(snapReplay.state.status).toBe('paused');
    });
  });

  it('persists workflow checkpoints and pauses stalled workflows via AccountDO alarm maintenance', async () => {
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(accountStub, async (instance, state) => {
      const db = new DoSql(state.storage.sql);
      const wfStore = new SqliteWorkflowStore(db, state.storage);
      const stalled = {
        ...createWorkflowState('wf-stalled-1', { step: 1 }),
        status: 'running' as const,
        updatedAt: '2020-01-01T00:00:00.000Z',
      };
      wfStore.save('provision_identity', stalled);

      // Also insert an expired idempotency key to verify alarm cleanup
      db.exec(
        `INSERT INTO idempotency_keys (key, fingerprint, status, created_at, expires_at)
         VALUES ('expired-k', 'fp', 'completed', '2020-01-01T00:00:00.000Z', '2020-01-02T00:00:00.000Z')`,
      );

      await (instance as unknown as AccountDO).alarm?.();

      const after = wfStore.get('wf-stalled-1');
      expect(after?.status).toBe('paused');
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
