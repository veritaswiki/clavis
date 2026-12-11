import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  consumePairing,
  consumeRealtimeTicketResult,
  createPairing,
  createRealtimeTicketResult,
  listActiveSessions,
  listAuditResult,
  revokeExtensionToken,
  revokeOtherSessions,
  revokeSessionById,
  validateSessionResult,
} from '../src/durable/account/sessions-pairing';
import { migrateAccountSchema } from '../src/durable/account/schema';
import type { AccountStore } from '../src/durable/account/types';
import { QuotasAuditStore } from '../src/durable/gateway/quotas-audit';
import { initGatewaySchema } from '../src/durable/gateway/schema';
import { todayUtc } from '../src/durable/gateway/types';
import {
  guardFullLegacy,
  guardIdentityLegacy,
  parseBitwardenRpcError,
  routeVaultRequest,
  safeDecodeSegment,
  type VaultServices,
} from '../src/durable/vault/router';
import { DoSql, SlidingWindowRateLimiter } from '../src/lib/do-sql';
import { futureIso, nowIso, sha256Hex } from '../src/lib/ids';
import { env, readJson, resetState } from './helpers';

describe('durable decomposition & adversarial hardening', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('Account sessions-pairing enforces transactionSync atomicity, control-char rejection, and single-use tickets/pairing', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      let txCount = 0;
      const wrappedStorage = new Proxy(state.storage, {
        get(target, prop, receiver) {
          if (prop === 'transactionSync') {
            return <T>(fn: () => T): T => {
              txCount += 1;
              return target.transactionSync(fn);
            };
          }
          return Reflect.get(target, prop, receiver);
        },
      });
      const store: AccountStore = {
        db,
        storage: wrappedStorage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env,
      };

      const now = nowIso();
      const exp = futureIso(3600);
      db.exec(
        'INSERT INTO owner (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
        'owner-1',
        'owner@example.com',
        'hash-placeholder',
        now,
      );
      const tokenHash = await sha256Hex('valid-session-token-123');
      db.exec(
        'INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at) VALUES (?, NULL, ?, ?, ?, ?)',
        tokenHash,
        'web',
        now,
        exp,
        now,
      );

      expect((await validateSessionResult(store, 'bad\x00token')).valid).toBe(false);
      expect((await validateSessionResult(store, 'x'.repeat(300))).valid).toBe(false);

      const txBeforeList = txCount;
      const sessions = listActiveSessions(store, null);
      expect(txCount).toBeGreaterThan(txBeforeList);
      expect(sessions).toHaveLength(1);
      expect(sessions[0].id).toBeTruthy();

      expect((await revokeSessionById(store, { id: 'bad\nid' })).status).toBe(400);
      expect((await revokeSessionById(store, null)).status).toBe(400);
      expect((await revokeExtensionToken(store, { id: 'bad\x00ext' })).status).toBe(400);
      expect((await revokeOtherSessions(store, { currentSessionId: 'bad\rid' })).status).toBe(400);

      const txBeforeRevoke = txCount;
      expect((await revokeSessionById(store, { id: sessions[0].id })).status).toBe(200);
      expect(txCount).toBeGreaterThan(txBeforeRevoke);

      const pairRes = await createPairing(store);
      const { code } = await readJson<{ code: string }>(pairRes);
      const firstConsume = await consumePairing(store, { code, label: 'Test Ext', ip: '198.51.100.1' });
      expect(firstConsume.status).toBe(200);
      const replayConsume = await consumePairing(store, { code, label: 'Replay', ip: '198.51.100.1' });
      expect(replayConsume.status).toBe(401);

      const { ticket } = await createRealtimeTicketResult(store);
      expect((await consumeRealtimeTicketResult(store, `${ticket}\n`)).ok).toBe(false);
      expect((await consumeRealtimeTicketResult(store, ticket)).ok).toBe(true);
      expect((await consumeRealtimeTicketResult(store, ticket)).ok).toBe(false);

      expect(listAuditResult(store, 'NaN').length).toBeGreaterThan(0);
      expect(listAuditResult(store, -5).length).toBeLessThanOrEqual(1);
    });
  });

  it('Vault router rejects malformed percent-encoding, control chars, and enforces legacy migration guards', async () => {
    expect(safeDecodeSegment('valid-id_123')).toBe('valid-id_123');
    expect(safeDecodeSegment('%E0%A4%A')).toBeNull();
    expect(safeDecodeSegment('%00bad')).toBeNull();
    expect(safeDecodeSegment('')).toBeNull();

    const stubServices = {
      bwAuth: {},
      bwTokens: {},
      bwStore: {},
      bwAttachments: {},
      nativeStore: {},
      nativeMigrations: {
        isIdentityLegacyMigrated: () => false,
        isLegacyMigrationComplete: () => false,
      },
    } as unknown as VaultServices;

    expect(guardIdentityLegacy(stubServices, true, 'id-1')?.status).toBe(428);
    expect(guardIdentityLegacy(stubServices, false, 'id-1')).toBeNull();
    expect(guardFullLegacy(stubServices, true)?.status).toBe(428);

    const errParsed = parseBitwardenRpcError(new Response('', { status: 422 }), null, 'Fallback err');
    expect(errParsed).toEqual({ ok: false, status: 422, code: 'invalid_request', error: 'Fallback err' });

    const malformedRes = await routeVaultRequest(stubServices, new Request('https://do.local/folders/%E0%A4%A'));
    expect(malformedRes.status).toBe(400);

    const ctrlRes = await routeVaultRequest(stubServices, new Request('https://do.local/ciphers/%00evil'));
    expect(ctrlRes.status).toBe(400);

    const unknownRes = await routeVaultRequest(stubServices, new Request('https://do.local/does-not-exist'));
    expect(unknownRes.status).toBe(404);
  });

  it('QuotasAuditStore fails closed on malformed quota keys, negative/NaN cost estimates, and verifies hash chain', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const store = new QuotasAuditStore(sql);

      expect(store.upsertQuota(null).status).toBe(400);
      expect(store.upsertQuota({ credentialId: '', toolName: 'http_get', dailyCallLimit: 10 }).status).toBe(400);
      expect(store.upsertQuota({ credentialId: 'cred\x001', toolName: 'http_get', dailyCallLimit: 10 }).status).toBe(400);
      expect(store.resetQuotaCircuit(null).status).toBe(400);
      expect(store.resetQuotaCircuit({ credentialId: 'cred-1', toolName: '   ' }).status).toBe(400);

      expect(
        store.upsertQuota({
          credentialId: 'cred-1',
          toolName: 'http_post',
          dailyCallLimit: 5,
          dailyCostLimitUsd: 1.0,
        }).status,
      ).toBe(200);

      const today = todayUtc();
      const now = nowIso();
      for (const badCost of [-1, -0.01, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
        const res = store.reserveQuotaSlot(today, 'cred-1', 'http_post', badCost, now);
        expect(res.allowed).toBe(false);
      }

      const ok1 = store.reserveQuotaSlot(today, 'cred-1', 'http_post', 0.6, now);
      expect(ok1.allowed).toBe(true);
      const overCost = store.reserveQuotaSlot(today, 'cred-1', 'http_post', 0.5, now);
      expect(overCost.allowed).toBe(false);

      const execBad = await store.recordExecutionResult({ outcome: '', principal: { id: 'a', name: 'A' }, toolName: 'x' });
      expect(execBad.ok).toBe(false);

      const execOk = await store.recordExecutionResult({
        outcome: 'allowed',
        principal: { id: 'agent-1', name: 'Agent' },
        credentialId: 'cred-1',
        quotaCredKey: 'cred-1',
        service: 'stripe',
        toolName: 'http_post',
        actionSummary: 'POST /v1/charges',
        targetHost: 'api.stripe.com',
        httpMethod: 'POST',
        httpStatus: 200,
        costEstimateUsd: -5,
        latencyMs: Number.NaN,
      });
      expect(execOk.ok).toBe(true);

      const chainOk = await store.verifyAuditLedgerResult();
      expect(chainOk.ok).toBe(true);
      expect(chainOk.chainedEntries).toBe(1);

      sql.exec('UPDATE custody_audit SET action_summary = ? WHERE id = ?', 'tampered', execOk.auditId);
      const chainBroken = await store.verifyAuditLedgerResult();
      expect(chainBroken.ok).toBe(false);
    });
  });
});
