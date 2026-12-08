import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import type { IdentityDTO } from '@clavis/shared';
import { DoSql } from '../src/lib/do-sql';
import { api, env, readJson, resetState, seedOwner } from './helpers';

describe('Feature Flags Control Plane (#5), Idempotency-Key (#27), & Audit PII Redaction (#14)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('reads and persists DO-backed feature flag overrides with owner auth and rejects unknown keys', async () => {
    const { cookie } = await seedOwner();

    // Unauthenticated access denied
    expect((await api('/api/v1/security/flags')).status).toBe(401);

    // Owner reads defaults
    const initialRes = await api('/api/v1/security/flags', { cookie });
    expect(initialRes.status).toBe(200);
    const initial = await readJson<{
      flags: Record<string, boolean>;
      overrides: Record<string, unknown>;
    }>(initialRes);
    expect(initial.flags.cnsa2_strict).toBe(true);
    expect(initial.flags.chaos_fault_injection).toBeUndefined();

    // Owner updates overrides
    const putRes = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: {
        overrides: {
          adaptive_rate_limit: false,
          query_batching: { enabled: true },
        },
      },
    });
    expect(putRes.status).toBe(200);
    const updated = await readJson<{ flags: Record<string, boolean> }>(putRes);
    expect(updated.flags.adaptive_rate_limit).toBe(false);
    expect(updated.flags.query_batching).toBe(true);

    // Persisted across subsequent GET
    const afterRes = await api('/api/v1/security/flags', { cookie });
    const after = await readJson<{ flags: Record<string, boolean> }>(afterRes);
    expect(after.flags.adaptive_rate_limit).toBe(false);

    // Unknown flag rejected with 400
    const badRes = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: { overrides: { nonexistent_flag: true } },
    });
    expect(badRes.status).toBe(400);

    // Clear override with null restores default
    const clearRes = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: { overrides: { adaptive_rate_limit: null } },
    });
    expect(clearRes.status).toBe(200);
    expect((await readJson<{ flags: Record<string, boolean> }>(clearRes)).flags.adaptive_rate_limit).toBe(true);
  });

  it('replays Idempotency-Key responses, rejects payload mismatch (422), and rejects in-flight duplicates (409)', async () => {
    const { cookie } = await seedOwner();
    const idempKey = 'idem-create-identity-001';

    // 1. First POST creates the identity
    const first = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      headers: { 'Idempotency-Key': idempKey },
      body: { origin: 'https://idempotent.example', label: 'Idempotent Site' },
    });
    expect(first.status).toBe(201);
    expect(first.headers.get('idempotency-replayed')).toBeNull();
    const firstBody = await readJson<IdentityDTO>(first);

    // 2. Retry with identical key + identical payload -> replays exact response, no duplicate created
    const replay = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      headers: { 'Idempotency-Key': idempKey },
      body: { origin: 'https://idempotent.example', label: 'Idempotent Site' },
    });
    expect(replay.status).toBe(201);
    expect(replay.headers.get('idempotency-replayed')).toBe('true');
    const replayBody = await readJson<IdentityDTO>(replay);
    expect(replayBody.id).toBe(firstBody.id);
    expect(replayBody.alias).toBe(firstBody.alias);

    // Confirm only 1 identity exists
    const list = await readJson<{ items: IdentityDTO[] }>(await api('/api/v1/identities', { cookie }));
    expect(list.items.length).toBe(1);

    // 3. Same Idempotency-Key with DIFFERENT payload -> 422 idempotency_payload_mismatch
    const mismatch = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      headers: { 'Idempotency-Key': idempKey },
      body: { origin: 'https://different.example', label: 'Different Site' },
    });
    expect(mismatch.status).toBe(422);
    const mismatchBody = await readJson<{ error: { code: string } }>(mismatch);
    expect(mismatchBody.error.code).toBe('idempotency_payload_mismatch');

    // 4. In-flight duplicate -> 409 idempotency_in_flight
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const inFlightKey = 'idem-in-flight-002';
    await runInDurableObject(accountStub, (_inst, state) => {
      new DoSql(state.storage.sql).exec(
        `INSERT INTO idempotency_keys (key, fingerprint, status, created_at, expires_at)
         VALUES (?, 'fp', 'in_flight', ?, ?)`,
        `POST:/api/v1/identities:${inFlightKey}`,
        new Date().toISOString(),
        new Date(Date.now() + 60_000).toISOString(),
      );
    });
    const conflict = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      headers: { 'Idempotency-Key': inFlightKey },
      body: { origin: 'https://inflight.example' },
    });
    expect(conflict.status).toBe(409);
    expect((await readJson<{ error: { code: string } }>(conflict)).error.code).toBe(
      'idempotency_in_flight',
    );
  });

  it('redacts PII and secrets in AccountDO audit_log detail_json automatically', async () => {
    await seedOwner();
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));

    const syntheticApiKey = ['sk', 'live', 'abcdef1234567890abcdef1234'].join('_');
    const res = await accountStub.fetch('https://clavis.internal/audit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        event: 'test.redaction_check',
        actor: 'owner',
        detail: {
          password: 'SuperSecretPassword!999',
          apiKey: syntheticApiKey,
          note: 'Contact alice@secret-corp.example from 198.51.100.42',
        },
        ip: '198.51.100.42',
      }),
    });
    expect(res.status).toBe(200);

    const row = await runInDurableObject(accountStub, (_inst, state) =>
      new DoSql(state.storage.sql).one<{ detail_json: string }>(
        "SELECT detail_json FROM audit_log WHERE event = 'test.redaction_check'",
      ),
    );
    expect(row).toBeTruthy();
    expect(row!.detail_json).not.toContain('SuperSecretPassword!999');
    expect(row!.detail_json).not.toContain(syntheticApiKey);
    expect(row!.detail_json).not.toContain('alice@secret-corp.example');
    expect(row!.detail_json).not.toContain('198.51.100.42');
    expect(row!.detail_json).toContain('[REDACTED');
  });
});
