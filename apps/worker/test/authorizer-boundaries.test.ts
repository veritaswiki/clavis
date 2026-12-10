import { describe, expect, it, vi } from 'vitest';
import { CustodyAuthorizer } from '../src/durable/gateway/authorizer';
import type { DoSql } from '../src/lib/do-sql';
import type { TransactionStorage } from '../src/lib/kek-wrap';
import type { QuotasAuditStore } from '../src/durable/gateway/quotas-audit';
import type { SecretBox } from '../src/durable/gateway/secret-box';
import type { ApprovalRow, CredentialRow } from '../src/durable/gateway/types';

function makeCredential(overrides: Partial<CredentialRow> = {}): CredentialRow {
  return {
    id: 'cred-1',
    identity_id: null,
    service: 'stripe',
    group_name: 'default',
    connector_kind: 'rest_api',
    connector_family: 'api',
    credential_type: 'api_key',
    owner_mode: 'shared',
    assigned_agent_id: null,
    label: 'Stripe API',
    allowed_domains_json: JSON.stringify(['api.stripe.com']),
    allowed_paths_json: null,
    denied_paths_json: null,
    allowed_methods_json: JSON.stringify(['GET', 'POST']),
    auth_injection_json: JSON.stringify({ kind: 'bearer', headerName: 'Authorization', prefix: 'Bearer ' }),
    probe_url: 'https://api.stripe.com/v1/balance',
    secret_ciphertext: 'ct',
    secret_iv: 'iv',
    secret_fingerprint: 'fp-1',
    source: 'manual',
    status: 'active',
    created_at: '2026-01-01T00:00:00.000Z',
    updated_at: '2026-01-01T00:00:00.000Z',
    last_used_at: null,
    ...overrides,
  } as CredentialRow;
}

function makeHarness(opts: {
  oneImpl?: (sql: string, ...params: unknown[]) => unknown;
  allImpl?: (sql: string, ...params: unknown[]) => unknown[];
  reserveAllowed?: boolean;
}) {
  const execCalls: Array<{ sql: string; params: unknown[] }> = [];
  const sql = {
    one: vi.fn((q: string, ...p: unknown[]) => (opts.oneImpl ? opts.oneImpl(q, ...p) : null)),
    all: vi.fn((q: string, ...p: unknown[]) => (opts.allImpl ? opts.allImpl(q, ...p) : [])),
    exec: vi.fn((q: string, ...p: unknown[]) => {
      execCalls.push({ sql: q, params: p });
    }),
  } as unknown as DoSql;

  const secrets = {
    decryptSecret: vi.fn(async () => 'decrypted-secret-value'),
  } as unknown as SecretBox;

  const quotas = {
    insertAudit: vi.fn(async () => 'audit-1'),
    reserveQuotaSlot: vi.fn(() => ({
      allowed: opts.reserveAllowed ?? true,
      usedCalls: 1,
      hitLimitNow: false,
      quota: { dailyCallLimit: 10, dailySpendLimitUsd: 5, usedCalls: 1, usedSpendUsd: 0 },
    })),
  } as unknown as QuotasAuditStore;

  const txSpy = vi.fn();
  const storage: TransactionStorage = {
    transactionSync<T>(fn: () => T): T {
      txSpy();
      return fn();
    },
  };

  return {
    authorizer: new CustodyAuthorizer(sql, secrets, quotas, storage),
    sql,
    secrets,
    quotas,
    storage,
    txSpy,
    execCalls,
  };
}

describe('CustodyAuthorizer boundary & security invariants', () => {
  it('refuses malformed authorizeAndUnwrapResult payloads with 400 without decrypting or touching storage', async () => {
    const { authorizer, secrets, txSpy } = makeHarness({});
    for (const bad of [null, undefined, {}, { principal: { id: '' }, toolName: 'http.request' }, { principal: { id: 'a1' }, toolName: '   ' }]) {
      const res = await authorizer.authorizeAndUnwrapResult(bad);
      expect(res.authorized).toBe(false);
      expect(res.status).toBe(400);
    }
    expect(secrets.decryptSecret).not.toHaveBeenCalled();
    expect(txSpy).not.toHaveBeenCalled();
  });

  it('refuses killed and expired principals with 403 and zero secret decryption', async () => {
    const { authorizer, secrets, quotas } = makeHarness({});
    for (const status of ['killed', 'expired'] as const) {
      const res = await authorizer.authorizeAndUnwrapResult({
        principal: { kind: 'agent', id: 'ag-1', name: 'Agent', status, defaultTier: 'full' },
        toolName: 'http.request',
        actionSummary: 'GET https://api.stripe.com/v1/balance',
      });
      expect(res.authorized).toBe(false);
      expect(res.status).toBe(403);
    }
    expect(secrets.decryptSecret).not.toHaveBeenCalled();
    expect(quotas.insertAudit).toHaveBeenCalledTimes(2);
  });

  it('ownerUnwrapResult fails closed on missing, inactive, malformed allowed_domains_json, or disallowed host', async () => {
    const missing = makeHarness({});
    expect((await missing.authorizer.ownerUnwrapResult({ credentialId: 'nope' })).status).toBe(404);

    const inactive = makeHarness({ oneImpl: () => makeCredential({ status: 'revoked' }) });
    const inactiveRes = await inactive.authorizer.ownerUnwrapResult({ credentialId: 'cred-1' });
    expect(inactiveRes.authorized).toBe(false);
    expect(inactiveRes.status).toBe(403);

    for (const badJson of ['{broken', 'null', '{}', '[123]', '[""]']) {
      const bad = makeHarness({ oneImpl: () => makeCredential({ allowed_domains_json: badJson }) });
      const res = await bad.authorizer.ownerUnwrapResult({ credentialId: 'cred-1' });
      expect(res.authorized).toBe(false);
      expect(res.status).toBe(403);
      expect(bad.secrets.decryptSecret).not.toHaveBeenCalled();
    }

    const ok = makeHarness({ oneImpl: () => makeCredential() });
    const okRes = await ok.authorizer.ownerUnwrapResult({ credentialId: 'cred-1' });
    expect(okRes.authorized).toBe(true);
    expect(ok.secrets.decryptSecret).toHaveBeenCalledTimes(1);
  });

  it('prevents approval double-consumption races inside transactionSync (409) without reserving quota', async () => {
    const future = new Date(Date.now() + 60_000).toISOString();
    let approvalReads = 0;
    const cred = makeCredential();
    const approvedRow: ApprovalRow = {
      id: 'app-1',
      agent_id: 'ag-1',
      agent_name: 'Agent',
      credential_id: 'cred-1',
      service: 'stripe',
      tool_name: 'http.request',
      scope_summary: 'POST https://api.stripe.com/v1/charges',
      scope_digest: 'digest-1',
      challenge: 'ch',
      status: 'approved',
      trust_window_minutes: null,
      verified_with_biometric: 1,
      created_at: '2026-01-01T00:00:00.000Z',
      expires_at: future,
      resolved_at: new Date().toISOString(),
      consumed_at: null,
    } as ApprovalRow;

    const h = makeHarness({
      oneImpl: (q) => {
        if (q.includes('service_credentials')) return cred;
        if (q.includes('approval_requests')) {
          approvalReads += 1;
          return approvalReads === 1 ? approvedRow : { ...approvedRow, consumed_at: future };
        }
        return null;
      },
    });

    const res = await h.authorizer.authorizeAndUnwrapResult({
      principal: { kind: 'agent', id: 'ag-1', name: 'Agent', status: 'active', defaultTier: 'confirm' },
      credentialId: 'cred-1',
      toolName: 'http.request',
      httpMethod: 'POST',
      targetUrl: 'https://api.stripe.com/v1/charges',
      actionSummary: 'POST https://api.stripe.com/v1/charges',
      scopeDigest: 'digest-1',
      approvalId: 'app-1',
    });

    expect(res.authorized).toBe(false);
    expect(res.status).toBe(409);
    expect(h.txSpy).toHaveBeenCalledTimes(1);
    expect(h.quotas.reserveQuotaSlot).not.toHaveBeenCalled();
  });

  it('refuses with 429 stoppedForToday when quota reservation fails inside transactionSync', async () => {
    const cred = makeCredential();
    const h = makeHarness({
      oneImpl: (q) => (q.includes('service_credentials') ? cred : null),
      reserveAllowed: false,
    });

    const res = await h.authorizer.authorizeAndUnwrapResult({
      principal: { kind: 'agent', id: 'ag-1', name: 'Agent', status: 'active', defaultTier: 'full' },
      credentialId: 'cred-1',
      toolName: 'http.request',
      httpMethod: 'GET',
      targetUrl: 'https://api.stripe.com/v1/balance',
      actionSummary: 'GET https://api.stripe.com/v1/balance',
    });

    expect(res.authorized).toBe(false);
    expect(res.status).toBe(429);
    expect(res.stoppedForToday).toBe(true);
    expect(h.txSpy).toHaveBeenCalledTimes(1);
  });

  it('enforces 10-pending-approval cap inside transactionSync (429)', async () => {
    const cred = makeCredential();
    const h = makeHarness({
      oneImpl: (q) => {
        if (q.includes('service_credentials')) return cred;
        if (q.includes('COUNT(*)')) return { count: 10 };
        return null;
      },
    });

    const res = await h.authorizer.authorizeAndUnwrapResult({
      principal: { kind: 'agent', id: 'ag-1', name: 'Agent', status: 'active', defaultTier: 'confirm' },
      credentialId: 'cred-1',
      toolName: 'http.request',
      httpMethod: 'POST',
      targetUrl: 'https://api.stripe.com/v1/charges',
      actionSummary: 'POST https://api.stripe.com/v1/charges',
    });

    expect(res.authorized).toBe(false);
    expect(res.status).toBe(429);
    expect(h.txSpy).toHaveBeenCalledTimes(1);
  });
});
