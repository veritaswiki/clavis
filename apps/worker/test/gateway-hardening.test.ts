import { runInDurableObject } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  CAPABILITY_API_TOOLS,
  bytesToBase64,
  decryptSymmetricShare,
  encryptSymmetricShare,
  utf8,
  type AgentConnectionCreatedDTO,
  type ApprovalRequestDTO,
  type CapabilityTokenCreatedDTO,
  type CustodyAuditEntryDTO,
  type GatewayInvokeResultDTO,
  type SecretShareDTO,
  type SecretSharePublicDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { ApprovalService } from '../src/durable/gateway/approvals';
import { CustodyAuthorizer } from '../src/durable/gateway/authorizer';
import { QuotasAuditStore } from '../src/durable/gateway/quotas-audit';
import type { SecretBox } from '../src/durable/gateway/secret-box';
import { executeCustodyMail } from '../src/lib/custody-tools';
import { DoSql } from '../src/lib/do-sql';
import {
  TEST_ORIGIN,
  TEST_SECRET,
  api,
  buildEmail,
  createIdentity,
  deliverEmail,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';
import {
  addMockRoute,
  createWebAuthnKeypair,
  installGatewayFetchMock,
  registerTestPasskey,
  resetMockRoutes,
  signWebAuthnAssertion,
} from './gateway-test-helpers';

describe('v0.1.2 AI Key-Custody Gateway Hardening (B1-B2, H1-H7)', () => {
  beforeEach(async () => {
    await resetState();
    resetMockRoutes();
    installGatewayFetchMock();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetMockRoutes();
  });

  it('blocks toolName spoofing (B1) and capability token bypass into Clavis Mail (B2)', async () => {
    const { cookie } = await seedOwner();
    await createIdentity(cookie, 'https://example.org', 'Mail ID');

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Linear',
          label: 'Linear API',
          ownerMode: 'shared',
          allowedDomains: ['api.linear.app'],
          allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
          secretValue: 'linear-demo-secret-123456',
        },
      }),
    );

    const readAgent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'ReadOnlyAgent', clientType: 'mcp', defaultTier: 'read' },
      }),
    );

    addMockRoute((url) => {
      if (url.startsWith('https://api.linear.app/')) {
        return new Response('{"ok":true}', { status: 200 });
      }
      return null;
    });

    // B1: Sending method=DELETE with spoofed toolName='credential.probe' must be refused (403)
    const spoofedDelete = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: readAgent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'DELETE',
        toolName: 'credential.probe',
        url: 'https://api.linear.app/issues/1',
      },
    });
    expect(spoofedDelete.status).toBe(403);

    // B2: Creating a capability token with '*' or 'mail.read' must fail validation (400)
    const wildCap = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Bad Wildcard Cap',
        credentialIds: [cred.id],
        allowedTools: ['*'],
        tier: 'full',
      },
    });
    expect(wildCap.status).toBe(400);

    const mailCap = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Bad Mail Cap',
        credentialIds: [cred.id],
        allowedTools: ['mail.read'],
        tier: 'read',
      },
    });
    expect(mailCap.status).toBe(400);

    // Valid API capability token (with full CAPABILITY_API_TOOLS including http.write -> H2)
    const validCapRes = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Scoped Full API Cap',
        credentialIds: [cred.id],
        allowedTools: [...CAPABILITY_API_TOOLS],
        tier: 'full',
        dailyCallLimit: 5,
      },
    });
    expect(validCapRes.status).toBe(201);
    const cap = await readJson<CapabilityTokenCreatedDTO>(validCapRes);

    // H2: Full proxy capability token can execute PATCH / DELETE (mapped to http.write)
    const capPatch = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: cap.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'PATCH',
        url: 'https://api.linear.app/issues/1',
        body: '{"title":"updated"}',
      },
    });
    expect(capPatch.status).toBe(200);

    // B2: Capability token tools/list hides mail tools and clavis_mail_read is refused
    const listToolsRes = await api('/mcp', {
      method: 'POST',
      bearer: cap.token,
      origin: null,
      body: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    expect(listToolsRes.status).toBe(200);
    const listed = await readJson<{ result: { tools: Array<{ name: string }> } }>(listToolsRes);
    expect(listed.result.tools.some((t) => t.name.startsWith('clavis_mail_'))).toBe(false);

    const mailReadRes = await api('/mcp', {
      method: 'POST',
      bearer: cap.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'clavis_mail_read', arguments: {} },
      },
    });
    expect(mailReadRes.status).toBe(200);
    const mailReadRpc = await readJson<{ result: { isError: boolean; content: Array<{ text: string }> } }>(
      mailReadRes,
    );
    expect(mailReadRpc.result.isError).toBe(true);
    expect(mailReadRpc.result.content[0].text).toMatch(/Capability tokens cannot access Clavis Mail/i);
  });

  it('enforces atomic quotas & failed-call accounting (H1), canonical tools (H2), header scrubbing & body cap (H3), and wrapped KEK at rest (H5)', async () => {
    const { cookie } = await seedOwner();
    const querySecret = 'query-demo-secret-987654321';

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'AcmeApi',
          label: 'Acme Query Key',
          ownerMode: 'shared',
          allowedDomains: ['api.acme.test'],
          allowedMethods: ['GET', 'DELETE'],
          authInjection: { mode: 'query', queryParam: 'api_key' },
          secretValue: querySecret,
        },
      }),
    );

    // H5: Verify gateway_kek_v1 in SQLite is wrapped, never raw plaintext base64
    const gwStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    const storedKek = await runInDurableObject(gwStub, async (_inst, state) => {
      const rows = state.storage.sql
        .exec("SELECT value FROM gateway_meta WHERE key = 'gateway_kek_v1'")
        .toArray() as Array<{ value: string }>;
      return rows[0]?.value ?? '';
    });
    expect(storedKek.startsWith('wrapped:v2:')).toBe(true);

    // H2: Legacy invalid tool names rejected on PUT /quotas; canonical http.write accepted
    const badQuota = await api('/api/v1/gateway/quotas', {
      method: 'PUT',
      cookie,
      body: { credentialId: cred.id, toolName: 'http.delete', dailyCallLimit: 2 },
    });
    expect(badQuota.status).toBe(400);

    const goodQuota = await api('/api/v1/gateway/quotas', {
      method: 'PUT',
      cookie,
      body: { credentialId: cred.id, toolName: 'http.get', dailyCallLimit: 2 },
    });
    expect(goodQuota.status).toBe(200);

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'BurstAgent', clientType: 'mcp', defaultTier: 'full' },
      }),
    );

    let failNext = false;
    addMockRoute((url) => {
      if (url.startsWith('https://api.acme.test/redirect')) {
        return new Response('moved', {
          status: 302,
          headers: {
            location: `https://api.acme.test/v2?api_key=${encodeURIComponent(querySecret)}`,
            'content-type': 'text/plain',
          },
        });
      }
      if (url.startsWith('https://api.acme.test/huge')) {
        return new Response('A'.repeat(650 * 1024), { status: 200 });
      }
      if (url.startsWith('https://api.acme.test/burst')) {
        if (failNext) {
          throw new Error('upstream network reset');
        }
        return new Response('{"ok":true}', { status: 200 });
      }
      return null;
    });

    // H3: Redirect Location header must scrub query secret, and huge body must truncate at 512 KB
    const redirRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.acme.test/redirect' },
    });
    expect(redirRes.status).toBe(200);
    const redirBody = await readJson<GatewayInvokeResultDTO>(redirRes);
    expect(redirBody.headers?.location).toContain('[REDACTED_BY_CLAVIS]');
    expect(redirBody.headers?.location).not.toContain(querySecret);
    expect(redirBody.redactedSecretsCount).toBeGreaterThanOrEqual(1);

    const hugeRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.acme.test/huge' },
    });
    expect(hugeRes.status).toBe(200);
    const hugeBody = await readJson<GatewayInvokeResultDTO>(hugeRes);
    expect(hugeBody.body).toContain('[TRUNCATED_BY_CLAVIS]');
    expect((hugeBody.body ?? '').length).toBeLessThan(540 * 1024);

    // Quota (2/2) is now tripped -> next call returns 429
    const tripped = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.acme.test/burst' },
    });
    expect(tripped.status).toBe(429);

    // M7/H1: Reset quota, then verify failed upstream call STILL consumes a slot and concurrent burst cannot overshoot
    const resetRes = await api('/api/v1/gateway/quotas/reset', {
      method: 'POST',
      cookie,
      body: { credentialId: cred.id, toolName: 'http.get' },
    });
    expect(resetRes.status).toBe(200);

    failNext = true;
    const failedCall = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.acme.test/burst' },
    });
    expect(failedCall.status).toBe(502);

    // Only 1 slot remains (2 - 1 failed); fire 4 concurrent requests — strictly 1 succeeds, 3 hit 429
    failNext = false;
    const burst = await Promise.all(
      Array.from({ length: 4 }, () =>
        api('/api/v1/gateway/invoke', {
          method: 'POST',
          bearer: agent.token,
          origin: null,
          body: { credentialId: cred.id, method: 'GET', url: 'https://api.acme.test/burst' },
        }),
      ),
    );
    const statuses = burst.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 429, 429, 429]);
  });

  it('enforces H6 (query/body approval digest, signCount downgrade, passkey challenge & delete re-auth) and H7 (kill switch revocation)', async () => {
    const { cookie } = await seedOwner();

    // H6: Passkey registration without valid challenge fails (400)
    const bogusKey = await createWebAuthnKeypair();
    const badReg = await api('/api/v1/gateway/webauthn/credentials', {
      method: 'POST',
      cookie,
      body: {
        credentialId: bogusKey.credentialId,
        label: 'Unchallenged',
        publicKeySpki: bogusKey.publicKeySpki,
        challengeId: crypto.randomUUID(),
        clientDataJSON: bytesToBase64(utf8('{}')),
      },
    });
    expect(badReg.status).toBe(400);

    const passkey = await registerTestPasskey(cookie, 'Primary Touch ID');

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Stripe',
          label: 'Stripe Prod',
          ownerMode: 'shared',
          allowedDomains: ['api.stripe.com'],
          allowedMethods: ['GET', 'POST'],
          secretValue: 'stripe-demo-secret-123456',
        },
      }),
    );

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'BillingBot', clientType: 'hybrid', defaultTier: 'confirm' },
      }),
    );

    // Create pending approval bound to ?mode=test and {"amount":100}
    const p1Res = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.stripe.com/v1/charges?mode=test',
        body: '{"amount":100}',
      },
    });
    expect(p1Res.status).toBe(202);
    const p1 = await readJson<GatewayInvokeResultDTO>(p1Res);
    const approval1 = p1.approval!;

    // Approve with signCount=5
    const assert1 = await signWebAuthnAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: approval1.challenge,
      origin: TEST_ORIGIN,
      rpId: 'clavis.test',
      flags: 0x05,
      signCount: 5,
    });
    const res1 = await api(`/api/v1/gateway/approvals/${approval1.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion: assert1 },
    });
    expect(res1.status).toBe(200);

    addMockRoute((url) => {
      if (url.startsWith('https://api.stripe.com/')) {
        return new Response('{"id":"ch_1"}', { status: 200 });
      }
      return null;
    });

    // H6: Different query param must NOT match approval1
    const diffQuery = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.stripe.com/v1/charges?mode=live',
        body: '{"amount":100}',
        approvalId: approval1.id,
      },
    });
    expect(diffQuery.status).toBe(202);

    // H6: Different body must NOT match approval1
    const diffBody = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.stripe.com/v1/charges?mode=test',
        body: '{"amount":99999}',
        approvalId: approval1.id,
      },
    });
    expect(diffBody.status).toBe(202);
    const p2 = await readJson<GatewayInvokeResultDTO>(diffBody);

    // Exact match succeeds
    const exact = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.stripe.com/v1/charges?mode=test',
        body: '{"amount":100}',
        approvalId: approval1.id,
      },
    });
    expect(exact.status).toBe(200);

    // H6: signCount downgrade to 0 after signCount=5 must fail (403)
    const zeroDowngrade = await signWebAuthnAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: p2.approval!.challenge,
      origin: TEST_ORIGIN,
      rpId: 'clavis.test',
      flags: 0x05,
      signCount: 0,
    });
    const downgradeRes = await api(`/api/v1/gateway/approvals/${p2.approval!.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion: zeroDowngrade },
    });
    expect(downgradeRes.status).toBe(403);

    // Approve p2 with signCount=6 + 30-min trust window, then create a new pending approval p3
    const assert2 = await signWebAuthnAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: p2.approval!.challenge,
      origin: TEST_ORIGIN,
      rpId: 'clavis.test',
      flags: 0x05,
      signCount: 6,
    });
    const res2 = await api(`/api/v1/gateway/approvals/${p2.approval!.id}/resolve`, {
      method: 'POST',
      cookie,
      body: {
        decision: 'approve',
        trustWindowMinutes: 30,
        trustWindowScope: 'read_only',
        assertion: assert2,
      },
    });
    expect(res2.status).toBe(200);

    const p3Res = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.stripe.com/v1/refunds',
        body: '{"charge":"ch_1"}',
      },
    });
    expect(p3Res.status).toBe(202);
    const p3 = await readJson<GatewayInvokeResultDTO>(p3Res);

    // H7: Kill Switch blocks /agent/status, /approvals/:id/status, /mcp, and revokes trust windows + pending approvals
    const killRes = await api(`/api/v1/gateway/agents/${agent.id}/kill`, {
      method: 'POST',
      cookie,
      body: { killed: true },
    });
    expect(killRes.status).toBe(200);

    expect(
      (await api('/api/v1/gateway/agent/status', { bearer: agent.token, origin: null })).status,
    ).toBe(403);
    expect(
      (
        await api(`/api/v1/gateway/approvals/${p3.approval!.id}/status`, {
          bearer: agent.token,
          origin: null,
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await api('/mcp', {
          method: 'POST',
          bearer: agent.token,
          origin: null,
          body: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
        })
      ).status,
    ).toBe(403);

    // Un-kill agent: previously open approval must be refused and trust window must be gone
    await api(`/api/v1/gateway/agents/${agent.id}/kill`, {
      method: 'POST',
      cookie,
      body: { killed: false },
    });
    const statusAfterUnkill = await readJson<{ approval: ApprovalRequestDTO }>(
      await api(`/api/v1/gateway/approvals/${p3.approval!.id}/status`, {
        bearer: agent.token,
        origin: null,
      }),
    );
    expect(statusAfterUnkill.approval.status).toBe('refused');

    const getAfterRevokedWindow = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.stripe.com/v1/charges' },
    });
    expect(getAfterRevokedWindow.status).toBe(202);

    // H6: Passkey deletion without re-auth fails (403); succeeds with owner master passphrase
    const unauthDel = await api(`/api/v1/gateway/webauthn/credentials/${passkey.id}`, {
      method: 'DELETE',
      cookie,
      body: {},
    });
    expect(unauthDel.status).toBe(403);

    const wrongPassDel = await api(`/api/v1/gateway/webauthn/credentials/${passkey.id}`, {
      method: 'DELETE',
      cookie,
      body: { ownerPassphrase: 'wrong-passphrase-value' },
    });
    expect(wrongPassDel.status).toBe(403);

    const auditBeforeDel = await readJson<{ items: Array<{ event: string }> }>(
      await api('/api/v1/audit', { cookie }),
    );
    const loginCountBefore = auditBeforeDel.items.filter((e) => e.event === 'auth.login').length;

    const okPassDel = await api(`/api/v1/gateway/webauthn/credentials/${passkey.id}`, {
      method: 'DELETE',
      cookie,
      body: { ownerPassphrase: TEST_SECRET },
    });
    expect(okPassDel.status).toBe(200);
    expect(okPassDel.headers.get('set-cookie')).toBeNull();

    const auditAfterDel = await readJson<{ items: Array<{ event: string }> }>(
      await api('/api/v1/audit', { cookie }),
    );
    expect(auditAfterDel.items.filter((e) => e.event === 'auth.login')).toHaveLength(loginCountBefore);
  });

  it('does not burn daily quota or consume approval when decryptSecret fails, and commits atomically inside transactionSync on success', async () => {
    const { cookie } = await seedOwner();

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'AtomicApi',
          label: 'Atomic Key',
          ownerMode: 'shared',
          allowedDomains: ['api.atomic.test'],
          allowedMethods: ['POST'],
          secretValue: 'atomic-demo-secret-123456',
        },
      }),
    );

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'AtomicAgent', clientType: 'mcp', defaultTier: 'confirm' },
      }),
    );

    const pendingRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.atomic.test/v1/jobs',
        body: '{"job":"run"}',
      },
    });
    expect(pendingRes.status).toBe(202);
    const pending = await readJson<GatewayInvokeResultDTO>(pendingRes);
    const approvalId = pending.approval!.id;
    const approvalToolName = pending.approval!.toolName;

    const quotaRes = await api('/api/v1/gateway/quotas', {
      method: 'PUT',
      cookie,
      body: { credentialId: cred.id, toolName: approvalToolName, dailyCallLimit: 1 },
    });
    expect(quotaRes.status).toBe(200);

    const approveRes = await api(`/api/v1/gateway/approvals/${approvalId}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve' },
    });
    expect(approveRes.status).toBe(200);

    const gwStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    const outcome = await runInDurableObject(gwStub, async (_inst, state) => {
      const sql = new DoSql(state.storage.sql);
      const quotas = new QuotasAuditStore(sql);
      let txCount = 0;
      const spiedStorage = {
        transactionSync: <T>(fn: () => T): T => {
          txCount += 1;
          return state.storage.transactionSync(fn);
        },
      };

      let failDecrypt = true;
      const mockSecrets = {
        decryptSecret: async () => {
          if (failDecrypt) {
            throw new Error('missing GATEWAY_KEK');
          }
          return 'atomic-demo-secret-123456';
        },
      } as unknown as SecretBox;

      const authorizer = new CustodyAuthorizer(sql, mockSecrets, quotas, spiedStorage);
      const approvalRow = sql.one<{ scope_summary: string; scope_digest: string | null }>(
        'SELECT scope_summary, scope_digest FROM approval_requests WHERE id = ?',
        approvalId,
      )!;

      const authorizeInput = {
        principal: {
          kind: 'agent' as const,
          id: agent.id,
          name: agent.name,
          status: 'active' as const,
          defaultTier: 'confirm' as const,
        },
        credentialId: cred.id,
        service: 'AtomicApi',
        toolName: approvalToolName,
        httpMethod: 'POST',
        targetUrl: 'https://api.atomic.test/v1/jobs',
        actionSummary: approvalRow.scope_summary,
        scopeDigest: approvalRow.scope_digest,
        approvalId,
      };

      let decryptError = '';
      let firstCallResult: unknown = null;
      try {
        firstCallResult = await authorizer.authorizeAndUnwrapResult(authorizeInput);
      } catch (err) {
        decryptError = err instanceof Error ? err.message : String(err);
      }

      const usageAfterFail =
        sql.one<{ calls_used: number }>(
          'SELECT calls_used FROM tool_usage WHERE credential_id = ? AND tool_name = ?',
          cred.id,
          approvalToolName,
        )?.calls_used ?? 0;
      const consumedAfterFail =
        sql.one<{ consumed_at: string | null }>(
          'SELECT consumed_at FROM approval_requests WHERE id = ?',
          approvalId,
        )?.consumed_at ?? null;
      const lastUsedAfterFail =
        sql.one<{ last_used_at: string | null }>(
          'SELECT last_used_at FROM service_credentials WHERE id = ?',
          cred.id,
        )?.last_used_at ?? null;
      const txCountAfterFail = txCount;

      failDecrypt = false;
      const successResult = await authorizer.authorizeAndUnwrapResult(authorizeInput);

      const usageAfterOk =
        sql.one<{ calls_used: number }>(
          'SELECT calls_used FROM tool_usage WHERE credential_id = ? AND tool_name = ?',
          cred.id,
          approvalToolName,
        )?.calls_used ?? 0;
      const consumedAfterOk =
        sql.one<{ consumed_at: string | null }>(
          'SELECT consumed_at FROM approval_requests WHERE id = ?',
          approvalId,
        )?.consumed_at ?? null;
      const lastUsedAfterOk =
        sql.one<{ last_used_at: string | null }>(
          'SELECT last_used_at FROM service_credentials WHERE id = ?',
          cred.id,
        )?.last_used_at ?? null;

      return {
        firstCallResult,
        decryptError,
        txCountAfterFail,
        usageAfterFail,
        consumedAfterFail,
        lastUsedAfterFail,
        successAuthorized: successResult.authorized,
        successSecret: successResult.authorized ? successResult.secretValue : null,
        txCountAfterOk: txCount,
        usageAfterOk,
        consumedAfterOk,
        lastUsedAfterOk,
      };
    });

    expect(outcome.decryptError).toContain('missing GATEWAY_KEK');
    expect(outcome.txCountAfterFail).toBe(0);
    expect(outcome.usageAfterFail).toBe(0);
    expect(outcome.consumedAfterFail).toBeNull();
    expect(outcome.lastUsedAfterFail).toBeNull();
    expect(outcome.successAuthorized).toBe(true);
    expect(outcome.successSecret).toBe('atomic-demo-secret-123456');
    expect(outcome.txCountAfterOk).toBe(1);
    expect(outcome.usageAfterOk).toBe(1);
    expect(outcome.consumedAfterOk).not.toBeNull();
    expect(outcome.lastUsedAfterOk).not.toBeNull();
  });

  it('commits ApprovalService.resolveApproval status and trust window atomically inside transactionSync', async () => {
    const { cookie } = await seedOwner();

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'TrustApi',
          label: 'Trust Key',
          ownerMode: 'shared',
          allowedDomains: ['api.trust.test'],
          allowedMethods: ['POST'],
          secretValue: 'trust-demo-secret-123456',
        },
      }),
    );

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'TrustAgent', clientType: 'mcp', defaultTier: 'confirm' },
      }),
    );

    const pendingRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        credentialId: cred.id,
        method: 'POST',
        url: 'https://api.trust.test/v1/actions',
        body: '{"action":"go"}',
      },
    });
    expect(pendingRes.status).toBe(202);
    const pending = await readJson<GatewayInvokeResultDTO>(pendingRes);
    const approvalId = pending.approval!.id;

    const gwStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    const outcome = await runInDurableObject(gwStub, async (_inst, state) => {
      const sql = new DoSql(state.storage.sql);
      let txCount = 0;
      const spiedStorage = {
        transactionSync: <T>(fn: () => T): T => {
          txCount += 1;
          return state.storage.transactionSync(fn);
        },
      };

      const approvals = new ApprovalService(sql, env, spiedStorage);
      const res = await approvals.resolveApproval(approvalId, {
        decision: 'approve',
        trustWindowMinutes: 20,
        trustWindowScope: 'read_only',
      });
      const body = (await res.json()) as {
        approval: ApprovalRequestDTO;
        trustWindow: { id: string; scope: string } | null;
      };
      const dbApproval = sql.one<{ status: string; trust_window_minutes: number | null }>(
        'SELECT status, trust_window_minutes FROM approval_requests WHERE id = ?',
        approvalId,
      );
      const dbTrustWindows = sql.all<{ id: string; scope: string }>(
        'SELECT id, scope FROM trust_windows WHERE agent_id = ? AND credential_id = ?',
        agent.id,
        cred.id,
      );

      return {
        status: res.status,
        txCount,
        bodyApprovalStatus: body.approval.status,
        bodyTrustWindowScope: body.trustWindow?.scope ?? null,
        dbApproval,
        dbTrustWindows,
      };
    });

    expect(outcome.status).toBe(200);
    expect(outcome.txCount).toBe(1);
    expect(outcome.bodyApprovalStatus).toBe('approved');
    expect(outcome.bodyTrustWindowScope).toBe('read_only');
    expect(outcome.dbApproval).toEqual({ status: 'approved', trust_window_minutes: 20 });
    expect(outcome.dbTrustWindows).toHaveLength(1);
    expect(outcome.dbTrustWindows[0].scope).toBe('read_only');
  });
});
