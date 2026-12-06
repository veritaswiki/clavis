import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import type {
  AgentConnectionCreatedDTO,
  ApprovalRequestDTO,
  AuditEntryDTO,
  IdentityLookupDTO,
  MailDetailDTO,
  ServiceCredentialDTO,
  TraceSenderDTO,
} from '@clavis/shared';
import type { InboundMailRecord } from '../src/email/types';
import {
  getAccountStub,
  getGatewayStub,
  getIdentityStub,
  getVaultStub,
} from '../src/lib/account';
import { DoSql } from '../src/lib/do-sql';
import { api, createIdentity, env, readJson, resetState, seedOwner } from './helpers';

function makeMailRecord(
  identityId: string,
  alias: string,
  overrides: Partial<InboundMailRecord> = {},
): InboundMailRecord {
  return {
    id: crypto.randomUUID(),
    identityId,
    messageIdHash: `hash-${crypto.randomUUID()}`,
    rfcMessageId: `<${crypto.randomUUID()}@github.com>`,
    fromAddress: 'security@github.com',
    fromName: 'GitHub Security',
    replyTo: null,
    toAddress: alias,
    subject: 'Wave 3C detail test',
    receivedAt: '2026-06-03T10:00:00.000Z',
    auth: {
      present: true,
      trusted: true,
      authservId: 'mx.cloudflare.net',
      spf: 'pass',
      spfDomain: 'github.com',
      dkim: 'pass',
      dkimDomain: 'github.com',
      dmarc: 'pass',
      dmarcDomain: 'github.com',
      untrustedHeaderCount: 0,
      raw: null,
    },
    trust: 'verified',
    senderAlignment: 'aligned',
    otpCode: null,
    otpConfidence: null,
    links: [],
    attachments: [],
    r2Key: `mail/${identityId}/${crypto.randomUUID()}.eml`,
    imagesKey: null,
    size: 320,
    snippet: 'Wave 3C detail snippet',
    hasHtml: false,
    textBody: 'Full plain text body for Wave 3C',
    ...overrides,
  };
}

describe('Wave 3C DO RPC zero-out coverage', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('AccountDO: listAuditRpc, createRealtimeTicketRpc, and lookupIdentityRpc match fetch() and fail closed', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);

    // listAuditRpc limit clamping & parity with GET /audit
    await account.recordAuditRpc({ event: 'w3c.audit_a', actor: 'owner' });
    await account.recordAuditRpc({ event: 'w3c.audit_b', actor: 'owner' });
    const auditRpc = await account.listAuditRpc(2);
    const auditFetch = await readJson<AuditEntryDTO[]>(
      await account.fetch('https://do/audit?limit=2'),
    );
    expect(auditRpc).toEqual(auditFetch);
    expect(auditRpc.length).toBe(2);

    // createRealtimeTicketRpc -> consumable once via consumeRealtimeTicketRpc
    const ticket = await account.createRealtimeTicketRpc();
    expect(ticket.ticket.length).toBeGreaterThanOrEqual(24);
    expect(Date.parse(ticket.expiresAt)).toBeGreaterThan(Date.now());
    expect(await account.consumeRealtimeTicketRpc(ticket.ticket)).toEqual({ ok: true });
    expect(await account.consumeRealtimeTicketRpc(ticket.ticket)).toEqual({ ok: false });

    // lookupIdentityRpc fail-closed + exact / registrable / none parity
    expect(await account.lookupIdentityRpc('', 'github.com')).toEqual({
      ok: false,
      error: 'origin and registrableDomain are required',
    });
    expect(await account.lookupIdentityRpc('https://github.com', '')).toEqual({
      ok: false,
      error: 'origin and registrableDomain are required',
    });

    const noneRpc = await account.lookupIdentityRpc('https://github.com', 'github.com');
    expect(noneRpc).toEqual({ ok: true, match: 'none', identity: null });

    const created = await createIdentity(cookie, 'https://github.com', 'GitHub');
    const exactRpc = await account.lookupIdentityRpc('https://github.com', 'github.com');
    const exactFetch = await readJson<IdentityLookupDTO>(
      await account.fetch('https://do/identities/lookup?origin=https%3A%2F%2Fgithub.com&registrableDomain=github.com'),
    );
    expect({ match: exactRpc.match, identity: exactRpc.identity }).toEqual(exactFetch);
    expect(exactRpc.match).toBe('exact');
    expect(exactRpc.identity?.id).toBe(created.id);

    const siblingRpc = await account.lookupIdentityRpc('https://gist.github.com', 'github.com');
    expect(siblingRpc.ok).toBe(true);
    expect(siblingRpc.match).toBe('registrable');
    expect(siblingRpc.identity?.id).toBe(created.id);
  });

  it('GatewayDO: getApprovalRpc matches GET /approvals/:id and fails closed on missing/blank id', async () => {
    const { cookie } = await seedOwner();
    const gateway = getGatewayStub(env);

    expect(await gateway.getApprovalRpc('')).toBeNull();
    expect(await gateway.getApprovalRpc(null as unknown as string)).toBeNull();
    expect(await gateway.getApprovalRpc(crypto.randomUUID())).toBeNull();
    expect((await gateway.fetch(`https://do/approvals/${crypto.randomUUID()}`)).status).toBe(404);

    // Trigger a pending approval via confirm tier
    const credRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'Stripe',
        groupName: 'payments',
        label: 'Stripe Test',
        ownerMode: 'shared',
        allowedDomains: ['api.stripe.com'],
        allowedMethods: ['POST'],
        authInjection: { mode: 'bearer', envVarName: 'STRIPE_API_KEY' },
        secretValue: 'wave3c-stripe-test-secret-0123456789',
      },
    });
    expect(credRes.status).toBe(201);
    const cred = await readJson<ServiceCredentialDTO>(credRes);

    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'Wave3C Agent', clientType: 'mcp', expiresInDays: 7, defaultTier: 'confirm' },
    });
    expect(agentRes.status).toBe(201);
    const agent = await readJson<AgentConnectionCreatedDTO>(agentRes);
    const auth = await gateway.authenticateTokenRpc(agent.token);
    expect(auth.valid).toBe(true);

    const authz = await gateway.authorizeAndUnwrapRpc({
      principal: auth.principal!,
      credentialId: cred.id,
      service: 'Stripe',
      connectorFamily: 'api',
      toolName: 'http.request',
      httpMethod: 'POST',
      targetUrl: 'https://api.stripe.com/v1/charges',
      allowLocalhostHttp: false,
      actionSummary: 'Create charge',
      targetHost: 'api.stripe.com',
      needSecret: true,
    });
    expect(authz.authorized).toBe(false);
    expect(authz.outcome).toBe('pending_approval');
    expect(authz.approval?.id).toBeTruthy();

    const approvalId = authz.approval!.id;
    const rpcApproval = await gateway.getApprovalRpc(approvalId);
    const fetchApproval = await readJson<ApprovalRequestDTO>(
      await gateway.fetch(`https://do/approvals/${encodeURIComponent(approvalId)}`),
    );
    expect(rpcApproval).toEqual(fetchApproval);
    expect(rpcApproval?.id).toBe(approvalId);
    expect(rpcApproval?.status).toBe('pending');
  });

  it('VaultDO: resetLegacyMigrationRpc clears settled flag and per-identity import marker', async () => {
    const vault = getVaultStub(env);
    const identityId = crypto.randomUUID();

    // Mark migration complete + record legacy_imports row
    expect((await vault.fetch('https://do/native/legacy-complete', { method: 'POST' })).status).toBe(200);
    await runInDurableObject(vault, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      db.exec(
        'INSERT OR REPLACE INTO legacy_imports (identity_id, imported_at) VALUES (?, ?)',
        identityId,
        '2026-06-03T00:00:00.000Z',
      );
      expect(db.getMeta('vault_meta', 'legacy_migration_complete')).toBe('1');
    });

    expect(await vault.resetLegacyMigrationRpc(identityId)).toEqual({ ok: true });

    await runInDurableObject(vault, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      expect(db.getMeta('vault_meta', 'legacy_migration_complete')).toBeNull();
      const row = db.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM legacy_imports WHERE identity_id = ?',
        identityId,
      );
      expect(row?.count).toBe(0);
    });
  });

  it('IdentityDO: getMailRpc and traceSendersRpc match fetch() and fail closed', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const created = await createIdentity(cookie, 'https://github.com', 'GitHub');
    const stub = getIdentityStub(env, created.id);

    // Fail-closed getMailRpc on blank/unknown id
    expect(await stub.getMailRpc('')).toEqual({
      ok: false,
      status: 400,
      code: 'invalid_request',
      error: 'Message id is required',
    });
    const missingId = crypto.randomUUID();
    expect(await stub.getMailRpc(missingId)).toEqual({
      ok: false,
      status: 404,
      code: 'mail_not_found',
      error: 'Message not found',
    });
    expect((await stub.fetch(`https://do/mail/${missingId}`)).status).toBe(404);
    expect(await stub.traceSendersRpc()).toEqual([]);

    // Insert a message and verify getMailRpc & traceSendersRpc parity
    const msg = makeMailRecord(created.id, created.alias);
    expect((await stub.insertMailRpc(msg)).ok).toBe(true);

    const detailRpc = await stub.getMailRpc(msg.id);
    const detailFetch = await readJson<MailDetailDTO & { attachmentsIndexed: boolean }>(
      await stub.fetch(`https://do/mail/${encodeURIComponent(msg.id)}`),
    );
    expect(detailRpc.ok).toBe(true);
    expect(detailRpc.detail).toEqual(detailFetch);
    expect(detailRpc.detail?.textBody).toBe('Full plain text body for Wave 3C');

    const traceRpc = await stub.traceSendersRpc();
    const traceFetch = await readJson<TraceSenderDTO[]>(await stub.fetch('https://do/trace'));
    expect(traceRpc).toEqual(traceFetch);
    expect(traceRpc.length).toBe(1);
    expect(traceRpc[0].address).toBe('security@github.com');
  });
});
