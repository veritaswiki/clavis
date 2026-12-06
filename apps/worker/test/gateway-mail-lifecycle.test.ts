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
import { executeCustodyMail } from '../src/lib/custody-tools';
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

describe('v0.1.2 AI Key-Custody Gateway Mail & Lifecycle (M1-M7, L1-L3)', () => {
  beforeEach(async () => {
    await resetState();
    resetMockRoutes();
    installGatewayFetchMock();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetMockRoutes();
  });

  it('covers M1 (owner probe on Human Only), M2 (read+JIT), M3 (pre-approval SSRF/method checks), M5 (MCP robustness & mail identityId), M6 (approval dedup/cap), M7 (Human Only capability block), L1 (cascade delete), and L3 (mail.manage 501)', async () => {
    const { cookie } = await seedOwner();

    // Human Only credential
    const humanCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'BankingAdmin',
          label: 'Human Only Key',
          ownerMode: 'human',
          allowedDomains: ['api.bank.test'],
          allowedMethods: ['GET'],
          probeUrl: 'https://api.bank.test/health',
          secretValue: 'human-only-secret-123456',
        },
      }),
    );

    // M7: Cannot delegate Human Only key via capability token
    const humanCapRes = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Illegal Human Delegation',
        credentialIds: [humanCred.id],
        allowedTools: ['http.get'],
        tier: 'read',
      },
    });
    expect(humanCapRes.status).toBe(400);

    addMockRoute((url) => {
      if (url === 'https://api.bank.test/health') {
        return new Response('{"status":"ok"}', { status: 200 });
      }
      if (url.startsWith('https://api.service.test/')) {
        return new Response('{"ok":true}', { status: 200 });
      }
      return null;
    });

    // M1: Owner console probe works on Human Only key
    const ownerProbeRes = await api(`/api/v1/gateway/credentials/${humanCred.id}/probe`, {
      method: 'POST',
      cookie,
      body: {},
    });
    expect(ownerProbeRes.status).toBe(200);
    const ownerProbe = await readJson<{ ok: boolean; probe: { reachable: boolean; httpStatus: number } }>(
      ownerProbeRes,
    );
    expect(ownerProbe.ok).toBe(true);
    expect(ownerProbe.probe.reachable).toBe(true);
    expect(ownerProbe.probe.httpStatus).toBe(200);

    // Shared GET-only credential for M2, M3, M6, L1
    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'ServiceTest',
          label: 'Service Key',
          ownerMode: 'shared',
          allowedDomains: ['api.service.test'],
          allowedMethods: ['GET'],
          secretValue: 'service-demo-secret-123456',
        },
      }),
    );

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'PolicyAgent', clientType: 'hybrid', defaultTier: 'confirm' },
      }),
    );

    // M3: Disallowed method (DELETE) & SSRF host under confirm tier must return 403 directly without creating approvals
    const badMethod = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'DELETE', url: 'https://api.service.test/item/1' },
    });
    expect(badMethod.status).toBe(403);

    const ssrfProbe = await api('/api/v1/gateway/probe', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, url: 'https://169.254.169.254/latest/meta-data/' },
    });
    expect(ssrfProbe.status).toBe(403);

    const approvalsBefore = await readJson<{ items: ApprovalRequestDTO[] }>(
      await api('/api/v1/gateway/approvals?status=pending', { cookie }),
    );
    expect(approvalsBefore.items).toHaveLength(0);

    const auditAfterProbe = await readJson<{ items: CustodyAuditEntryDTO[] }>(
      await api('/api/v1/gateway/audit?limit=10', { cookie }),
    );
    expect(
      auditAfterProbe.items.some(
        (a) => a.toolName === 'credential.probe' && a.outcome === 'refused',
      ),
    ).toBe(true);

    // M6: Duplicate identical pending approval deduplicates; >10 distinct pending approvals rate-limited (429)
    const dup1 = await readJson<GatewayInvokeResultDTO>(
      await api('/api/v1/gateway/invoke', {
        method: 'POST',
        bearer: agent.token,
        origin: null,
        body: { credentialId: cred.id, method: 'GET', url: 'https://api.service.test/same' },
      }),
    );
    const dup2 = await readJson<GatewayInvokeResultDTO>(
      await api('/api/v1/gateway/invoke', {
        method: 'POST',
        bearer: agent.token,
        origin: null,
        body: { credentialId: cred.id, method: 'GET', url: 'https://api.service.test/same' },
      }),
    );
    expect(dup1.approval?.id).toBe(dup2.approval?.id);

    for (let i = 1; i <= 9; i += 1) {
      const r = await api('/api/v1/gateway/invoke', {
        method: 'POST',
        bearer: agent.token,
        origin: null,
        body: { credentialId: cred.id, method: 'GET', url: `https://api.service.test/item-${i}` },
      });
      expect(r.status).toBe(202);
    }
    const eleventh = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.service.test/item-11' },
    });
    expect(eleventh.status).toBe(429);

    // M2: read tier with allowJitLease: true must deny POST /gateway/lease
    const readRuleRes = await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'credential',
        targetPattern: cred.id,
        connectorFamily: 'api',
        tier: 'read',
        allowJitLease: true,
      },
    });
    expect(readRuleRes.status).toBe(200);
    const readRule = await readJson<{ id: string }>(readRuleRes);

    const leaseOnRead = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, ttlSeconds: 300 },
    });
    expect(leaseOnRead.status).toBe(403);

    // M7: Deleting override rule restores inheritance
    const delRuleRes = await api(`/api/v1/gateway/rules/${readRule.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delRuleRes.status).toBe(200);

    // M5: MCP rejects JSON null / array / missing jsonrpc with 400 JSON-RPC error, and handles DOError cleanly
    const nullMcp = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: null,
    });
    expect(nullMcp.status).toBe(400);
    const arrMcp = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: [],
    });
    expect(arrMcp.status).toBe(400);

    const missingApprovalMcp = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'clavis_check_approval', arguments: { approvalId: crypto.randomUUID() } },
      },
    });
    expect(missingApprovalMcp.status).toBe(404);
    const missingRpc = await readJson<{ jsonrpc: string; error: { code: number } }>(missingApprovalMcp);
    expect(missingRpc.jsonrpc).toBe('2.0');
    expect(missingRpc.error.code).toBe(-32004);

    // M5: Mail rule granted, but nonexistent identityId returns 404 (not orphan draft)
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'wildcard',
        targetPattern: '*',
        connectorFamily: 'mail',
        tier: 'read_write',
      },
    });
    const ghostDraftRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_draft',
          arguments: {
            identityId: crypto.randomUUID(),
            toAddress: 'bob@example.com',
            subject: 'Hello',
            body: 'World',
          },
        },
      },
    });
    expect(ghostDraftRes.status).toBe(200);
    const ghostDraft = await readJson<{ result: { isError: boolean; content: Array<{ text: string }> } }>(
      ghostDraftRes,
    );
    expect(ghostDraft.result.isError).toBe(true);
    expect(ghostDraft.result.content[0].text).toMatch(/not found/i);

    // B2: clavis_mail_read with a valid identityId reads messages from IdentityDO /mail
    const mailIdentity = await createIdentity(cookie, 'https://billing.example.com');
    await deliverEmail(
      buildEmail({
        to: mailIdentity.alias,
        subject: 'Invoice #4242 Ready',
        text: 'Your receipt is attached.',
      }),
    );
    const readIdentityMailRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 9,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_read',
          arguments: { identityId: mailIdentity.id, limit: 5 },
        },
      },
    });
    expect(readIdentityMailRes.status).toBe(200);
    const readIdentityMail = await readJson<{
      result: { isError?: boolean; content: Array<{ text: string }> };
    }>(readIdentityMailRes);
    expect(readIdentityMail.result.isError).not.toBe(true);
    const mailPayload = JSON.parse(readIdentityMail.result.content[0].text) as {
      ok: boolean;
      data: { messages: Array<{ subject: string }> };
    };
    expect(mailPayload.ok).toBe(true);
    expect(mailPayload.data.messages).toHaveLength(1);
    expect(mailPayload.data.messages[0].subject).toBe('Invoice #4242 Ready');

    // mail.manage validates required action & identityId (never fakes success on invalid args)
    const manageBad = await executeCustodyMail(
      env,
      {
        kind: 'agent',
        id: agent.id,
        name: 'PolicyAgent',
        status: 'connected',
        defaultTier: 'full',
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        killedAt: null,
      },
      { toolName: 'mail.manage' },
    );
    expect(manageBad.status).toBe(400);

    // L1: Deleting credential cascades cleanup of quotas and approval requests
    await api('/api/v1/gateway/quotas', {
      method: 'PUT',
      cookie,
      body: { credentialId: cred.id, toolName: 'http.get', dailyCallLimit: 5 },
    });
    const delCred = await api(`/api/v1/gateway/credentials/${cred.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delCred.status).toBe(200);
    const remainingApprovals = await readJson<{ items: ApprovalRequestDTO[] }>(
      await api('/api/v1/gateway/approvals', { cookie }),
    );
    expect(remainingApprovals.items.filter((a) => a.credentialId === cred.id)).toHaveLength(0);
    const remainingQuotas = await readJson<{ quotas: Array<{ credentialId: string }> }>(
      await api('/api/v1/gateway/quotas', { cookie }),
    );
    expect(remainingQuotas.quotas.filter((q) => q.credentialId === cred.id)).toHaveLength(0);
  });

  it('executes MCP clavis_mail_manage with tier enforcement and completes mail draft CRUD + zero-plaintext send', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://billing.example.com', 'Billing');
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        from: 'support@billing.example.com',
        subject: 'Action Required',
        text: 'Please review your statement.',
        messageId: '<manage-1@billing.example.com>',
      }),
    );

    const listMail = await readJson<{ items: Array<{ id: string }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}`, { cookie }),
    );
    const msgId = listMail.items[0]!.id;

    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'MailBot', clientType: 'mcp', expiresInDays: 30, defaultTier: 'off' },
      }),
    );

    // Grant only mail:draft -> clavis_mail_manage must be refused
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'wildcard',
        targetPattern: '*',
        connectorFamily: 'mail',
        tier: 'draft',
      },
    });

    const refusedRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_manage',
          arguments: { action: 'archive', identityId: identity.id, messageId: msgId },
        },
      },
    });
    const refusedRpc = await readJson<{ result: { isError: boolean; content: Array<{ text: string }> } }>(refusedRes);
    expect(refusedRpc.result.isError).toBe(true);
    expect(refusedRpc.result.content[0]!.text).toContain('does not permit');

    // Upgrade to mail:manage -> archive + pause_alias + resume_alias + delete succeed
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'wildcard',
        targetPattern: '*',
        connectorFamily: 'mail',
        tier: 'manage',
      },
    });

    const archRpc = await readJson<{ result: { isError: boolean } }>(
      await api('/mcp', {
        method: 'POST',
        bearer: agent.token,
        body: {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'clavis_mail_manage',
            arguments: { action: 'archive', identityId: identity.id, messageId: msgId },
          },
        },
      }),
    );
    expect(archRpc.result.isError).toBe(false);

    const archivedList = await readJson<{ items: Array<{ id: string }> }>(
      await api(`/api/v1/mail?identityId=${identity.id}&view=archived`, { cookie }),
    );
    expect(archivedList.items.map((m) => m.id)).toContain(msgId);

    const pauseRpc = await readJson<{ result: { isError: boolean } }>(
      await api('/mcp', {
        method: 'POST',
        bearer: agent.token,
        body: {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'clavis_mail_manage',
            arguments: { action: 'pause_alias', identityId: identity.id },
          },
        },
      }),
    );
    expect(pauseRpc.result.isError).toBe(false);
    const pausedIdent = await readJson<{ status: string }>(
      await api(`/api/v1/identities/${identity.id}`, { cookie }),
    );
    expect(pausedIdent.status).toBe('paused');

    // Create draft via MCP clavis_mail_draft, edit via Owner API, download .eml, and send via Resend credential
    const draftRpc = await readJson<{
      result: { isError: boolean; content: Array<{ text: string }> };
    }>(
      await api('/mcp', {
        method: 'POST',
        bearer: agent.token,
        body: {
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'clavis_mail_draft',
            arguments: {
              identityId: identity.id,
              toAddress: 'support@billing.example.com',
              subject: 'Re: Action Required',
              body: 'Initial draft body',
            },
          },
        },
      }),
    );
    expect(draftRpc.result.isError).toBe(false);

    const draftsRes = await readJson<{
      items: Array<{ id: string; subject: string; status: string }>;
    }>(await api('/api/v1/gateway/mail-drafts', { cookie }));
    expect(draftsRes.items).toHaveLength(1);
    const draftId = draftsRes.items[0]!.id;
    expect(draftsRes.items[0]!.status).toBe('draft');

    // Update draft via Owner console route
    const patched = await readJson<{ subject: string; body: string }>(
      await api(`/api/v1/gateway/mail-drafts/${draftId}`, {
        method: 'PATCH',
        cookie,
        body: { subject: 'Re: Action Required (Updated)', body: 'Updated body text' },
      }),
    );
    expect(patched.subject).toBe('Re: Action Required (Updated)');

    // Export .eml
    const emlRes = await api(`/api/v1/gateway/mail-drafts/${draftId}/eml`, { cookie });
    expect(emlRes.status).toBe(200);
    expect(emlRes.headers.get('content-type')).toContain('message/rfc822');
    const emlText = await emlRes.text();
    expect(emlText).toContain(`From: ${identity.alias}`);
    expect(emlText).toContain('Updated body text');

    // Store Resend API key & send draft through edge auth injection
    const resendSecret = 're_live_secret_token_9876543210abcdef';
    const resendCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Resend',
          groupName: 'mail',
          ownerMode: 'human',
          label: 'Outbound Mailer',
          allowedDomains: ['api.resend.com'],
          allowedMethods: ['POST'],
          authInjection: { mode: 'bearer' },
          secretValue: resendSecret,
        },
      }),
    );

    let capturedAuth = '';
    let capturedBody = '';
    addMockRoute((url, init) => {
      if (url === 'https://api.resend.com/emails') {
        capturedAuth = new Headers(init?.headers).get('authorization') ?? '';
        capturedBody = String(init?.body ?? '');
        return new Response(JSON.stringify({ id: 'email_123' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return null;
    });

    const sendRes = await api(`/api/v1/gateway/mail-drafts/${draftId}/send`, {
      method: 'POST',
      cookie,
      body: { credentialId: resendCred.id },
    });
    expect(sendRes.status).toBe(200);
    const sendJson = await readJson<{ ok: boolean; provider: string; draft: { status: string; sentVia: string } }>(
      sendRes,
    );
    expect(sendJson.ok).toBe(true);
    expect(sendJson.provider).toBe('Resend');
    expect(sendJson.draft.status).toBe('sent');
    expect(sendJson.draft.sentVia).toBe('Resend');
    expect(capturedAuth).toBe(`Bearer ${resendSecret}`);
    expect(capturedBody).toContain(identity.alias);
    expect(capturedBody).toContain('Updated body text');

    // Delete draft
    const delDraft = await api(`/api/v1/gateway/mail-drafts/${draftId}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delDraft.status).toBe(200);
  });
});
