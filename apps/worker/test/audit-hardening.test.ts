import { beforeEach, describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  utf8,
  type AgentConnectionCreatedDTO,
  type ApprovalRequestDTO,
  type CapabilityTokenCreatedDTO,
  type GatewayInvokeResultDTO,
  type MailDraftDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { applyAuthInjection } from '../src/lib/request-signing';
import {
  TEST_ORIGIN,
  api,
  createIdentity,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

describe('audit P0/P1 gateway & MCP security hardening regressions', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('validates MCP httpRequest & mailDraft via shared Zod schemas and rejects duplicate passkeys with 409 (P0-3)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'MCP Hardening Agent', clientType: 'mcp', defaultTier: 'full' },
    });
    const agent = await readJson<AgentConnectionCreatedDTO>(agentRes);

    // Invalid header name in MCP clavis_http_request -> 400 JSON-RPC -32602
    const badHeader = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: {
            service: 'OpenAI',
            method: 'GET',
            url: 'https://api.openai.com/v1/models',
            headers: { 'Bad Header\r\n': 'x' },
          },
        },
      },
    });
    expect(badHeader.status).toBe(400);
    expect((await readJson<{ error: { code: number } }>(badHeader)).error.code).toBe(-32602);

    // Oversized body (> 128 KB) in MCP clavis_http_request -> 400
    const hugeBody = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: {
            service: 'OpenAI',
            method: 'POST',
            url: 'https://api.openai.com/v1/chat/completions',
            body: 'x'.repeat(129 * 1024),
          },
        },
      },
    });
    expect(hugeBody.status).toBe(400);

    // Out-of-bounds costEstimateUsd (> 1000) in MCP clavis_http_request -> 400
    const badCost = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: {
            service: 'OpenAI',
            method: 'GET',
            url: 'https://api.openai.com/v1/models',
            costEstimateUsd: 999_999,
          },
        },
      },
    });
    expect(badCost.status).toBe(400);

    // MCP clavis_mail_draft rejects malformed email and oversized subject
    const badEmail = await api('/mcp', {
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
            toAddress: 'not-an-email',
            subject: 'Hello',
            body: 'Body',
          },
        },
      },
    });
    expect(badEmail.status).toBe(400);

    const longSubject = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_draft',
          arguments: {
            identityId: identity.id,
            toAddress: 'bob@example.com',
            subject: 'S'.repeat(301),
            body: 'Body',
          },
        },
      },
    });
    expect(longSubject.status).toBe(400);

    // Duplicate passkey registration returns 409 passkey_already_registered (never 500 SQLite error)
    const pair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const spki = bytesToBase64(new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer));
    const credentialId = `dup-passkey-${crypto.randomUUID()}`;

    const registerOnce = async () => {
      const chalRes = await api('/api/v1/gateway/webauthn/challenges', {
        method: 'POST',
        cookie,
        body: { purpose: 'register' },
      });
      const chal = await readJson<{ id: string; challenge: string }>(chalRes);
      const clientDataJSON = bytesToBase64(
        utf8(
          JSON.stringify({
            type: 'webauthn.create',
            challenge: bytesToBase64(utf8(chal.challenge)),
            origin: TEST_ORIGIN,
          }),
        ),
      );
      return api('/api/v1/gateway/webauthn/credentials', {
        method: 'POST',
        cookie,
        body: {
          credentialId,
          label: 'Touch ID',
          publicKeySpki: spki,
          challengeId: chal.id,
          clientDataJSON,
        },
      });
    };

    expect((await registerOnce()).status).toBe(201);
    const second = await registerOnce();
    expect(second.status).toBe(409);
    const dupBody = await readJson<{ error: { code: string; message: string } }>(second);
    expect(dupBody.error.code).toBe('passkey_already_registered');
    expect(dupBody.error.message).not.toMatch(/SQLITE|UNIQUE/i);
  });

  it('rejects re-sending an already-sent or discarded mail draft with 409 draft_already_sent (P1-2)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);

    const createdRes = await api('/api/v1/gateway/mail-drafts', {
      method: 'POST',
      cookie,
      body: {
        identityId: identity.id,
        toAddress: 'recipient@example.com',
        subject: 'Single-send draft',
        body: 'Hello once',
      },
    });
    expect(createdRes.status).toBe(201);
    const draft = await readJson<MailDraftDTO>(createdRes);

    // Mark sent once
    const firstSend = await api(`/api/v1/gateway/mail-drafts/${draft.id}/send`, {
      method: 'POST',
      cookie,
      body: { markSentManually: true },
    });
    expect(firstSend.status).toBe(200);

    // Retry must fail with 409 draft_already_sent
    const retrySend = await api(`/api/v1/gateway/mail-drafts/${draft.id}/send`, {
      method: 'POST',
      cookie,
      body: { markSentManually: true },
    });
    expect(retrySend.status).toBe(409);
    const retryBody = await readJson<{ ok: boolean; errorCode: string }>(retrySend);
    expect(retryBody.ok).toBe(false);
    expect(retryBody.errorCode).toBe('draft_already_sent');
  });

  it('blocks delegating agent-exclusive credentials to capabilities and closes pending approvals on capability revocation (P1-4)', async () => {
    const { cookie } = await seedOwner();
    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'Private Agent', clientType: 'mcp', defaultTier: 'full' },
    });
    const agent = await readJson<AgentConnectionCreatedDTO>(agentRes);

    const agentOnlyCredRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'AgentExclusive',
        label: 'Exclusive Key',
        ownerMode: 'agent',
        assignedAgentId: agent.id,
        allowedDomains: ['api.exclusive.example'],
        secretValue: 'sk-exclusive-secret-12345',
      },
    });
    expect(agentOnlyCredRes.status).toBe(201);
    const agentOnlyCred = await readJson<ServiceCredentialDTO>(agentOnlyCredRes);

    // Cannot create capability token for ownerMode: 'agent' credential
    const blockedCap = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Attempted Delegation',
        credentialIds: [agentOnlyCred.id],
        allowedTools: ['http.get'],
        tier: 'confirm',
      },
    });
    expect(blockedCap.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(blockedCap)).error.code).toBe(
      'agent_exclusive_credential',
    );

    // Shared credential + confirm capability -> create pending approval -> revoke capability -> pending approval refused
    const sharedCredRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'SharedSvc',
        label: 'Shared Key',
        ownerMode: 'shared',
        allowedDomains: ['api.shared.example'],
        secretValue: 'sk-shared-secret-12345',
      },
    });
    const sharedCred = await readJson<ServiceCredentialDTO>(sharedCredRes);

    const capRes = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Confirm Cap',
        credentialIds: [sharedCred.id],
        allowedTools: ['http.get'],
        tier: 'confirm',
      },
    });
    expect(capRes.status).toBe(201);
    const cap = await readJson<CapabilityTokenCreatedDTO>(capRes);

    const pendingInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: cap.token,
      body: { service: 'SharedSvc', method: 'GET', url: 'https://api.shared.example/items' },
    });
    expect(pendingInvoke.status).toBe(202);
    const invokeBody = await readJson<GatewayInvokeResultDTO>(pendingInvoke);
    expect(invokeBody.approval?.status).toBe('pending');

    // Revoking capability immediately refuses its open pending approval
    const revokeRes = await api(`/api/v1/gateway/capabilities/${cap.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(revokeRes.status).toBe(200);

    const approvalsRes = await api('/api/v1/gateway/approvals', { cookie });
    const approvals = await readJson<{ items: ApprovalRequestDTO[] }>(approvalsRes);
    const closed = approvals.items.find((a) => a.id === invokeBody.approval!.id);
    expect(closed?.status).toBe('refused');
  });

  it('validates authInjection.headerName as HTTP token and strips proxy-authorization (P1-5)', async () => {
    const { cookie } = await seedOwner();
    const badHeaderName = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'BadHdr',
        label: 'Invalid Header',
        allowedDomains: ['api.bad.example'],
        authInjection: { mode: 'header', headerName: 'Invalid Header Name' },
        secretValue: 'sk-secret-value-12345',
      },
    });
    expect(badHeaderName.status).toBe(400);

    const outHeaders = new Headers();
    applyAuthInjection(
      new URL('https://api.example.com/v1'),
      outHeaders,
      { mode: 'bearer' },
      'real-secret-token',
      {
        'Proxy-Authorization': 'Basic evil',
        Authorization: 'Bearer spoofed',
        'X-Safe': 'ok',
      },
    );
    expect(outHeaders.get('Proxy-Authorization')).toBeNull();
    expect(outHeaders.get('Authorization')).toBe('Bearer real-secret-token');
    expect(outHeaders.get('X-Safe')).toBe('ok');
  });
});
