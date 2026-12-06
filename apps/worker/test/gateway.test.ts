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

describe('v0.1.2 AI Key-Custody Gateway & Remote MCP', () => {
  beforeEach(async () => {
    await resetState();
    resetMockRoutes();
    installGatewayFetchMock();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetMockRoutes();
  });

  it('enforces the 4-step No-Keys-in-the-AI pipeline, scrubbing secrets and recording immutable audit', async () => {
    const { cookie } = await seedOwner();
    const rawApiKey = 'sk-proj-ClavisSecretTestKey9876543210abcdef';

    const credRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'OpenAI',
        groupName: 'llm',
        label: 'OpenAI Prod',
        ownerMode: 'shared',
        allowedDomains: ['api.openai.com'],
        allowedMethods: ['GET', 'POST'],
        authInjection: { mode: 'bearer', envVarName: 'OPENAI_API_KEY' },
        probeUrl: 'https://api.openai.com/v1/models',
        secretValue: rawApiKey,
      },
    });
    expect(credRes.status).toBe(201);
    const cred = await readJson<ServiceCredentialDTO>(credRes);
    // Plaintext never returned in DTO
    expect(JSON.stringify(cred)).not.toContain(rawApiKey);
    expect(cred.secretFingerprint).toContain('••••');

    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'Claude Code', clientType: 'mcp', expiresInDays: 30, defaultTier: 'off' },
    });
    expect(agentRes.status).toBe(201);
    const agent = await readJson<AgentConnectionCreatedDTO>(agentRes);
    expect(agent.token.startsWith('clv_ag_')).toBe(true);

    // Initially defaultTier is 'off' -> refused
    const denied = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'OpenAI', method: 'GET', url: 'https://api.openai.com/v1/models' },
    });
    expect(denied.status).toBe(403);
    const deniedBody = await readJson<GatewayInvokeResultDTO>(denied);
    expect(deniedBody.outcome).toBe('refused');

    // Grant group-level 'read' rule for `group:llm`
    const ruleRes = await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'group',
        targetPattern: 'group:llm',
        connectorFamily: 'api',
        tier: 'read',
      },
    });
    expect(ruleRes.status).toBe(200);

    // POST must still be refused under 'read' tier
    const postDenied = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        service: 'OpenAI',
        method: 'POST',
        url: 'https://api.openai.com/v1/responses',
        body: '{}',
      },
    });
    expect(postDenied.status).toBe(403);

    // Mock upstream: verify Worker injected the real Bearer key, and echo secret to verify Step 3 scrubbing!
    addMockRoute((url, init) => {
      if (url === 'https://api.openai.com/v1/models' && (init?.method ?? 'GET') === 'GET') {
        const headers = new Headers(init?.headers);
        expect(headers.get('authorization')).toBe(`Bearer ${rawApiKey}`);
        return new Response(JSON.stringify({ ok: true, leakedEcho: rawApiKey }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-api-key': rawApiKey,
            'set-cookie': 'session=secret',
            'x-request-id': 'req_99',
          },
        });
      }
      return null;
    });

    const okRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        service: 'OpenAI',
        method: 'GET',
        url: 'https://api.openai.com/v1/models',
        costEstimateUsd: 0.02,
      },
    });
    expect(okRes.status).toBe(200);
    const okBody = await readJson<GatewayInvokeResultDTO>(okRes);
    expect(okBody.outcome).toBe('worked');
    expect(okBody.httpStatus).toBe(200);
    expect(okBody.redactedSecretsCount).toBe(1);
    expect(okBody.body).toContain('[REDACTED_BY_CLAVIS]');
    expect(okBody.body).not.toContain(rawApiKey);
    expect(okBody.headers?.['x-api-key']).toBeUndefined();
    expect(okBody.headers?.['set-cookie']).toBeUndefined();
    expect(okBody.headers?.['x-request-id']).toBe('req_99');

    // SSRF / non-whitelisted host must be refused
    const ssrf = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'OpenAI', method: 'GET', url: 'https://evil.example.com/steal' },
    });
    expect(ssrf.status).toBe(403);

    // Audit ledger recorded all attempts (worked & refused)
    const auditRes = await api('/api/v1/gateway/audit', { cookie });
    expect(auditRes.status).toBe(200);
    const audit = await readJson<{ items: CustodyAuditEntryDTO[] }>(auditRes);
    expect(audit.items.length).toBeGreaterThanOrEqual(4);
    expect(audit.items.some((e) => e.outcome === 'worked' && e.costEstimateUsd === 0.02)).toBe(true);
    expect(audit.items.some((e) => e.outcome === 'refused')).toBe(true);
  });

  it('enforces per-tool Daily Limits circuit breaker without disrupting other tools, plus kill switch', async () => {
    const { cookie } = await seedOwner();
    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'GitHub',
          label: 'GitHub Token',
          ownerMode: 'shared',
          allowedDomains: ['api.github.com'],
          allowedMethods: ['GET', 'POST'],
          secretValue: 'ghp_1234567890abcdef1234567890abcdef1234',
        },
      }),
    );
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Cursor', clientType: 'mcp', defaultTier: 'full' },
      }),
    );

    // Set daily limit of 1 call for `http.get` on GitHub
    const qRes = await api('/api/v1/gateway/quotas', {
      method: 'PUT',
      cookie,
      body: { credentialId: cred.id, toolName: 'http.get', dailyCallLimit: 1 },
    });
    expect(qRes.status).toBe(200);

    addMockRoute((url, init) => {
      if (url === 'https://api.github.com/user' && (init?.method ?? 'GET') === 'GET') {
        return new Response('{"login":"octocat"}', { status: 200 });
      }
      if (url === 'https://api.github.com/repos' && init?.method === 'POST') {
        return new Response('{"id":1}', { status: 201 });
      }
      return null;
    });

    const first = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'GitHub', method: 'GET', url: 'https://api.github.com/user' },
    });
    expect(first.status).toBe(200);

    // 2nd GET hits 100% -> Stopped for today (429)
    const second = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'GitHub', method: 'GET', url: 'https://api.github.com/user' },
    });
    expect(second.status).toBe(429);
    const secondBody = await readJson<GatewayInvokeResultDTO>(second);
    expect(secondBody.stoppedForToday).toBe(true);

    // Different tool (`http.post`) is NOT disrupted!
    const postOk = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'GitHub', method: 'POST', url: 'https://api.github.com/repos', body: '{}' },
    });
    expect(postOk.status).toBe(200);

    // Instant Kill Switch cuts off the agent immediately
    const killRes = await api(`/api/v1/gateway/agents/${agent.id}/kill`, {
      method: 'POST',
      cookie,
      body: { killed: true },
    });
    expect(killRes.status).toBe(200);

    const afterKill = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'GitHub', method: 'POST', url: 'https://api.github.com/repos', body: '{}' },
    });
    expect(afterKill.status).toBe(403);
  });

  it('requires cryptographic WebAuthn UV (Touch ID/Face ID) for confirm tier and honors temporary trust windows', async () => {
    const { cookie } = await seedOwner();
    const passkey = await registerTestPasskey(cookie, 'MacBook Pro Touch ID');

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Cloudflare',
          label: 'CF Infra',
          ownerMode: 'shared',
          allowedDomains: ['api.cloudflare.com'],
          allowedMethods: ['GET', 'POST'],
          secretValue: 'cf_pat_1234567890abcdef1234567890abcdef',
        },
      }),
    );
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Amp', clientType: 'hybrid', defaultTier: 'confirm' },
      }),
    );

    // Non-blocking async approval returned (202 pending_approval)
    const pendingRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.cloudflare.com/client/v4/zones' },
    });
    expect(pendingRes.status).toBe(202);
    const pendingBody = await readJson<GatewayInvokeResultDTO>(pendingRes);
    expect(pendingBody.outcome).toBe('pending_approval');
    expect(pendingBody.approval?.challenge).toBeTruthy();

    // Approving without biometric assertion must fail when a passkey is registered
    const noBioRes = await api(`/api/v1/gateway/approvals/${pendingBody.approval!.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve' },
    });
    expect(noBioRes.status).toBe(403);

    // Assertion without UV flag (0x01) must fail
    const badAssertion = await signWebAuthnAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: pendingBody.approval!.challenge,
      origin: 'https://clavis.test',
      rpId: 'clavis.test',
      flags: 0x01,
      signCount: 1,
    });
    const noUvRes = await api(`/api/v1/gateway/approvals/${pendingBody.approval!.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion: badAssertion },
    });
    expect(noUvRes.status).toBe(403);

    // Valid UP+UV (0x05) Touch ID assertion approves + grants 30-min read-only trust window
    const validAssertion = await signWebAuthnAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: pendingBody.approval!.challenge,
      origin: 'https://clavis.test',
      rpId: 'clavis.test',
      flags: 0x05,
      signCount: 2,
    });
    const approveRes = await api(`/api/v1/gateway/approvals/${pendingBody.approval!.id}/resolve`, {
      method: 'POST',
      cookie,
      body: {
        decision: 'approve',
        trustWindowMinutes: 30,
        trustWindowScope: 'read_only',
        assertion: validAssertion,
      },
    });
    expect(approveRes.status).toBe(200);
    const approved = await readJson<{ approval: ApprovalRequestDTO; trustWindow: { id: string } }>(
      approveRes,
    );
    expect(approved.approval.verifiedWithBiometric).toBe(true);
    expect(approved.trustWindow?.id).toBeTruthy();

    // Follow-up read succeeds immediately without re-prompting thanks to the 30-min trust window!
    addMockRoute((url, init) => {
      if (url === 'https://api.cloudflare.com/client/v4/zones' && (init?.method ?? 'GET') === 'GET') {
        return new Response('{"success":true,"result":[]}', { status: 200 });
      }
      return null;
    });

    const followUp = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { credentialId: cred.id, method: 'GET', url: 'https://api.cloudflare.com/client/v4/zones' },
    });
    expect(followUp.status).toBe(200);
  });

  it('serves Single Remote MCP (/mcp), JIT leases, E2E burn-after-reading shares, and Scoped Capability Tokens', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://linear.app', 'Linear');
    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          identityId: identity.id,
          service: 'Tailscale',
          label: 'Tailscale Admin',
          ownerMode: 'shared',
          allowedDomains: ['api.tailscale.com'],
          allowedMethods: ['GET'],
          authInjection: { mode: 'bearer', envVarName: 'TAILSCALE_API_KEY' },
          secretValue: 'tskey-api-1234567890abcdefghij',
        },
      }),
    );
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'OpenClaw', clientType: 'hybrid', defaultTier: 'read' },
      }),
    );

    // Enable Mail Draft tier & JIT lease on Tailscale for this agent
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
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'credential',
        targetPattern: cred.id,
        connectorFamily: 'api',
        tier: 'full',
        allowJitLease: true,
        maxLeaseTtlSeconds: 600,
      },
    });

    // MCP initialize & tools/list & clavis_list_services & clavis_mail_draft
    const initRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    });
    expect(initRes.status).toBe(200);
    const initJson = await readJson<{ result: { serverInfo: { name: string } } }>(initRes);
    expect(initJson.result.serverInfo.name).toBe('clavis-gateway');

    const listServices = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'clavis_list_services', arguments: {} } },
    });
    expect(listServices.status).toBe(200);
    const listText = (await readJson<{ result: { content: { text: string }[] } }>(listServices)).result.content[0].text;
    expect(listText).toContain('Tailscale');
    expect(listText).not.toContain('tskey-api-1234567890abcdefghij');

    const draftRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_draft',
          arguments: {
            identityId: identity.id,
            toAddress: 'team@linear.app',
            subject: 'Status update',
            body: 'Draft created via Clavis MCP',
          },
        },
      },
    });
    expect(draftRes.status).toBe(200);
    const draftJson = await readJson<{ result: { isError: boolean } }>(draftRes);
    expect(draftJson.result.isError).toBe(false);

    // Controlled JIT Lease works when enabled
    const leaseRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { service: 'Tailscale', ttlSeconds: 900 },
    });
    expect(leaseRes.status).toBe(200);
    const leaseBody = await readJson<{ lease: { envVarName: string; secretValue: string } }>(leaseRes);
    expect(leaseBody.lease.envVarName).toBe('TAILSCALE_API_KEY');
    expect(leaseBody.lease.secretValue).toBe('tskey-api-1234567890abcdefghij');

    // Scoped Capability Token grants proxy calls only (never JIT lease)
    const cap = await readJson<CapabilityTokenCreatedDTO>(
      await api('/api/v1/gateway/capabilities', {
        method: 'POST',
        cookie,
        body: {
          label: 'External Review Bot',
          credentialIds: [cred.id],
          allowedTools: ['http.get', 'credential.probe'],
          tier: 'read',
          dailyCallLimit: 5,
          expiresInDays: 3,
        },
      }),
    );
    expect(cap.token.startsWith('clv_cap_')).toBe(true);

    const capLeaseDenied = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: cap.token,
      origin: null,
      body: { service: 'Tailscale', ttlSeconds: 300 },
    });
    expect(capLeaseDenied.status).toBe(403);

    // Human E2E Encrypted Share (burn after reading)
    const enc = await encryptSymmetricShare('secret-handoff-value', 'Ops Handoff');
    const share = await readJson<SecretShareDTO>(
      await api('/api/v1/gateway/shares', {
        method: 'POST',
        cookie,
        body: {
          label: 'Ops Handoff',
          cryptoVersion: enc.cryptoVersion,
          envelope: enc.envelope,
          burnAfterReading: true,
          expiresInHours: 12,
        },
      }),
    );
    const claim1 = await api(`/api/v1/shares/${share.id}/claim`, {
      method: 'POST',
      origin: null,
    });
    expect(claim1.status).toBe(200);
    const claimed = await readJson<SecretSharePublicDTO>(claim1);
    expect(await decryptSymmetricShare(claimed.envelope, enc.fragmentKey, claimed.label)).toBe(
      'secret-handoff-value',
    );
    // Second claim must fail with 410 (burned)
    const claim2 = await api(`/api/v1/shares/${share.id}/claim`, {
      method: 'POST',
      origin: null,
    });
    expect(claim2.status).toBe(410);
  });

  it('enforces human-only ownership isolation, single-use approval replay protection, and accurate summary KPIs', async () => {
    const { cookie } = await seedOwner();

    // Human-only credential must never be usable by any AI agent even with full defaultTier
    const humanCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Stripe',
          label: 'Stripe Human Only',
          ownerMode: 'human',
          allowedDomains: ['api.stripe.com'],
          secretValue: 'rk_live_humanOnlySecret999999',
        },
      }),
    );
    const sharedCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Linear',
          label: 'Linear Shared',
          ownerMode: 'shared',
          allowedDomains: ['api.linear.app'],
          allowedMethods: ['GET', 'POST'],
          secretValue: 'lin_api_sharedSecret999999',
        },
      }),
    );
    const fullAgent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Full Agent', clientType: 'mcp', defaultTier: 'full' },
      }),
    );
    const confirmAgent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Confirm Agent', clientType: 'mcp', defaultTier: 'confirm' },
      }),
    );

    const humanBlocked = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: fullAgent.token,
      origin: null,
      body: { credentialId: humanCred.id, method: 'GET', url: 'https://api.stripe.com/v1/charges' },
    });
    expect(humanBlocked.status).toBe(403);

    // Request approval for GET /v1/issues (without trust window)
    const pending = await readJson<GatewayInvokeResultDTO>(
      await api('/api/v1/gateway/invoke', {
        method: 'POST',
        bearer: confirmAgent.token,
        origin: null,
        body: { credentialId: sharedCred.id, method: 'GET', url: 'https://api.linear.app/issues' },
      }),
    );
    expect(pending.outcome).toBe('pending_approval');
    const approvalId = pending.approval!.id;

    // Summary shows 1 pending approval, 2 credentials, 2 active agents
    const summaryBefore = await readJson<{
      credentialCount: number;
      activeAgentCount: number;
      pendingApprovalCount: number;
      mcpUrl: string;
    }>(await api('/api/v1/gateway/summary', { cookie }));
    expect(summaryBefore).toMatchObject({
      credentialCount: 2,
      activeAgentCount: 2,
      pendingApprovalCount: 1,
      mcpUrl: 'https://clavis.test/mcp',
    });

    // Approve without trust window (single-use approval)
    const resolveRes = await api(`/api/v1/gateway/approvals/${approvalId}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve' },
    });
    expect(resolveRes.status).toBe(200);

    addMockRoute((url) => {
      if (url.startsWith('https://api.linear.app/')) {
        return new Response('{"ok":true}', { status: 200 });
      }
      return null;
    });

    // Trying to use the approval for a DIFFERENT URL must NOT bypass confirm!
    const wrongScope = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: confirmAgent.token,
      origin: null,
      body: {
        credentialId: sharedCred.id,
        method: 'GET',
        url: 'https://api.linear.app/admin/export',
        approvalId,
      },
    });
    expect(wrongScope.status).toBe(202);

    // First call with exact approved scope succeeds
    const exactOk = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: confirmAgent.token,
      origin: null,
      body: {
        credentialId: sharedCred.id,
        method: 'GET',
        url: 'https://api.linear.app/issues',
        approvalId,
      },
    });
    expect(exactOk.status).toBe(200);

    // Replaying the same approvalId a second time must require a new approval (202)
    const replay = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: confirmAgent.token,
      origin: null,
      body: {
        credentialId: sharedCred.id,
        method: 'GET',
        url: 'https://api.linear.app/issues',
        approvalId,
      },
    });
    expect(replay.status).toBe(202);
  });


});
