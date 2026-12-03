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

type MockRoute = (url: string, init?: RequestInit) => Response | null;
let mockRoutes: MockRoute[] = [];

function addMockRoute(fn: MockRoute) {
  mockRoutes.push(fn);
}

async function createWebAuthnKeypair() {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = new Uint8Array(
    (await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer,
  );
  return {
    credentialId: `cred-${crypto.randomUUID()}`,
    publicKeySpki: bytesToBase64(spki),
    privateKey: pair.privateKey,
  };
}

async function signWebAuthnAssertion(input: {
  credentialId: string;
  privateKey: CryptoKey;
  challenge: string;
  origin: string;
  rpId: string;
  flags: number;
  signCount: number;
}) {
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(input.rpId)));
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = input.flags;
  authData[33] = (input.signCount >>> 24) & 0xff;
  authData[34] = (input.signCount >>> 16) & 0xff;
  authData[35] = (input.signCount >>> 8) & 0xff;
  authData[36] = input.signCount & 0xff;

  const clientDataBytes = utf8(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64(utf8(input.challenge)),
      origin: input.origin,
    }),
  );
  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
  const signedData = new Uint8Array(authData.length + clientDataHash.length);
  signedData.set(authData, 0);
  signedData.set(clientDataHash, authData.length);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, input.privateKey, signedData),
  );
  return {
    credentialId: input.credentialId,
    authenticatorData: bytesToBase64(authData),
    clientDataJSON: bytesToBase64(clientDataBytes),
    signature: bytesToBase64(signature),
  };
}

async function registerTestPasskey(cookie: string, label = 'MacBook Pro Touch ID') {
  const passkey = await createWebAuthnKeypair();
  const chalRes = await api('/api/v1/gateway/webauthn/challenges', {
    method: 'POST',
    cookie,
    body: { purpose: 'register' },
  });
  expect(chalRes.status).toBe(201);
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
  const regRes = await api('/api/v1/gateway/webauthn/credentials', {
    method: 'POST',
    cookie,
    body: {
      credentialId: passkey.credentialId,
      label,
      publicKeySpki: passkey.publicKeySpki,
      transports: ['internal'],
      challengeId: chal.id,
      clientDataJSON,
    },
  });
  expect(regRes.status).toBe(201);
  const dto = await readJson<{ id: string; credentialId: string }>(regRes);
  return { ...passkey, id: dto.id };
}

describe('v0.1.2 AI Key-Custody Gateway & Remote MCP', () => {
  beforeEach(async () => {
    await resetState();
    mockRoutes = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      for (const route of mockRoutes) {
        const res = route(url, init);
        if (res) return res;
      }
      throw new Error(`Unexpected unmocked outbound fetch: ${url}`);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    mockRoutes = [];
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
    expect(storedKek.startsWith('wrapped:v1:')).toBe(true);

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
