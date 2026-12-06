import { SELF } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  utf8,
  type AgentConnectionCreatedDTO,
  type ApprovalRequestDTO,
  type GatewayInvokeResultDTO,
  type JitLeaseDTO,
  type OidcAuthorizeContextDTO,
  type OidcClientCreatedDTO,
  type OidcFederatedClaimsDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { api, readJson, resetState, seedOwner, TEST_ORIGIN } from './helpers';

type MockRoute = (url: string, init?: RequestInit) => Response | Promise<Response> | null;
let mockRoutes: MockRoute[] = [];

function rawFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return SELF.fetch(`${TEST_ORIGIN}${path}`, { redirect: 'manual', ...init });
}

function makeDynamicTestSecret(prefix: string): string {
  return [prefix, 'runtime', crypto.randomUUID().replace(/-/g, '')].join('_');
}

async function makePkce(seed: string): Promise<{ verifier: string; challenge: string }> {
  const verifier = `${seed}-${crypto.randomUUID().replace(/-/g, '')}0123456789`;
  const digest = await crypto.subtle.digest('SHA-256', utf8(verifier));
  return { verifier, challenge: bytesToBase64Url(new Uint8Array(digest)) };
}

async function verifyEs256Jwt(
  jwt: string,
  jwk: JsonWebKey & { kid?: string },
): Promise<{ header: Record<string, unknown>; payload: Record<string, unknown> }> {
  const parts = jwt.split('.');
  expect(parts).toHaveLength(3);
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    base64UrlToBytes(sigB64),
    utf8(`${headerB64}.${payloadB64}`),
  );
  expect(ok).toBe(true);
  return {
    header: JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerB64))) as Record<string, unknown>,
    payload: JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64))) as Record<string, unknown>,
  };
}

async function registerPasskeyForHitl(cookie: string) {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  const credentialId = `cred-${crypto.randomUUID()}`;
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
      credentialId,
      label: 'Wave5A Touch ID',
      publicKeySpki: bytesToBase64(spki),
      transports: ['internal'],
      challengeId: chal.id,
      clientDataJSON,
    },
  });
  expect(regRes.status).toBe(201);
  return { credentialId, privateKey: pair.privateKey };
}

async function signHitlAssertion(input: {
  credentialId: string;
  privateKey: CryptoKey;
  challenge: string;
  signCount: number;
}) {
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8('clavis.test')));
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = 0x05; // UP + UV
  authData[33] = (input.signCount >>> 24) & 0xff;
  authData[34] = (input.signCount >>> 16) & 0xff;
  authData[35] = (input.signCount >>> 8) & 0xff;
  authData[36] = input.signCount & 0xff;

  const clientDataBytes = utf8(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: bytesToBase64(utf8(input.challenge)),
      origin: TEST_ORIGIN,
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

async function completeOidcExchange(opts: {
  cookie: string;
  clientId: string;
  clientSecret?: string | null;
  redirectUri: string;
  scope: string;
  federatedClaims?: OidcFederatedClaimsDTO;
  jwk: JsonWebKey & { kid: string };
}) {
  const pkce = await makePkce('wave5a-pkce');
  const approveRes = await api('/api/v1/oidc/authorize/decision', {
    method: 'POST',
    cookie: opts.cookie,
    body: {
      action: 'approve',
      clientId: opts.clientId,
      redirectUri: opts.redirectUri,
      responseType: 'code',
      scope: opts.scope,
      nonce: `nonce-${crypto.randomUUID()}`,
      codeChallenge: pkce.challenge,
      codeChallengeMethod: 'S256',
      identityId: null,
      ...(opts.federatedClaims ? { federatedClaims: opts.federatedClaims } : {}),
    },
  });
  expect(approveRes.status).toBe(200);
  const code = new URL((await readJson<{ redirectTo: string }>(approveRes)).redirectTo).searchParams.get('code')!;
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: opts.redirectUri,
    client_id: opts.clientId,
    code_verifier: pkce.verifier,
  });
  if (opts.clientSecret) form.set('client_secret', opts.clientSecret);
  const tokenRes = await rawFetch('/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  });
  expect(tokenRes.status).toBe(200);
  const tokens = await readJson<{ access_token: string; id_token: string; scope: string }>(tokenRes);
  const verified = await verifyEs256Jwt(tokens.id_token, opts.jwk);
  const userinfoRes = await api('/oauth/userinfo', { origin: null, bearer: tokens.access_token });
  expect(userinfoRes.status).toBe(200);
  const userinfo = await readJson<Record<string, unknown>>(userinfoRes);
  return { tokens, payload: verified.payload, userinfo };
}

beforeEach(async () => {
  await resetState();
  mockRoutes = [];
});

afterEach(() => {
  vi.restoreAllMocks();
  mockRoutes = [];
});

describe('Wave 5A PR-5.7: OIDC federated claim projection golden contract', () => {
  it('advertises federated scopes/claims in discovery and keeps default clients fail-closed', async () => {
    const { cookie } = await seedOwner();

    const discoveryRes = await rawFetch('/.well-known/openid-configuration');
    expect(discoveryRes.status).toBe(200);
    const discovery = await readJson<{
      scopes_supported: string[];
      claims_supported: string[];
      code_challenge_methods_supported: string[];
      id_token_signing_alg_values_supported: string[];
    }>(discoveryRes);
    expect(discovery.scopes_supported).toEqual(['openid', 'email', 'profile', 'norma', 'cardo']);
    expect(discovery.claims_supported).toEqual(
      expect.arrayContaining(['norma_spaces', 'norma_perms', 'cardo_roles']),
    );
    expect(discovery.code_challenge_methods_supported).toEqual(['S256']);
    expect(discovery.id_token_signing_alg_values_supported).toEqual(['ES256']);

    // Default client gets ONLY ['openid', 'email', 'profile'] (never norma/cardo)
    const redirectUri = 'https://default-rp.example.com/cb';
    const defRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: { name: 'Default RP', redirectUris: [redirectUri] },
    });
    expect(defRes.status).toBe(201);
    const defClient = await readJson<OidcClientCreatedDTO>(defRes);
    expect(defClient.allowedScopes).toEqual(['openid', 'email', 'profile']);
    expect(defClient.federatedClaims).toBeUndefined();

    // Requesting norma or cardo scope on a default client fails closed with invalid_scope
    const pkce = await makePkce('default-deny');
    for (const disallowedScope of ['openid norma', 'openid cardo']) {
      const ctxRes = await api(
        `/api/v1/oidc/authorize/context?${new URLSearchParams({
          client_id: defClient.clientId,
          redirect_uri: redirectUri,
          response_type: 'code',
          scope: disallowedScope,
          code_challenge: pkce.challenge,
          code_challenge_method: 'S256',
        }).toString()}`,
        { cookie },
      );
      expect(ctxRes.status).toBe(400);
      expect((await readJson<{ error: { code: string } }>(ctxRes)).error.code).toBe('invalid_scope');
    }

    // Registration rejects federated claims without matching scope, wildcards, or orphan perms
    const badRegistrations: Array<{ body: Record<string, unknown>; expectedCode: string }> = [
      {
        body: {
          name: 'Missing Norma Scope',
          redirectUris: [redirectUri],
          allowedScopes: ['openid', 'email'],
          federatedClaims: { normaSpaces: ['work-biz'] },
        },
        expectedCode: 'invalid_scope',
      },
      {
        body: {
          name: 'Missing Cardo Scope',
          redirectUris: [redirectUri],
          allowedScopes: ['openid', 'norma'],
          federatedClaims: { cardoRoles: ['operator'] },
        },
        expectedCode: 'invalid_scope',
      },
      {
        body: {
          name: 'Wildcard Space Rejected',
          redirectUris: [redirectUri],
          allowedScopes: ['openid', 'norma'],
          federatedClaims: { normaSpaces: ['*'], normaPerms: ['read'] },
        },
        expectedCode: 'invalid_federated_claims',
      },
      {
        body: {
          name: 'Orphan Perms Rejected',
          redirectUris: [redirectUri],
          allowedScopes: ['openid', 'norma'],
          federatedClaims: { normaPerms: ['read'] },
        },
        expectedCode: 'invalid_federated_claims',
      },
      {
        body: {
          name: 'Invalid Role Rejected',
          redirectUris: [redirectUri],
          allowedScopes: ['openid', 'cardo'],
          federatedClaims: { cardoRoles: ['admin/*'] },
        },
        expectedCode: 'invalid_federated_claims',
      },
    ];
    for (const testCase of badRegistrations) {
      const res = await api('/api/v1/oidc/clients', {
        method: 'POST',
        cookie,
        body: testCase.body,
      });
      expect(res.status).toBe(400);
      expect((await readJson<{ error: { code: string } }>(res)).error.code).toBe(
        testCase.expectedCode,
      );
    }
  });

  it('prunes norma_spaces/norma_perms/cardo_roles strictly by authorized scope, supports narrowing, and blocks escalation/wrong-secret/revocation', async () => {
    const { cookie } = await seedOwner();
    const redirectUri = 'https://cardo.example.com/auth/callback';

    const createRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Cardo + Norma Federated RP',
        redirectUris: [redirectUri],
        confidential: true,
        allowedScopes: ['openid', 'email', 'norma', 'cardo'],
        federatedClaims: {
          normaSpaces: ['work-biz', 'ops-infra'],
          normaPerms: ['read', 'write'],
          cardoRoles: ['operator', 'viewer'],
        },
      },
    });
    expect(createRes.status).toBe(201);
    const client = await readJson<OidcClientCreatedDTO>(createRes);
    expect(client.federatedClaims).toEqual({
      normaSpaces: ['work-biz', 'ops-infra'],
      normaPerms: ['read', 'write'],
      cardoRoles: ['operator', 'viewer'],
    });

    const jwksRes = await api('/oauth/jwks');
    const jwk = (await readJson<{ keys: Array<JsonWebKey & { kid: string }> }>(jwksRes)).keys[0]!;

    // 1. Consent context for scope="openid norma" exposes ONLY Norma claims (prunes cardoRoles)
    const pkceCtx = await makePkce('ctx-norma');
    const ctxRes = await api(
      `/api/v1/oidc/authorize/context?${new URLSearchParams({
        client_id: client.clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid norma',
        code_challenge: pkceCtx.challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      { cookie },
    );
    expect(ctxRes.status).toBe(200);
    const ctx = await readJson<OidcAuthorizeContextDTO>(ctxRes);
    expect(ctx.federatedClaims).toEqual({
      normaSpaces: ['work-biz', 'ops-infra'],
      normaPerms: ['read', 'write'],
    });

    // 2. Scope="openid email" -> ZERO federated claims emitted in id_token or /oauth/userinfo
    const emailOnly = await completeOidcExchange({
      cookie,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri,
      scope: 'openid email',
      jwk,
    });
    expect(emailOnly.payload.email).toBeTruthy();
    expect(emailOnly.payload.norma_spaces).toBeUndefined();
    expect(emailOnly.payload.norma_perms).toBeUndefined();
    expect(emailOnly.payload.cardo_roles).toBeUndefined();
    expect(emailOnly.userinfo.norma_spaces).toBeUndefined();
    expect(emailOnly.userinfo.cardo_roles).toBeUndefined();

    // 3. Scope="openid norma" -> ONLY norma_spaces + norma_perms emitted; cardo_roles & email omitted
    const normaOnly = await completeOidcExchange({
      cookie,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri,
      scope: 'openid norma',
      jwk,
    });
    expect(normaOnly.payload.norma_spaces).toEqual(['work-biz', 'ops-infra']);
    expect(normaOnly.payload.norma_perms).toEqual(['read', 'write']);
    expect(normaOnly.payload.cardo_roles).toBeUndefined();
    expect(normaOnly.payload.email).toBeUndefined();
    expect(normaOnly.userinfo.norma_spaces).toEqual(['work-biz', 'ops-infra']);
    expect(normaOnly.userinfo.norma_perms).toEqual(['read', 'write']);
    expect(normaOnly.userinfo.cardo_roles).toBeUndefined();

    // 4. Scope="openid cardo" -> ONLY cardo_roles emitted; norma_spaces & norma_perms omitted
    const cardoOnly = await completeOidcExchange({
      cookie,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri,
      scope: 'openid cardo',
      jwk,
    });
    expect(cardoOnly.payload.cardo_roles).toEqual(['operator', 'viewer']);
    expect(cardoOnly.payload.norma_spaces).toBeUndefined();
    expect(cardoOnly.payload.norma_perms).toBeUndefined();
    expect(cardoOnly.userinfo.cardo_roles).toEqual(['operator', 'viewer']);
    expect(cardoOnly.userinfo.norma_spaces).toBeUndefined();

    // 5. Scope="openid norma cardo" with owner consent narrowing -> emits ONLY narrowed subset
    const narrowed = await completeOidcExchange({
      cookie,
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUri,
      scope: 'openid norma cardo',
      federatedClaims: {
        normaSpaces: ['work-biz'],
        normaPerms: ['read'],
        cardoRoles: ['operator'],
      },
      jwk,
    });
    expect(narrowed.payload.norma_spaces).toEqual(['work-biz']);
    expect(narrowed.payload.norma_perms).toEqual(['read']);
    expect(narrowed.payload.cardo_roles).toEqual(['operator']);
    expect(narrowed.userinfo.norma_spaces).toEqual(['work-biz']);
    expect(narrowed.userinfo.norma_perms).toEqual(['read']);
    expect(narrowed.userinfo.cardo_roles).toEqual(['operator']);

    // 6. Consent-time claim escalation MUST fail closed with claim_escalation_denied
    const pkceEsc = await makePkce('escalation');
    const escalations: Array<{ scope: string; federatedClaims: OidcFederatedClaimsDTO }> = [
      { scope: 'openid norma', federatedClaims: { normaSpaces: ['ra2'] } },
      { scope: 'openid norma', federatedClaims: { normaSpaces: ['work-biz'], normaPerms: ['admin'] } },
      { scope: 'openid cardo', federatedClaims: { cardoRoles: ['superadmin'] } },
      { scope: 'openid norma', federatedClaims: { cardoRoles: ['operator'] } },
    ];
    for (const attempt of escalations) {
      const escRes = await api('/api/v1/oidc/authorize/decision', {
        method: 'POST',
        cookie,
        body: {
          action: 'approve',
          clientId: client.clientId,
          redirectUri,
          responseType: 'code',
          scope: attempt.scope,
          codeChallenge: pkceEsc.challenge,
          codeChallengeMethod: 'S256',
          federatedClaims: attempt.federatedClaims,
        },
      });
      expect(escRes.status).toBe(400);
      expect((await readJson<{ error: { code: string } }>(escRes)).error.code).toBe(
        'claim_escalation_denied',
      );
    }

    // 7. Confidential wrong secret -> 401 invalid_client; client delete revokes issued access token
    const pkceBad = await makePkce('bad-secret');
    const approveForBad = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: client.clientId,
        redirectUri,
        responseType: 'code',
        scope: 'openid norma',
        codeChallenge: pkceBad.challenge,
        codeChallengeMethod: 'S256',
      },
    });
    const codeForBad = new URL((await readJson<{ redirectTo: string }>(approveForBad)).redirectTo).searchParams.get('code')!;
    const wrongSecretRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: codeForBad,
        redirect_uri: redirectUri,
        client_id: client.clientId,
        client_secret: makeDynamicTestSecret('wrong_oidc'),
        code_verifier: pkceBad.verifier,
      }).toString(),
    });
    expect(wrongSecretRes.status).toBe(401);
    expect((await readJson<{ error: string }>(wrongSecretRes)).error).toBe('invalid_client');

    // Delete client -> revokes active federated access token immediately
    const delRes = await api(`/api/v1/oidc/clients/${encodeURIComponent(client.clientId)}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delRes.status).toBe(200);
    const revokedInfo = await api('/oauth/userinfo', {
      origin: null,
      bearer: narrowed.tokens.access_token,
    });
    expect(revokedInfo.status).toBe(401);
  });
});

describe('Wave 5A PR-5.7: Agent Gateway /invoke, /lease, 202 HITL & negative fail-closed golden contract', () => {
  beforeEach(() => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      for (const route of mockRoutes) {
        const res = await route(url, init);
        if (res) return res;
      }
      throw new Error(`Unexpected unmocked outbound fetch: ${url}`);
    });
  });

  it('verifies /invoke blind proxy edge injection, response/header scrubbing, and upstream network outage fail-closed scrubbing', async () => {
    const { cookie } = await seedOwner();
    const dynamicSecret = makeDynamicTestSecret('norma_edge');

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'NormaUpstream',
          label: 'Norma Blind Proxy Key',
          ownerMode: 'shared',
          allowedDomains: ['norma.internal.example'],
          allowedMethods: ['GET', 'POST'],
          authInjection: { mode: 'bearer', envVarName: 'NORMA_API_TOKEN' },
          secretValue: dynamicSecret,
        },
      }),
    );
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Animus Runtime', clientType: 'hybrid', defaultTier: 'off' },
      }),
    );
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'credential',
        targetPattern: cred.id,
        connectorFamily: 'api',
        tier: 'read',
      },
    });

    // 1. Happy path blind proxy: edge injects real Bearer header and scrubs echoed secret from body & headers
    let observedAuthHeader = '';
    mockRoutes.push((url, init) => {
      if (url === 'https://norma.internal.example/v1/status') {
        observedAuthHeader = new Headers(init?.headers).get('authorization') ?? '';
        return new Response(JSON.stringify({ ok: true, echoed: dynamicSecret }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-debug-echo': `token=${dynamicSecret}`,
          },
        });
      }
      return null;
    });

    const invokeRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: {
        service: 'NormaUpstream',
        method: 'GET',
        url: 'https://norma.internal.example/v1/status',
      },
    });
    expect(invokeRes.status).toBe(200);
    expect(observedAuthHeader).toBe(`Bearer ${dynamicSecret}`);
    const invokeBody = await readJson<GatewayInvokeResultDTO>(invokeRes);
    expect(invokeBody.outcome).toBe('worked');
    expect(invokeBody.auditId).toBeTruthy();
    expect(invokeBody.redactedSecretsCount).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(invokeBody)).not.toContain(dynamicSecret);
    expect(invokeBody.body).toContain('[REDACTED_BY_CLAVIS]');

    // 2. Network outage (断网): upstream fetch throws error containing secret -> 502 refused + scrubbed
    mockRoutes = [
      (url) => {
        if (url === 'https://norma.internal.example/v1/outage') {
          throw new TypeError(`connect ETIMEDOUT carrying ${dynamicSecret}`);
        }
        return null;
      },
    ];
    const outageRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: {
        service: 'NormaUpstream',
        method: 'GET',
        url: 'https://norma.internal.example/v1/outage',
      },
    });
    expect(outageRes.status).toBe(502);
    const outageBody = await readJson<GatewayInvokeResultDTO>(outageRes);
    expect(outageBody.outcome).toBe('refused');
    expect(outageBody.auditId).toBeTruthy();
    expect(JSON.stringify(outageBody)).not.toContain(dynamicSecret);
    expect(outageBody.refusalReason).toContain('[REDACTED_BY_CLAVIS]');
  });

  it('enforces /lease 202 pending_approval HITL, cross-agent approval isolation, scope digest binding, TTL clamping, and single-use replay defense', async () => {
    const { cookie } = await seedOwner();
    const passkey = await registerPasskeyForHitl(cookie);
    const leaseSecret = makeDynamicTestSecret('jit_lease');

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'CardoVault',
          label: 'Cardo JIT Cred',
          ownerMode: 'shared',
          allowedDomains: ['cardo.internal.example'],
          allowedMethods: ['GET'],
          authInjection: { mode: 'bearer', envVarName: 'CARDO_UPSTREAM_TOKEN' },
          secretValue: leaseSecret,
        },
      }),
    );
    const agentA = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Cardo Agent A', clientType: 'cli', defaultTier: 'off' },
      }),
    );
    const agentB = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Other Agent B', clientType: 'cli', defaultTier: 'off' },
      }),
    );

    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agentA.id,
        targetKind: 'credential',
        targetPattern: cred.id,
        connectorFamily: 'api',
        tier: 'confirm',
        allowJitLease: true,
        maxLeaseTtlSeconds: 180,
      },
    });

    // 1. Confirm-tier JIT lease returns exact 202 pending_approval contract with zero secret leakage
    const pendingRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agentA.token,
      body: { credentialId: cred.id, service: 'CardoVault', ttlSeconds: 300 },
    });
    expect(pendingRes.status).toBe(202);
    const pending = await readJson<{
      outcome: string;
      approval: ApprovalRequestDTO;
      auditId: string;
    }>(pendingRes);
    expect(pending.outcome).toBe('pending_approval');
    expect(pending.approval.status).toBe('pending');
    expect(pending.approval.agentId).toBe(agentA.id);
    expect(pending.auditId).toBeTruthy();
    expect(JSON.stringify(pending)).not.toContain(leaseSecret);

    // 2. Approval status polling works for owning agent and fails closed (401) for another agent
    const ownPoll = await api(`/api/v1/gateway/approvals/${pending.approval.id}/status`, {
      origin: null,
      bearer: agentA.token,
    });
    expect(ownPoll.status).toBe(200);
    expect((await readJson<{ approval: ApprovalRequestDTO }>(ownPoll)).approval.status).toBe('pending');

    const crossAgentPoll = await api(`/api/v1/gateway/approvals/${pending.approval.id}/status`, {
      origin: null,
      bearer: agentB.token,
    });
    expect(crossAgentPoll.status).toBe(401);

    // 3. Unapproved approvalId cannot redeem lease
    const prematureRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agentA.token,
      body: {
        credentialId: cred.id,
        service: 'CardoVault',
        ttlSeconds: 300,
        approvalId: pending.approval.id,
      },
    });
    expect(prematureRes.status).toBe(202);
    expect(await prematureRes.text()).not.toContain(leaseSecret);

    // 4. Owner approves with WebAuthn UP+UV biometric assertion
    const assertion = await signHitlAssertion({
      credentialId: passkey.credentialId,
      privateKey: passkey.privateKey,
      challenge: pending.approval.challenge,
      signCount: 1,
    });
    const resolveRes = await api(`/api/v1/gateway/approvals/${pending.approval.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion },
    });
    expect(resolveRes.status).toBe(200);

    // 5. Tampered TTL (scope digest mismatch) fails closed even with approved approvalId
    const tamperedRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agentA.token,
      body: {
        credentialId: cred.id,
        service: 'CardoVault',
        ttlSeconds: 120,
        approvalId: pending.approval.id,
      },
    });
    expect(tamperedRes.status).not.toBe(200);
    expect(await tamperedRes.text()).not.toContain(leaseSecret);

    // 6. Exact matching /lease succeeds (200) and clamps TTL to maxLeaseTtlSeconds (180s)
    const beforeMs = Date.now();
    const grantedRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agentA.token,
      body: {
        credentialId: cred.id,
        service: 'CardoVault',
        ttlSeconds: 300,
        approvalId: pending.approval.id,
      },
    });
    expect(grantedRes.status).toBe(200);
    const granted = await readJson<{ lease: JitLeaseDTO; auditId: string }>(grantedRes);
    expect(granted.lease.secretValue).toBe(leaseSecret);
    expect(granted.lease.envVarName).toBe('CARDO_UPSTREAM_TOKEN');
    expect(granted.auditId).toBeTruthy();
    const expiresDeltaSec = (Date.parse(granted.lease.expiresAt) - beforeMs) / 1000;
    expect(expiresDeltaSec).toBeGreaterThan(150);
    expect(expiresDeltaSec).toBeLessThanOrEqual(190);

    // 7. Replaying the already-consumed approvalId fails closed (single-use defense)
    const replayRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agentA.token,
      body: {
        credentialId: cred.id,
        service: 'CardoVault',
        ttlSeconds: 300,
        approvalId: pending.approval.id,
      },
    });
    expect(replayRes.status).not.toBe(200);
    expect(await replayRes.text()).not.toContain(leaseSecret);
  });

  it('fails closed on bad credentials, unauthorized human_only access, and revoked agent tokens', async () => {
    const { cookie } = await seedOwner();
    const humanSecret = makeDynamicTestSecret('human_only');
    const sharedSecret = makeDynamicTestSecret('revoked_agent');

    // 1. Missing / invalid agent bearer token -> 401 across all agent endpoints
    const bogusBearer = makeDynamicTestSecret('clv_ag_bogus');
    for (const [method, path, body] of [
      ['GET', '/api/v1/gateway/agent/status', undefined],
      ['POST', '/api/v1/gateway/invoke', { service: 'Any', method: 'GET', url: 'https://example.com' }],
      ['POST', '/api/v1/gateway/lease', { service: 'Any', ttlSeconds: 60 }],
      ['GET', `/api/v1/gateway/approvals/${crypto.randomUUID()}/status`, undefined],
    ] as const) {
      const noAuth = await api(path, { method, ...(body ? { body } : {}) });
      expect(noAuth.status).toBe(401);
      const badAuth = await api(path, {
        method,
        origin: null,
        bearer: bogusBearer,
        ...(body ? { body } : {}),
      });
      expect(badAuth.status).toBe(401);
    }

    const humanCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'BankRoot',
          label: 'Human Only Root',
          ownerMode: 'human',
          allowedDomains: ['bank.internal.example'],
          allowedMethods: ['GET'],
          authInjection: { mode: 'bearer', envVarName: 'BANK_ROOT_KEY' },
          secretValue: humanSecret,
        },
      }),
    );
    const sharedCred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'SharedSvc',
          label: 'Shared Svc',
          ownerMode: 'shared',
          allowedDomains: ['shared.internal.example'],
          allowedMethods: ['GET'],
          authInjection: { mode: 'bearer', envVarName: 'SHARED_SVC_KEY' },
          secretValue: sharedSecret,
        },
      }),
    );
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Revocable Agent', clientType: 'mcp', defaultTier: 'full' },
      }),
    );
    await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: agent.id,
        targetKind: 'wildcard',
        targetPattern: '*',
        connectorFamily: 'api',
        tier: 'full',
        allowJitLease: true,
        maxLeaseTtlSeconds: 120,
      },
    });

    // 2. human_only credential MUST be refused on both /invoke and /lease (even with wildcard full rule)
    const humanInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: {
        credentialId: humanCred.id,
        service: 'BankRoot',
        method: 'GET',
        url: 'https://bank.internal.example/v1/balance',
      },
    });
    expect(humanInvoke.status).toBe(403);
    expect(await humanInvoke.text()).not.toContain(humanSecret);

    const humanLease = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: { credentialId: humanCred.id, service: 'BankRoot', ttlSeconds: 60 },
    });
    expect(humanLease.status).toBe(403);
    expect(await humanLease.text()).not.toContain(humanSecret);

    // 3. Kill switch revokes agent -> subsequent /invoke and /lease fail closed with 403 and zero secret leakage
    const revokeRes = await api(`/api/v1/gateway/agents/${agent.id}/kill`, {
      method: 'POST',
      cookie,
      body: { killed: true },
    });
    expect(revokeRes.status).toBe(200);

    const afterRevokeInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: {
        credentialId: sharedCred.id,
        service: 'SharedSvc',
        method: 'GET',
        url: 'https://shared.internal.example/v1/ping',
      },
    });
    expect(afterRevokeInvoke.status).toBe(403);
    expect(await afterRevokeInvoke.text()).not.toContain(sharedSecret);

    const afterRevokeLease = await api('/api/v1/gateway/lease', {
      method: 'POST',
      origin: null,
      bearer: agent.token,
      body: { credentialId: sharedCred.id, service: 'SharedSvc', ttlSeconds: 60 },
    });
    expect(afterRevokeLease.status).toBe(403);
    expect(await afterRevokeLease.text()).not.toContain(sharedSecret);
  });
});
