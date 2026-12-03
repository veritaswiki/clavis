import { SELF } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  utf8,
  type OidcAuthorizeContextDTO,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
} from '@clavis/shared';
import {
  api,
  createIdentity,
  readJson,
  resetState,
  seedOwner,
  TEST_EMAIL,
  TEST_ORIGIN,
} from './helpers';

async function rawFetch(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  return SELF.fetch(`${TEST_ORIGIN}${path}`, {
    redirect: 'manual',
    ...init,
  });
}

beforeEach(async () => {
  await resetState();
});

async function makePkce(verifier: string): Promise<{ verifier: string; challenge: string }> {
  const digest = await crypto.subtle.digest('SHA-256', utf8(verifier));
  return {
    verifier,
    challenge: bytesToBase64Url(new Uint8Array(digest)),
  };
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
    header: JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerB64))) as Record<
      string,
      unknown
    >,
    payload: JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64))) as Record<
      string,
      unknown
    >,
  };
}

describe('native OIDC Identity Provider', () => {
  it('completes full Authorization Code + PKCE S256 flow with alias isolation, ES256 JWKS verification, and replay defense', async () => {
    const { cookie } = await seedOwner();
    const alias = await createIdentity(cookie, 'https://grafana.example.com', 'Grafana');

    const redirectUri = 'https://grafana.example.com/login/generic_oauth';
    const createdRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Grafana',
        redirectUris: [redirectUri],
        confidential: false,
        identityId: alias.id,
      },
    });
    expect(createdRes.status).toBe(201);
    const client = await readJson<OidcClientCreatedDTO>(createdRes);
    expect(client.clientId.startsWith('clv_')).toBe(true);
    expect(client.confidential).toBe(false);
    expect(client.clientSecret).toBeNull();

    const pkce = await makePkce('clavis-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz');
    const authParams = new URLSearchParams({
      client_id: client.clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email profile',
      state: 'xyz-state-123',
      nonce: 'nonce-abc-999',
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
    });

    // Unauthenticated user is sent to /login?next=/oauth/consent?...
    const unauthRes = await rawFetch(`/oauth/authorize?${authParams.toString()}`);
    expect(unauthRes.status).toBe(302);
    const loginLoc = unauthRes.headers.get('location') ?? '';
    expect(loginLoc.startsWith('/login?next=')).toBe(true);
    expect(decodeURIComponent(loginLoc.slice('/login?next='.length))).toContain('/oauth/consent?');

    // Authenticated owner is sent straight to /oauth/consent?...
    const authRes = await rawFetch(`/oauth/authorize?${authParams.toString()}`, {
      headers: { cookie },
    });
    expect(authRes.status).toBe(302);
    const consentLoc = authRes.headers.get('location') ?? '';
    expect(consentLoc.startsWith('/oauth/consent?')).toBe(true);

    // Consent screen loads context
    const ctxRes = await api(`/api/v1/oidc/authorize/context?${authParams.toString()}`, { cookie });
    expect(ctxRes.status).toBe(200);
    const ctx = await readJson<OidcAuthorizeContextDTO>(ctxRes);
    expect(ctx.client.name).toBe('Grafana');
    expect(ctx.client.defaultIdentityId).toBe(alias.id);
    expect(ctx.redirectHost).toBe('grafana.example.com');
    expect(ctx.scopes).toEqual(['openid', 'email', 'profile']);

    // Owner approves using the per-site alias
    const approveRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: client.clientId,
        redirectUri,
        responseType: 'code',
        scope: 'openid email profile',
        state: 'xyz-state-123',
        nonce: 'nonce-abc-999',
        codeChallenge: pkce.challenge,
        codeChallengeMethod: 'S256',
        identityId: alias.id,
      },
    });
    expect(approveRes.status).toBe(200);
    const { redirectTo } = await readJson<{ redirectTo: string }>(approveRes);
    const callbackUrl = new URL(redirectTo);
    expect(callbackUrl.origin + callbackUrl.pathname).toBe(redirectUri);
    expect(callbackUrl.searchParams.get('state')).toBe('xyz-state-123');
    const code = callbackUrl.searchParams.get('code') ?? '';
    expect(code.length).toBeGreaterThan(20);

    // Reject wrong PKCE verifier
    const badPkceForm = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: client.clientId,
      code_verifier: 'wrong-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz',
    });
    const badPkceRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: badPkceForm.toString(),
    });
    expect(badPkceRes.status).toBe(400);
    expect((await readJson<{ error: string }>(badPkceRes)).error).toBe('invalid_grant');

    // Valid token exchange
    const tokenForm = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: client.clientId,
      code_verifier: pkce.verifier,
    });
    const tokenRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: tokenForm.toString(),
    });
    expect(tokenRes.status).toBe(200);
    expect(tokenRes.headers.get('cache-control')).toBe('no-store');
    const tokens = await readJson<{
      access_token: string;
      token_type: string;
      expires_in: number;
      id_token: string;
      scope: string;
    }>(tokenRes);
    expect(tokens.token_type).toBe('Bearer');
    expect(tokens.scope).toBe('openid email profile');

    // Verify ES256 id_token against /oauth/jwks
    const jwksRes = await api('/oauth/jwks');
    const jwks = await readJson<{ keys: Array<JsonWebKey & { kid: string }> }>(jwksRes);
    expect(jwks.keys).toHaveLength(1);
    const { header, payload } = await verifyEs256Jwt(tokens.id_token, jwks.keys[0]!);
    expect(header.alg).toBe('ES256');
    expect(header.kid).toBe(jwks.keys[0]!.kid);
    expect(payload.iss).toBe('https://clavis.test');
    expect(payload.aud).toBe(client.clientId);
    expect(payload.sub).toBe(`alias:${alias.id}`);
    expect(payload.email).toBe(alias.alias);
    expect(payload.email_verified).toBe(true);
    expect(payload.nonce).toBe('nonce-abc-999');

    // Fetch /oauth/userinfo with access_token
    const userinfoRes = await api('/oauth/userinfo', {
      origin: null,
      bearer: tokens.access_token,
    });
    expect(userinfoRes.status).toBe(200);
    const userinfo = await readJson<{ sub: string; email: string; email_verified: boolean }>(
      userinfoRes,
    );
    expect(userinfo.sub).toBe(`alias:${alias.id}`);
    expect(userinfo.email).toBe(alias.alias);
    expect(userinfo.email_verified).toBe(true);

    // Replaying an authorization code must fail AND revoke issued access tokens
    const replayRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: tokenForm.toString(),
    });
    expect(replayRes.status).toBe(400);
    expect((await readJson<{ error: string }>(replayRes)).error).toBe('invalid_grant');

    const revokedInfo = await api('/oauth/userinfo', {
      origin: null,
      bearer: tokens.access_token,
    });
    expect(revokedInfo.status).toBe(401);
  });

  it('enforces client_secret for confidential clients, supports denial, and blocks unregistered redirects', async () => {
    const { cookie } = await seedOwner();
    const redirectUri = 'http://localhost:3000/api/auth/callback';

    const createdRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Local App',
        redirectUris: [redirectUri],
        confidential: true,
      },
    });
    expect(createdRes.status).toBe(201);
    const client = await readJson<OidcClientCreatedDTO>(createdRes);
    expect(client.confidential).toBe(true);
    expect(client.clientSecret?.startsWith('clvs_')).toBe(true);

    // Unregistered redirect URI must never redirect (returns 400 directly)
    const badRedirect = await rawFetch(
      `/oauth/authorize?client_id=${encodeURIComponent(client.clientId)}&redirect_uri=${encodeURIComponent('https://evil.example/steal')}&response_type=code&scope=openid&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256`,
      { headers: { cookie } },
    );
    expect(badRedirect.status).toBe(400);

    const pkce = await makePkce('confidential-pkce-verifier-9876543210abcdefghijklmnopqrst');

    // Deny flow returns redirect with error=access_denied
    const denyRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'deny',
        clientId: client.clientId,
        redirectUri,
        responseType: 'code',
        scope: 'openid email',
        state: 'deny-state',
        codeChallenge: pkce.challenge,
        codeChallengeMethod: 'S256',
      },
    });
    expect(denyRes.status).toBe(200);
    const denyUrl = new URL((await readJson<{ redirectTo: string }>(denyRes)).redirectTo);
    expect(denyUrl.searchParams.get('error')).toBe('access_denied');
    expect(denyUrl.searchParams.get('state')).toBe('deny-state');

    // Approve with owner email (identityId: null)
    const approveRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: client.clientId,
        redirectUri,
        responseType: 'code',
        scope: 'openid email',
        codeChallenge: pkce.challenge,
        codeChallengeMethod: 'S256',
        identityId: null,
      },
    });
    const code = new URL((await readJson<{ redirectTo: string }>(approveRes)).redirectTo)
      .searchParams.get('code')!;

    // Reject missing secret
    const noSecretRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: client.clientId,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(noSecretRes.status).toBe(401);
    expect((await readJson<{ error: string }>(noSecretRes)).error).toBe('invalid_client');

    // Succeed with HTTP Basic auth (client_secret_basic)
    const basicCreds = btoa(
      `${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.clientSecret!)}`,
    );
    const okRes = await rawFetch('/oauth/token', {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${basicCreds}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(okRes.status).toBe(200);
    const tokens = await readJson<{ access_token: string; id_token: string }>(okRes);

    const userinfoRes = await api('/oauth/userinfo', {
      origin: null,
      bearer: tokens.access_token,
    });
    expect(userinfoRes.status).toBe(200);
    const claims = await readJson<{ sub: string; email: string }>(userinfoRes);
    expect(claims.sub.startsWith('owner:')).toBe(true);
    expect(claims.email).toBe(TEST_EMAIL);

    // List and delete client -> revokes active tokens
    const listRes = await api('/api/v1/oidc/clients', { cookie });
    const listed = await readJson<{ items: OidcClientDTO[] }>(listRes);
    expect(listed.items.some((item) => item.clientId === client.clientId)).toBe(true);

    const delRes = await api(`/api/v1/oidc/clients/${encodeURIComponent(client.clientId)}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delRes.status).toBe(200);

    const afterDelete = await api('/oauth/userinfo', {
      origin: null,
      bearer: tokens.access_token,
    });
    expect(afterDelete.status).toBe(401);
  });

  it('prevents concurrent authorization code replay during token exchange', async () => {
    const { cookie } = await seedOwner();
    const redirectUri = 'https://app.example.com/callback';
    const createdRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Race App',
        redirectUris: [redirectUri],
        confidential: false,
      },
    });
    expect(createdRes.status).toBe(201);
    const client = await readJson<OidcClientCreatedDTO>(createdRes);
    const pkce = await makePkce('race-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz');

    const approveRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: client.clientId,
        redirectUri,
        responseType: 'code',
        scope: 'openid email',
        codeChallenge: pkce.challenge,
        codeChallengeMethod: 'S256',
        identityId: null,
      },
    });
    expect(approveRes.status).toBe(200);
    const code = new URL((await readJson<{ redirectTo: string }>(approveRes)).redirectTo)
      .searchParams.get('code')!;

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: client.clientId,
      code_verifier: pkce.verifier,
    }).toString();

    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        rawFetch('/oauth/token', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body,
        }),
      ),
    );
    const statuses = results.map((r) => r.status).sort((a, b) => a - b);
    expect(statuses).toEqual([200, 400, 400, 400, 400]);

    for (const res of results) {
      if (res.status === 400) {
        const err = await readJson<{ error: string }>(res);
        expect(err.error).toBe('invalid_grant');
      }
    }
  });
});
