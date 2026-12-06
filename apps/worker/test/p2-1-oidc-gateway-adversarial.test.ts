import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import { bytesToBase64Url, concatBytes, randomBytes, utf8 } from '@clavis/shared';
import { TEST_ORIGIN, api, env, readJson, resetState, seedOwner } from './helpers';

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', utf8(input));
  return bytesToBase64Url(new Uint8Array(digest));
}

async function generatePasskeyMaterial(): Promise<{
  credentialId: string;
  publicKeySpki: string;
  privateKey: CryptoKey;
}> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  return {
    credentialId: `pk-${bytesToBase64Url(randomBytes(16))}`,
    publicKeySpki: bytesToBase64Url(spki),
    privateKey: pair.privateKey,
  };
}

async function signWebAuthnAssertion(input: {
  privateKey: CryptoKey;
  credentialId: string;
  challenge: string;
  origin: string;
  rpId: string;
  signCount: number;
  flags?: number;
}): Promise<{
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}> {
  const clientData = utf8(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: input.challenge,
      origin: input.origin,
    }),
  );
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(input.rpId)));
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = input.flags ?? 0x05; // UP (0x01) | UV (0x04)
  authData[33] = (input.signCount >>> 24) & 0xff;
  authData[34] = (input.signCount >>> 16) & 0xff;
  authData[35] = (input.signCount >>> 8) & 0xff;
  authData[36] = input.signCount & 0xff;

  const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientData));
  const signedData = concatBytes(authData, clientDataHash);
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    input.privateKey,
    signedData,
  );

  return {
    credentialId: input.credentialId,
    authenticatorData: bytesToBase64Url(authData),
    clientDataJSON: bytesToBase64Url(clientData),
    signature: bytesToBase64Url(new Uint8Array(sigBuf)),
  };
}

function base64UrlDecodeToBytes(b64u: string): Uint8Array {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

describe('P2-1 Dimension 2 & 3: OIDC Federated Claims, Gateway Invoke/Lease, WebAuthn HITL & Kill Switch', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('enforces OIDC ES256 signature integrity, norma_spaces/cardo_roles fail-closed projection, and RFC 6749 code-replay token revocation', async () => {
    const { cookie } = await seedOwner();

    // 1. Register confidential OIDC client with explicit norma + cardo scopes & claims
    const createClientRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Norma & Cardo Bench Client',
        redirectUris: ['https://rp.example.test/callback'],
        confidential: true,
        allowedScopes: ['openid', 'email', 'profile', 'norma', 'cardo'],
        federatedClaims: {
          normaSpaces: ['alpha', 'beta'],
          normaPerms: ['read', 'write'],
          cardoRoles: ['operator'],
        },
      },
    });
    expect(createClientRes.status).toBe(201);
    const createdClient = await readJson<{
      clientId: string;
      clientSecret: string | null;
    }>(createClientRes);

    const codeVerifier = bytesToBase64Url(randomBytes(48));
    const codeChallenge = await sha256Base64Url(codeVerifier);
    const nonce = bytesToBase64Url(randomBytes(16));

    // 2. Claim escalation attempt in authorize decision MUST fail closed
    const escalateRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: createdClient.clientId,
        redirectUri: 'https://rp.example.test/callback',
        responseType: 'code',
        scope: 'openid email norma cardo',
        nonce,
        codeChallenge,
        codeChallengeMethod: 'S256',
        federatedClaims: {
          normaSpaces: ['alpha', 'unauthorized-admin-space'],
          cardoRoles: ['superadmin'],
        },
      },
    });
    expect(escalateRes.status).toBe(400);
    const escalateErr = await readJson<{ error: { code: string } }>(escalateRes);
    expect(escalateErr.error.code).toBe('claim_escalation_denied');

    // 3. Legitimate narrowed authorization succeeds
    const approveRes = await api('/api/v1/oidc/authorize/decision', {
      method: 'POST',
      cookie,
      body: {
        action: 'approve',
        clientId: createdClient.clientId,
        redirectUri: 'https://rp.example.test/callback',
        responseType: 'code',
        scope: 'openid email norma cardo',
        nonce,
        codeChallenge,
        codeChallengeMethod: 'S256',
        federatedClaims: {
          normaSpaces: ['alpha'],
          normaPerms: ['read'],
          cardoRoles: ['operator'],
        },
      },
    });
    expect(approveRes.status).toBe(200);
    const { redirectTo } = await readJson<{ redirectTo: string }>(approveRes);
    const authCode = new URL(redirectTo).searchParams.get('code')!;
    expect(authCode).toBeTruthy();

    // 4. Redeem authorization code -> ES256 id_token + access_token
    const tokenRes = await api('/oauth/token', {
      method: 'POST',
      body: {
        grant_type: 'authorization_code',
        code: authCode,
        redirect_uri: 'https://rp.example.test/callback',
        client_id: createdClient.clientId,
        client_secret: createdClient.clientSecret ?? "",
        code_verifier: codeVerifier,
      },
    });
    expect(tokenRes.status).toBe(200);
    const tokenData = await readJson<{
      access_token: string;
      id_token: string;
      expires_in: number;
    }>(tokenRes);

    // 5. Verify ES256 id_token cryptographically against /oauth/jwks
    const jwksRes = await api('/oauth/jwks');
    expect(jwksRes.status).toBe(200);
    const jwks = await readJson<{ keys: JsonWebKey[] }>(jwksRes);
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);
    const pubKey = await crypto.subtle.importKey(
      'jwk',
      jwks.keys[0],
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );

    const [hB64, pB64, sB64] = tokenData.id_token.split('.');
    const sigOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      base64UrlDecodeToBytes(sB64),
      utf8(`${hB64}.${pB64}`),
    );
    expect(sigOk).toBe(true);

    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(pB64))) as Record<
      string,
      unknown
    >;
    expect(payload.iss).toBe(TEST_ORIGIN);
    expect(payload.aud).toBe(createdClient.clientId);
    expect(payload.norma_spaces).toEqual(['alpha']);
    expect(payload.norma_perms).toEqual(['read']);
    expect(payload.cardo_roles).toEqual(['operator']);

    // 6. Tampered norma_spaces / cardo_roles in id_token MUST fail signature verification
    const tamperedPayload = bytesToBase64Url(
      utf8(JSON.stringify({ ...payload, norma_spaces: ['alpha', 'root'], cardo_roles: ['admin'] })),
    );
    const tamperedSigOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      base64UrlDecodeToBytes(sB64),
      utf8(`${hB64}.${tamperedPayload}`),
    );
    expect(tamperedSigOk).toBe(false);

    // 7. UserInfo works before replay
    const userinfoBefore = await api('/oauth/userinfo', {
      bearer: tokenData.access_token,
    });
    expect(userinfoBefore.status).toBe(200);

    // 8. Authorization code replay MUST fail closed AND revoke issued access_token
    const replayRes = await api('/oauth/token', {
      method: 'POST',
      body: {
        grant_type: 'authorization_code',
        code: authCode,
        redirect_uri: 'https://rp.example.test/callback',
        client_id: createdClient.clientId,
        client_secret: createdClient.clientSecret ?? "",
        code_verifier: codeVerifier,
      },
    });
    expect(replayRes.status).toBe(400);

    const userinfoAfterReplay = await api('/oauth/userinfo', {
      bearer: tokenData.access_token,
    });
    expect(userinfoAfterReplay.status).toBe(401);
  });

  it('enforces Gateway /invoke & /lease HTTP 202 WebAuthn HITL single-use consumption, TTL expiry, scope attack matrix, and Kill Switch', async () => {
    const { cookie } = await seedOwner();

    // Dynamically construct runtime test secret (zero static secret literals)
    const runtimeSecret = `clv_dyn_${bytesToBase64Url(randomBytes(24))}`;

    // 1. Create credential with strict domain, path, and method policies
    const credRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'BenchAPI',
        label: 'BenchAPI Key',
        ownerMode: 'shared',
        allowedDomains: ['api.example.test'],
        allowedPaths: ['/v1/items/**'],
        deniedPaths: ['/v1/admin/**'],
        allowedMethods: ['GET', 'POST'],
        secretValue: runtimeSecret,
      },
    });
    expect(credRes.status).toBe(201);
    const cred = await readJson<{ id: string }>(credRes);

    // 2. Create agent connection (defaultTier: confirm) and grant confirm + allowJitLease with max 120s TTL
    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'Bench Agent', clientType: 'hybrid', expiresInDays: 7, defaultTier: 'confirm' },
    });
    expect(agentRes.status).toBe(201);
    const createdAgent = await readJson<{ id: string; token: string }>(agentRes);

    const ruleRes = await api('/api/v1/gateway/rules', {
      method: 'PUT',
      cookie,
      body: {
        agentId: createdAgent.id,
        targetKind: 'credential',
        targetPattern: cred.id,
        connectorFamily: 'api',
        tier: 'confirm',
        allowJitLease: true,
        maxLeaseTtlSeconds: 120,
      },
    });
    expect(ruleRes.status).toBe(200);

    // 3. Register ephemeral ECDSA P-256 WebAuthn passkey dynamically
    const passkey = await generatePasskeyMaterial();
    const chRes = await api('/api/v1/gateway/webauthn/challenges', {
      method: 'POST',
      cookie,
      body: { purpose: 'register' },
    });
    expect(chRes.status).toBe(201);
    const ch = await readJson<{ id: string; challenge: string; origin: string; rpId: string }>(chRes);

    const regClientData = bytesToBase64Url(
      utf8(
        JSON.stringify({
          type: 'webauthn.create',
          challenge: ch.challenge,
          origin: ch.origin,
        }),
      ),
    );
    const regRes = await api('/api/v1/gateway/webauthn/credentials', {
      method: 'POST',
      cookie,
      body: {
        credentialId: passkey.credentialId,
        label: 'Bench Passkey',
        publicKeySpki: passkey.publicKeySpki,
        challengeId: ch.id,
        clientDataJSON: regClientData,
      },
    });
    expect(regRes.status).toBe(201);

    // 4. Scope / SSRF / method attack matrix on /api/v1/gateway/invoke MUST fail closed before approval
    const ssrfRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: createdAgent.token,
      body: {
        credentialId: cred.id,
        method: 'GET',
        url: 'http://169.254.169.254/latest/meta-data/',
      },
    });
    expect(ssrfRes.status).toBe(403);

    const deniedPathRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: createdAgent.token,
      body: {
        credentialId: cred.id,
        method: 'GET',
        url: 'https://api.example.test/v1/admin/keys',
      },
    });
    expect(deniedPathRes.status).toBe(403);

    const disallowedMethodRes = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: createdAgent.token,
      body: {
        credentialId: cred.id,
        method: 'DELETE',
        url: 'https://api.example.test/v1/items/42',
      },
    });
    expect(disallowedMethodRes.status).toBe(403);

    // 5. Scoped Capability Token MUST NOT be able to escalate to jit.lease
    const capRes = await api('/api/v1/gateway/capabilities', {
      method: 'POST',
      cookie,
      body: {
        label: 'Read-only Cap',
        credentialIds: [cred.id],
        allowedTools: ['http.get'],
        tier: 'read',
      },
    });
    expect(capRes.status).toBe(201);
    const cap = await readJson<{ token: string }>(capRes);
    const capLeaseAttempt = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: cap.token,
      body: { credentialId: cred.id, ttlSeconds: 60 },
    });
    expect(capLeaseAttempt.status).toBe(403);

    // 6. Request /api/v1/gateway/lease -> HTTP 202 pending_approval
    const leasePendingRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: createdAgent.token,
      body: { credentialId: cred.id, ttlSeconds: 60 },
    });
    expect(leasePendingRes.status).toBe(202);
    const pendingData = await readJson<{
      outcome: string;
      approval: { id: string; challenge: string };
    }>(leasePendingRes);
    expect(pendingData.outcome).toBe('pending_approval');

    // 7. Approving without WebAuthn assertion fails closed (403 biometric_required)
    const noBioRes = await api(`/api/v1/gateway/approvals/${pendingData.approval.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve' },
    });
    expect(noBioRes.status).toBe(403);

    // 8. Approving with UV=0 (missing hardware biometric verification flag) fails closed (403)
    const uvZeroAssertion = await signWebAuthnAssertion({
      privateKey: passkey.privateKey,
      credentialId: passkey.credentialId,
      challenge: pendingData.approval.challenge,
      origin: ch.origin,
      rpId: ch.rpId,
      signCount: 1,
      flags: 0x01, // UP only, UV=0
    });
    const uvZeroRes = await api(`/api/v1/gateway/approvals/${pendingData.approval.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion: uvZeroAssertion },
    });
    expect(uvZeroRes.status).toBe(403);

    // 9. Approving with valid WebAuthn assertion (UP|UV, signCount=1) succeeds
    const validAssertion = await signWebAuthnAssertion({
      privateKey: passkey.privateKey,
      credentialId: passkey.credentialId,
      challenge: pendingData.approval.challenge,
      origin: ch.origin,
      rpId: ch.rpId,
      signCount: 1,
    });
    const approvedRes = await api(`/api/v1/gateway/approvals/${pendingData.approval.id}/resolve`, {
      method: 'POST',
      cookie,
      body: { decision: 'approve', assertion: validAssertion },
    });
    expect(approvedRes.status).toBe(200);

    // 10. Scope tampering: redeeming with different ttlSeconds (120 vs approved 60) fails closed
    const tamperedScopeRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: createdAgent.token,
      body: { credentialId: cred.id, ttlSeconds: 120, approvalId: pendingData.approval.id },
    });
    expect(tamperedScopeRes.status).toBe(202);

    // 11. Exact-scope redemption succeeds ONCE
    const redeemedRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: createdAgent.token,
      body: { credentialId: cred.id, ttlSeconds: 60, approvalId: pendingData.approval.id },
    });
    expect(redeemedRes.status).toBe(200);
    const redeemed = await readJson<{ lease: { secretValue: string; expiresAt: string } }>(
      redeemedRes,
    );
    expect(redeemed.lease.secretValue).toBe(runtimeSecret);

    // 12. Anti-replay: replaying the already-consumed approvalId fails closed (returns 202 new approval, never 200)
    const replayLeaseRes = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: createdAgent.token,
      body: { credentialId: cred.id, ttlSeconds: 60, approvalId: pendingData.approval.id },
    });
    expect(replayLeaseRes.status).toBe(202);
    const replayPending = await readJson<{ approval: { id: string } }>(replayLeaseRes);
    expect(replayPending.approval.id).not.toBe(pendingData.approval.id);

    // 13. TTL expiration: backdating pending approval expires_at in GatewayDO makes resolve fail closed (409)
    const gatewayStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gatewayStub, async (_instance, state) => {
      state.storage.sql.exec(
        'UPDATE approval_requests SET expires_at = ? WHERE id = ?',
        '2020-01-01T00:00:00.000Z',
        replayPending.approval.id,
      );
    });
    const expiredResolveRes = await api(
      `/api/v1/gateway/approvals/${replayPending.approval.id}/resolve`,
      {
        method: 'POST',
        cookie,
        body: { decision: 'approve', assertion: validAssertion },
      },
    );
    expect(expiredResolveRes.status).toBe(409);

    // 14. Kill Switch instant revocation blocks all subsequent /invoke and /lease requests immediately
    const killRes = await api(`/api/v1/gateway/agents/${createdAgent.id}/kill`, {
      method: 'POST',
      cookie,
      body: { killed: true },
    });
    expect(killRes.status).toBe(200);

    const postKillInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: createdAgent.token,
      body: {
        credentialId: cred.id,
        method: 'GET',
        url: 'https://api.example.test/v1/items/1',
      },
    });
    expect(postKillInvoke.status).toBe(403);

    const postKillLease = await api('/api/v1/gateway/lease', {
      method: 'POST',
      bearer: createdAgent.token,
      body: { credentialId: cred.id, ttlSeconds: 60 },
    });
    expect(postKillLease.status).toBe(403);
  });
});
