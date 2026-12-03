import { beforeEach, describe, expect, it } from 'vitest';
import { bytesToBase64, utf8, type PasskeyLoginOptionsDTO } from '@clavis/shared';
import { TEST_EMAIL, TEST_ORIGIN, api, cookieFrom, readJson, resetState, seedOwner } from './helpers';

async function createP256Passkey() {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = new Uint8Array(
    (await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer,
  );
  return {
    credentialId: `pk-${crypto.randomUUID()}`,
    publicKeySpki: bytesToBase64(spki),
    privateKey: pair.privateKey,
  };
}

async function signAssertion(input: {
  credentialId: string;
  privateKey: CryptoKey;
  challenge: string;
  origin: string;
  rpId: string;
  flags?: number;
  signCount: number;
}) {
  const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(input.rpId)));
  const authData = new Uint8Array(37);
  authData.set(rpHash, 0);
  authData[32] = input.flags ?? 0x05; // UP + UV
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

async function registerPasskey(cookie: string) {
  const key = await createP256Passkey();
  const chalRes = await api('/api/v1/gateway/webauthn/challenges', {
    method: 'POST',
    cookie,
    body: { purpose: 'register' },
  });
  expect(chalRes.status).toBe(201);
  const ch = await readJson<{
    id: string;
    challenge: string;
    rpId: string;
    origin: string;
    userId?: string;
  }>(chalRes);
  expect(ch.userId).toBeTruthy();

  const clientDataJSON = bytesToBase64(
    utf8(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: bytesToBase64(utf8(ch.challenge)),
        origin: ch.origin,
      }),
    ),
  );
  const regRes = await api('/api/v1/gateway/webauthn/credentials', {
    method: 'POST',
    cookie,
    body: {
      credentialId: key.credentialId,
      label: 'Mac Touch ID',
      publicKeySpki: key.publicKeySpki,
      transports: ['internal'],
      challengeId: ch.id,
      clientDataJSON,
    },
  });
  expect(regRes.status).toBe(201);
  return { key, userId: ch.userId! };
}

describe('owner console Passkey (WebAuthn) login', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('signs in owner with registered ES256 passkey, persists stable webauthn_user_id, and blocks replays/rollbacks', async () => {
    // Before setup -> disabled
    const preSetup = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    expect(preSetup.enabled).toBe(false);

    const { cookie } = await seedOwner();

    // Owner exists, no passkey registered yet -> disabled
    const noKeys = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    expect(noKeys.enabled).toBe(false);

    // Register passkey and verify stable userId across challenge calls
    const { key, userId } = await registerPasskey(cookie);
    const secondChal = await readJson<{ userId?: string }>(
      await api('/api/v1/gateway/webauthn/challenges', {
        method: 'POST',
        cookie,
        body: { purpose: 'register' },
      }),
    );
    expect(secondChal.userId).toBe(userId);

    // Public passkey login options never expose owner email
    const optsRes = await api('/api/v1/auth/passkey/options');
    expect(optsRes.status).toBe(200);
    const optsText = await optsRes.text();
    expect(optsText).not.toContain(TEST_EMAIL);
    const opts = JSON.parse(optsText) as PasskeyLoginOptionsDTO;
    expect(opts.enabled).toBe(true);
    expect(opts.challengeId).toBeTruthy();
    expect(opts.challenge).toBeTruthy();
    expect(opts.rpId).toBe('clavis.test');
    expect(opts.allowCredentialIds).toContain(key.credentialId);

    // Sign valid assertion with signCount=1
    const assertion1 = await signAssertion({
      credentialId: key.credentialId,
      privateKey: key.privateKey,
      challenge: opts.challenge!,
      origin: TEST_ORIGIN,
      rpId: opts.rpId!,
      signCount: 1,
    });

    const loginRes = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: { challengeId: opts.challengeId, assertion: assertion1 },
    });
    expect(loginRes.status).toBe(200);
    const newCookie = cookieFrom(loginRes);
    const loginBody = await readJson<{ session: { authenticated: boolean; owner: { email: string } } }>(
      loginRes,
    );
    expect(loginBody.session.authenticated).toBe(true);
    expect(loginBody.session.owner.email).toBe(TEST_EMAIL);

    // Session cookie works on authenticated endpoints
    const sessionCheck = await readJson<{ authenticated: boolean }>(
      await api('/api/v1/auth/session', { cookie: newCookie }),
    );
    expect(sessionCheck.authenticated).toBe(true);

    // Replay of the same challengeId MUST fail
    const replayRes = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: { challengeId: opts.challengeId, assertion: assertion1 },
    });
    expect(replayRes.status).toBe(401);

    // Sign-count rollback (signCount=1 again on fresh challenge) MUST fail
    const opts2 = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    const rollbackAssertion = await signAssertion({
      credentialId: key.credentialId,
      privateKey: key.privateKey,
      challenge: opts2.challenge!,
      origin: TEST_ORIGIN,
      rpId: opts2.rpId!,
      signCount: 1,
    });
    const rollbackRes = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: { challengeId: opts2.challengeId, assertion: rollbackAssertion },
    });
    expect(rollbackRes.status).toBe(401);

    // Missing UV flag (flags=0x01) MUST fail
    const opts3 = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    const noUvAssertion = await signAssertion({
      credentialId: key.credentialId,
      privateKey: key.privateKey,
      challenge: opts3.challenge!,
      origin: TEST_ORIGIN,
      rpId: opts3.rpId!,
      flags: 0x01,
      signCount: 2,
    });
    const noUvRes = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: { challengeId: opts3.challengeId, assertion: noUvAssertion },
    });
    expect(noUvRes.status).toBe(401);

    // Fresh assertion with strictly higher signCount=2 succeeds
    const opts4 = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    const goodAssertion2 = await signAssertion({
      credentialId: key.credentialId,
      privateKey: key.privateKey,
      challenge: opts4.challenge!,
      origin: TEST_ORIGIN,
      rpId: opts4.rpId!,
      signCount: 2,
    });
    const loginRes2 = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: { challengeId: opts4.challengeId, assertion: goodAssertion2 },
    });
    expect(loginRes2.status).toBe(200);
  });

  it('rate-limits repeated passkey sign-in failures', async () => {
    const { cookie } = await seedOwner();
    const { key } = await registerPasskey(cookie);
    for (let i = 0; i < 8; i += 1) {
      const opts = await readJson<PasskeyLoginOptionsDTO>(
        await api('/api/v1/auth/passkey/options'),
      );
      const badAssertion = await signAssertion({
        credentialId: key.credentialId,
        privateKey: key.privateKey,
        challenge: 'wrong-challenge',
        origin: TEST_ORIGIN,
        rpId: opts.rpId!,
        signCount: i + 1,
      });
      const res = await api('/api/v1/auth/passkey/login', {
        method: 'POST',
        body: { challengeId: opts.challengeId, assertion: badAssertion },
      });
      expect(res.status).toBe(401);
    }

    const optsLocked = await readJson<PasskeyLoginOptionsDTO>(
      await api('/api/v1/auth/passkey/options'),
    );
    const lockedRes = await api('/api/v1/auth/passkey/login', {
      method: 'POST',
      body: {
        challengeId: optsLocked.challengeId,
        assertion: await signAssertion({
          credentialId: key.credentialId,
          privateKey: key.privateKey,
          challenge: optsLocked.challenge!,
          origin: TEST_ORIGIN,
          rpId: optsLocked.rpId!,
          signCount: 99,
        }),
      },
    });
    expect(lockedRes.status).toBe(429);
  });

  it('rate-limits GET /api/v1/auth/passkey/options per IP to prevent challenge flooding', async () => {
    const { cookie } = await seedOwner();
    await registerPasskey(cookie);

    const attackerIp = '203.0.113.10';
    for (let i = 0; i < 20; i += 1) {
      const res = await api('/api/v1/auth/passkey/options', {
        headers: { 'cf-connecting-ip': attackerIp },
      });
      expect(res.status).toBe(200);
    }

    const blocked = await api('/api/v1/auth/passkey/options', {
      headers: { 'cf-connecting-ip': attackerIp },
    });
    expect(blocked.status).toBe(429);
    expect((await readJson<{ error: { code: string } }>(blocked)).error.code).toBe('rate_limited');

    // Different client IP remains unaffected
    const otherIpRes = await api('/api/v1/auth/passkey/options', {
      headers: { 'cf-connecting-ip': '203.0.113.11' },
    });
    expect(otherIpRes.status).toBe(200);
  });
});
