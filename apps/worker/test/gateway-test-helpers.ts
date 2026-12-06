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
export let mockRoutes: MockRoute[] = [];

export function addMockRoute(fn: MockRoute) {
  mockRoutes.push(fn);
}

export async function createWebAuthnKeypair() {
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

export async function signWebAuthnAssertion(input: {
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

export async function registerTestPasskey(cookie: string, label = 'MacBook Pro Touch ID') {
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


export function resetMockRoutes() {
  mockRoutes = [];
}

export function installGatewayFetchMock() {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    for (const route of mockRoutes) {
      const res = route(url, init);
      if (res) return res;
    }
    return new Response(JSON.stringify({ error: 'unexpected fetch in test', url }), {
      status: 500,
      headers: { 'content-type': 'application/json' },
    });
  });
}
