import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64Url,
  randomBytes,
  type PushSubscriptionSummaryDTO,
} from '@clavis/shared';
import { buildMailNotificationUrl } from '../src/email/inbound';
import {
  buildVapidAuthorization,
  decryptWebPushPayload,
  deliverWebPushToOwner,
  encryptWebPushPayload,
  sendWebPush,
  type WebPushPayload,
} from '../src/lib/webpush';
import { api, env, readJson, resetState, seedOwner } from './helpers';

async function generateP256KeyPair(): Promise<{
  publicKeyB64Url: string;
  privateKeyB64Url: string;
  publicKeyRaw: Uint8Array;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    (await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer,
  );
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  return {
    publicKeyB64Url: bytesToBase64Url(rawPub),
    privateKeyB64Url: jwk.d!,
    publicKeyRaw: rawPub,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

describe('RFC 8291 encrypted Web Push & RFC 8292 VAPID delivery', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('encrypts payloads with aes128gcm (RFC 8291), decrypts cleanly, and signs valid ES256 VAPID headers (RFC 8292)', async () => {
    const subscriber = await generateP256KeyPair();
    const authSecret = randomBytes(16);
    const payload: WebPushPayload = {
      title: 'Clavis · GitHub',
      body: 'New verification code received — open Clavis to view.',
      url: buildMailNotificationUrl('123'),
      tag: 'mail-123',
    };
    expect(payload.url).toBe('/mail?identity=123');
    expect(buildMailNotificationUrl('id/with space')).toBe('/mail?identity=id%2Fwith%20space');

    const encrypted = await encryptWebPushPayload(
      payload,
      subscriber.publicKeyB64Url,
      bytesToBase64Url(authSecret),
    );
    // Ciphertext must not leak plaintext strings
    const rawStr = new TextDecoder('latin1').decode(encrypted);
    expect(rawStr).not.toContain('GitHub');
    expect(rawStr).not.toContain('verification');

    const decrypted = await decryptWebPushPayload(
      encrypted,
      subscriber.privateKey,
      subscriber.publicKeyRaw,
      authSecret,
    );
    expect(decrypted).toEqual(payload);

    // VAPID ES256 JWT verification
    const vapidPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const vapidPubRaw = new Uint8Array(
      (await crypto.subtle.exportKey('raw', vapidPair.publicKey)) as ArrayBuffer,
    );
    const vapidJwk = (await crypto.subtle.exportKey('jwk', vapidPair.privateKey)) as JsonWebKey;
    const authHeader = await buildVapidAuthorization('https://fcm.googleapis.com/fcm/send/abc123', {
      publicKey: bytesToBase64Url(vapidPubRaw),
      privateKey: vapidJwk.d!,
      subject: 'mailto:owner@example.com',
    });
    expect(authHeader.startsWith('vapid t=')).toBe(true);
    const match = /^vapid t=([^,]+), k=(.+)$/.exec(authHeader);
    expect(match).toBeTruthy();
    const jwt = match![1]!;
    const [hdrB64, bodyB64, sigB64] = jwt.split('.');
    const claims = JSON.parse(
      atob(bodyB64!.replace(/-/g, '+').replace(/_/g, '/')),
    ) as { aud: string; sub: string; exp: number };
    expect(claims.aud).toBe('https://fcm.googleapis.com');
    expect(claims.sub).toBe('mailto:owner@example.com');

    const sigBytes = Uint8Array.from(
      atob(sigB64!.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (sigB64!.length % 4)) % 4)),
      (c) => c.charCodeAt(0),
    );
    const verified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      vapidPair.publicKey,
      sigBytes,
      new TextEncoder().encode(`${hdrB64}.${bodyB64}`),
    );
    expect(verified).toBe(true);
  });

  it('delivers encrypted Web Push to owner subscriptions, marks verified on 201, and prunes 410 Gone endpoints', async () => {
    const { cookie } = await seedOwner();
    const sub1 = await generateP256KeyPair();
    const sub2 = await generateP256KeyPair();
    const auth1 = randomBytes(16);
    const auth2 = randomBytes(16);

    const vapidPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const vapidPubRaw = new Uint8Array(
      (await crypto.subtle.exportKey('raw', vapidPair.publicKey)) as ArrayBuffer,
    );
    const vapidJwk = (await crypto.subtle.exportKey('jwk', vapidPair.privateKey)) as JsonWebKey;

    // Register two push subscriptions via API
    expect(
      (
        await api('/api/v1/settings/push/subscriptions', {
          method: 'POST',
          cookie,
          body: {
            endpoint: 'https://fcm.googleapis.com/fcm/send/active-device',
            keys: { p256dh: sub1.publicKeyB64Url, auth: bytesToBase64Url(auth1) },
          },
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await api('/api/v1/settings/push/subscriptions', {
          method: 'POST',
          cookie,
          body: {
            endpoint: 'https://web.push.apple.com/expired-device',
            keys: { p256dh: sub2.publicKeyB64Url, auth: bytesToBase64Url(auth2) },
          },
        })
      ).status,
    ).toBe(201);

    const capturedPayloads: WebPushPayload[] = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = new Headers(init?.headers);
      expect(headers.get('content-encoding')).toBe('aes128gcm');
      expect(headers.get('authorization')?.startsWith('vapid t=')).toBe(true);

      if (url.includes('active-device')) {
        const decrypted = await decryptWebPushPayload(
          new Uint8Array(init?.body as Uint8Array),
          sub1.privateKey,
          sub1.publicKeyRaw,
          auth1,
        );
        capturedPayloads.push(decrypted);
        return new Response(null, { status: 201 });
      }
      return new Response('Gone', { status: 410 });
    }) as unknown as typeof fetch;

    const testEnv = {
      ...env,
      VAPID_PUBLIC_KEY: bytesToBase64Url(vapidPubRaw),
      VAPID_PRIVATE_KEY: vapidJwk.d!,
      VAPID_SUBJECT: 'mailto:owner@example.com',
    };
    const result = await deliverWebPushToOwner(
      testEnv,
      {
        title: 'Clavis test notification',
        body: 'Encrypted Web Push delivery is verified on this device.',
        url: '/settings',
        tag: 'clavis-push-test',
      },
      mockFetch,
    );

    expect(result.attempted).toBe(2);
    expect(result.delivered).toBe(1);
    expect(result.removedExpired).toBe(1);
    expect(capturedPayloads).toHaveLength(1);
    expect(capturedPayloads[0]!.title).toBe('Clavis test notification');

    // Verify AccountDO updated pushServiceAccepted=true on sub1 and pruned sub2
    const listRes = await api('/api/v1/settings/push/subscriptions', { cookie });
    const listBody = await readJson<{ items: PushSubscriptionSummaryDTO[] }>(listRes);
    expect(listBody.items).toHaveLength(1);
    expect(listBody.items[0]!.endpointHost).toBe('fcm.googleapis.com');
    expect(listBody.items[0]!.pushServiceAccepted).toBe(true);
    expect(listBody.items[0]!.deliveryVerified).toBe(true);
    expect(listBody.items[0]!.lastPushSuccessAt).toBeTruthy();

    // F9: A subsequent 500 error clears pushServiceAccepted/deliveryVerified so UI does not show stale green badge
    const errorFetch = vi.fn(async () => new Response('Service Unavailable', { status: 503 })) as unknown as typeof fetch;
    const failResult = await deliverWebPushToOwner(
      testEnv,
      {
        title: 'Clavis test notification',
        body: 'Encrypted Web Push test alert.',
        url: '/settings',
        tag: 'clavis-push-test',
      },
      errorFetch,
    );
    expect(failResult.delivered).toBe(0);
    expect(failResult.errors).toHaveLength(1);
    const listAfterFail = await readJson<{ items: PushSubscriptionSummaryDTO[] }>(
      await api('/api/v1/settings/push/subscriptions', { cookie }),
    );
    expect(listAfterFail.items[0]!.pushServiceAccepted).toBe(false);
    expect(listAfterFail.items[0]!.deliveryVerified).toBe(false);
    expect(listAfterFail.items[0]!.lastPushError).toContain('503');
  });

  it('rejects IPv6 loopback, private/non-allowlisted push endpoints, and 3xx redirects (F7)', async () => {
    const { cookie } = await seedOwner();
    const sub = await generateP256KeyPair();
    const auth = randomBytes(16);
    const keys = {
      p256dh: bytesToBase64Url(sub.publicKeyRaw),
      auth: bytesToBase64Url(auth),
    };

    const disallowed = [
      'https://[::1]/push',
      'https://127.0.0.1/push',
      'https://[fc00::1]/push',
      'https://169.254.169.254/latest/meta-data',
      'https://evil.example.com/push',
      'https://user:pass@fcm.googleapis.com/fcm/send/abc',
      'https://fcm.googleapis.com:8443/fcm/send/abc',
    ];
    for (const endpoint of disallowed) {
      const res = await api('/api/v1/settings/push/subscriptions', {
        method: 'POST',
        cookie,
        body: { endpoint, keys },
      });
      expect(res.status, `expected ${endpoint} to be rejected`).toBe(400);
    }

    // Send-time revalidation refuses to fetch disallowed endpoints and rejects 3xx redirects
    const vapidPair = await generateP256KeyPair();
    const vapid = {
      publicKey: vapidPair.publicKeyB64Url,
      privateKey: vapidPair.privateKeyB64Url,
      subject: 'mailto:owner@example.com',
    };
    const neverCalled = vi.fn() as unknown as typeof fetch;
    const blockedSend = await sendWebPush(
      {
        id: 'bad-sub',
        endpoint: 'https://[::1]/push',
        endpointHost: '[::1]',
        p256dh: keys.p256dh,
        auth: keys.auth,
      },
      { title: 't', body: 'b', url: '/', tag: 'x' },
      vapid,
      neverCalled,
    );
    expect(blockedSend.ok).toBe(false);
    expect(neverCalled).not.toHaveBeenCalled();

    const redirectFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.redirect).toBe('manual');
      return new Response(null, { status: 302, headers: { location: 'https://169.254.169.254/' } });
    }) as unknown as typeof fetch;
    const redirectSend = await sendWebPush(
      {
        id: 'redir-sub',
        endpoint: 'https://fcm.googleapis.com/fcm/send/redir',
        endpointHost: 'fcm.googleapis.com',
        p256dh: keys.p256dh,
        auth: keys.auth,
      },
      { title: 't', body: 'b', url: '/', tag: 'x' },
      vapid,
      redirectFetch,
    );
    expect(redirectSend.ok).toBe(false);
    expect(redirectSend.error).toContain('redirect');
  });

  it('cancels response bodies on 201 and 302, bounds oversized errors, and enforces RFC 8291 single-record payload limit', async () => {
    const sub = await generateP256KeyPair();
    const auth = randomBytes(16);
    const keys = {
      p256dh: bytesToBase64Url(sub.publicKeyRaw),
      auth: bytesToBase64Url(auth),
    };
    const vapidPair = await generateP256KeyPair();
    const vapid = {
      publicKey: vapidPair.publicKeyB64Url,
      privateKey: vapidPair.privateKeyB64Url,
      subject: 'mailto:owner@example.com',
    };

    const oversizedPayload: WebPushPayload = {
      title: 'Oversized',
      body: 'x'.repeat(4020),
      url: '/',
      tag: 'oversized',
    };
    await expect(
      encryptWebPushPayload(oversizedPayload, keys.p256dh, keys.auth),
    ).rejects.toThrow('Web Push payload exceeds RFC 8291 single-record limit');

    const makeTrackedResponse = (status: number, chunks: Uint8Array[], headers?: HeadersInit) => {
      let pulled = 0;
      let cancelled = false;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pulled < chunks.length) {
            controller.enqueue(chunks[pulled]!);
            pulled += 1;
          } else {
            controller.close();
          }
        },
        cancel() {
          cancelled = true;
        },
      });
      return {
        response: new Response(body, { status, headers }),
        stats: () => ({ pulled, cancelled }),
      };
    };

    const subRecord = {
      id: 'hygiene-sub',
      endpoint: 'https://fcm.googleapis.com/fcm/send/hygiene',
      endpointHost: 'fcm.googleapis.com',
      p256dh: keys.p256dh,
      auth: keys.auth,
    };
    const smallPayload: WebPushPayload = { title: 't', body: 'b', url: '/', tag: 'h' };

    const okStream = makeTrackedResponse(201, [new TextEncoder().encode('accepted')]);
    const okRes = await sendWebPush(
      subRecord,
      smallPayload,
      vapid,
      vi.fn(async () => okStream.response) as unknown as typeof fetch,
    );
    expect(okRes.ok).toBe(true);
    expect(okStream.stats().cancelled).toBe(true);

    const redirStream = makeTrackedResponse(
      302,
      [new TextEncoder().encode('moved')],
      { location: 'https://169.254.169.254/' },
    );
    const redirRes = await sendWebPush(
      subRecord,
      smallPayload,
      vapid,
      vi.fn(async () => redirStream.response) as unknown as typeof fetch,
    );
    expect(redirRes.ok).toBe(false);
    expect(redirRes.error).toContain('redirect');
    expect(redirStream.stats().cancelled).toBe(true);

    const bigChunks = Array.from({ length: 12 }, (_, idx) =>
      new TextEncoder().encode(`err-${idx}-`.padEnd(1024, 'e')),
    );
    const errStream = makeTrackedResponse(500, bigChunks);
    const errRes = await sendWebPush(
      subRecord,
      smallPayload,
      vapid,
      vi.fn(async () => errStream.response) as unknown as typeof fetch,
    );
    expect(errRes.ok).toBe(false);
    expect(errRes.status).toBe(500);
    expect(errRes.error).toContain('HTTP 500: err-0-');
    expect(errStream.stats().pulled).toBeLessThan(bigChunks.length);
    expect(errStream.stats().cancelled).toBe(true);
  });

  it('delivers Web Push concurrently across devices and isolates per-device errors', async () => {
    const { cookie } = await seedOwner();
    const vapidPair = await generateP256KeyPair();

    for (let i = 0; i < 4; i += 1) {
      const subKey = await generateP256KeyPair();
      const res = await api('/api/v1/settings/push/subscriptions', {
        method: 'POST',
        cookie,
        body: {
          endpoint: `https://fcm.googleapis.com/fcm/send/concurrent-dev-${i}`,
          keys: {
            p256dh: subKey.publicKeyB64Url,
            auth: bytesToBase64Url(randomBytes(16)),
          },
        },
      });
      expect(res.status).toBe(201);
    }

    let inFlight = 0;
    let maxInFlight = 0;
    let releaseGate!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const fallbackTimer = setTimeout(releaseGate, 1500);

    const concurrentFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('concurrent-dev-3')) {
        throw new Error('simulated device network reset');
      }
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      if (maxInFlight >= 3) {
        releaseGate();
      }
      await gate;
      inFlight -= 1;
      return new Response(null, { status: 201 });
    }) as unknown as typeof fetch;

    const testEnv = {
      ...env,
      VAPID_PUBLIC_KEY: vapidPair.publicKeyB64Url,
      VAPID_PRIVATE_KEY: vapidPair.privateKeyB64Url,
      VAPID_SUBJECT: 'mailto:owner@example.com',
    };

    try {
      const result = await deliverWebPushToOwner(
        testEnv,
        {
          title: 'Concurrent test',
          body: 'Verifying bounded parallel fan-out.',
          url: '/settings',
          tag: 'concurrent-test',
        },
        concurrentFetch,
      );

      expect(maxInFlight).toBeGreaterThanOrEqual(2);
      expect(result.attempted).toBe(4);
      expect(result.delivered).toBe(3);
      expect(result.removedExpired).toBe(0);
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0]).toContain('simulated device network reset');
    } finally {
      clearTimeout(fallbackTimer);
    }
  });
});
