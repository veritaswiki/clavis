import { runInDurableObject } from 'cloudflare:test';
import { bytesToBase64Url, randomBytes } from '@clavis/shared';
import { beforeEach, describe, expect, it } from 'vitest';
import { buildDraftEml } from '../src/lib/mail-send';
import { sendWebPush, validatePushEndpoint } from '../src/lib/webpush';
import { api, buildEmail, createIdentity, deliverEmail, env, readJson, resetState, seedOwner } from './helpers';

describe('account auth, mail DO, webpush, and outbound mail adversarial hardening', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('rejects SSRF, malformed, fragment, control-char, and non-allowlisted webpush endpoints', () => {
    const invalidEndpoints = [
      'https://fcm.googleapis.com/fcm/send/tok\r\nX-Injected: 1',
      'https://fcm.googleapis.com\\@evil.test/send',
      'https://fcm.googleapis.com/fcm/send/tok#fragment',
      'https://fcm.googleapis.com./fcm/send/tok',
      'https://fcm..googleapis.com/fcm/send/tok',
      'https://127.0.0.1/fcm/send/tok',
      'https://[::1]/fcm/send/tok',
      'https://169.254.169.254/latest/meta-data/',
      'https://fcm.googleapis.com:8443/fcm/send/tok',
      'https://user:pass@fcm.googleapis.com/fcm/send/tok',
      'http://fcm.googleapis.com/fcm/send/tok',
      'https://evil.example.com/push',
    ];
    for (const ep of invalidEndpoints) {
      expect(validatePushEndpoint(ep).ok, ep).toBe(false);
    }
    const valid = validatePushEndpoint('https://fcm.googleapis.com/fcm/send/valid-token');
    expect(valid.ok).toBe(true);
  });

  it('rejects webpush 302 redirects and cancels response bodies', async () => {
    const subPair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as CryptoKeyPair;
    const subPub = new Uint8Array((await crypto.subtle.exportKey('raw', subPair.publicKey)) as ArrayBuffer);
    const vapidPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const vapidPub = new Uint8Array((await crypto.subtle.exportKey('raw', vapidPair.publicKey)) as ArrayBuffer);
    const vapidJwk = (await crypto.subtle.exportKey('jwk', vapidPair.privateKey)) as JsonWebKey;

    let cancelled = false;
    const fakeFetch: typeof fetch = async () =>
      ({
        status: 302,
        type: 'basic',
        body: {
          cancel: async () => {
            cancelled = true;
          },
        },
      }) as unknown as Response;

    const res = await sendWebPush(
      {
        id: 'sub-1',
        endpoint: 'https://fcm.googleapis.com/fcm/send/test-sub',
        endpointHost: 'fcm.googleapis.com',
        p256dh: bytesToBase64Url(subPub),
        auth: bytesToBase64Url(randomBytes(16)),
      },
      { title: 'OTP', body: '123456', url: '/mail', tag: 'otp-test' },
      { publicKey: bytesToBase64Url(vapidPub), privateKey: vapidJwk.d!, subject: 'mailto:noreply@example.com' },
      fakeFetch,
    );
    expect(res.ok).toBe(false);
    expect(res.status).toBe(302);
    expect(cancelled).toBe(true);
  });

  it('sanitizes draft EML headers and falls back cleanly on malformed timestamps', () => {
    const eml = buildDraftEml('alias@example.com', {
      id: 'draft-1\r\nBcc: attacker@evil.test',
      agentId: 'agent-1',
      identityId: 'id-1',
      toAddress: 'bob@example.com\r\nCc: leak@evil.test',
      subject: 'Hello\r\nX-Evil: yes',
      body: 'Safe body',
      status: 'draft',
      sentVia: null,
      sendError: null,
      createdAt: 'not-a-valid-date',
      updatedAt: 'still-invalid',
      sentAt: null,
    });
    expect(eml).not.toContain('\r\nBcc:');
    expect(eml).not.toContain('\r\nCc:');
    expect(eml).not.toContain('\r\nX-Evil:');
    expect(eml).not.toContain('Invalid Date');
  });

  it('fails closed on malformed, control-char, and NaN-expiry session tokens and alias keys', async () => {
    const { cookie } = await seedOwner();
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));

    const ctrlSession = await account.validateSessionRpc('bad\r\ntoken');
    expect(ctrlSession.valid).toBe(false);
    const ctrlAliasKey = await account.validateAliasKeyRpc('clv_ag_bad\u0000token');
    expect(ctrlAliasKey.valid).toBe(false);

    const keyRes = await account.fetch('https://do/alias-keys', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ label: 'mobile', expiresInDays: 7 }),
    });
    const createdKey = await readJson<{ id: string; token: string }>(keyRes);

    await runInDurableObject(account, async (_instance, state) => {
      state.storage.sql.exec("UPDATE sessions SET expires_at = 'not-a-date'");
      state.storage.sql.exec("UPDATE alias_keys SET expires_at = 'corrupt-ts' WHERE id = ?", createdKey.id);
    });

    const meRes = await api('/api/v1/alias-keys', { cookie });
    expect(meRes.status).toBe(401);

    const keyValidation = await account.validateAliasKeyRpc(createdKey.token);
    expect(keyValidation.valid).toBe(false);
  });

  it('rejects cross-identity mail access and clamps SQLite pagination limits', async () => {
    const { cookie } = await seedOwner();
    const idA = await createIdentity(cookie, 'https://alpha.example.com');
    const idB = await createIdentity(cookie, 'https://beta.example.com');

    await deliverEmail(buildEmail({ to: idA.alias, subject: 'Alpha secret', text: 'Your code is 654321' }));

    const listA = await api(`/api/v1/mail?identityId=${idA.id}&limit=NaN`, { cookie });
    expect(listA.status).toBe(200);
    const pageA = await readJson<{ items: Array<{ id: string }> }>(listA);
    expect(pageA.items.length).toBe(1);
    const msgId = pageA.items[0]!.id;

    const crossRead = await api(`/api/v1/mail/${msgId}?identityId=${idB.id}`, { cookie });
    expect(crossRead.status).toBe(404);

    const identityStubA = env.IDENTITY.get(env.IDENTITY.idFromName(idA.id));
    await runInDurableObject(identityStubA, async (_instance, state) => {
      state.storage.sql.exec(
        `INSERT INTO messages (
          id, identity_id, rfc_message_id, message_id_hash, from_addr, from_name, reply_to,
          to_addr, subject, received_at, spf, dkim, dmarc, auth_json, trust, sender_alignment,
          otp_code, otp_confidence, links_json, attachments_json, r2_key, images_key, size,
          snippet, has_html, text_body, created_at
        ) VALUES ('foreign-msg', 'foreign-identity', NULL, 'foreign-hash', 'x@y.test', NULL, NULL,
          'to@y.test', 'Foreign', '2026-01-01T00:00:00.000Z', 'pass', 'pass', 'pass', '{}', 'verified', 'aligned',
          '999999', 99, '[]', '[]', 'r2/foreign', NULL, 10, 'hi', 0, 'hi', '2026-01-01T00:00:00.000Z')`,
      );
    });
    const foreignGet = await identityStubA.getMailRpc('foreign-msg');
    expect(foreignGet.ok).toBe(false);
    expect(foreignGet.status).toBe(404);

    for (const rawLimit of ['-5', '0', '999999', 'Infinity', '2.9']) {
      const res = await api(`/api/v1/mail?identityId=${idA.id}&limit=${encodeURIComponent(rawLimit)}`, { cookie });
      expect(res.status, rawLimit).toBe(200);
    }

    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    for (const rawLimit of ['NaN', '-10', '9999']) {
      const auditRes = await account.fetch(`https://do/audit?limit=${encodeURIComponent(rawLimit)}`);
      expect(auditRes.status, rawLimit).toBe(200);
    }
  });
});
