import { runInDurableObject } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { IdentityDTO, MailDraftDTO, ServiceCredentialDTO } from '@clavis/shared';
import type { Env } from '../src/env';
import { getGatewayStub } from '../src/lib/account';
import {
  CLOUDFLARE_NATIVE_PROVIDER,
  buildDraftEml,
  buildNativeEmailPayload,
  classifyCloudflareSendError,
  sendMailDraft,
} from '../src/lib/mail-send';
import { api, env, readJson, resetState, seedOwner } from './helpers';

let originCounter = 0;

async function createIdentityAndDraft(
  cookie: string,
  overrides: Partial<{ origin: string; toAddress: string; subject: string; body: string }> = {},
): Promise<{ identity: IdentityDTO; draft: MailDraftDTO }> {
  originCounter += 1;
  const identityRes = await api('/api/v1/identities', {
    method: 'POST',
    cookie,
    body: {
      origin: overrides.origin ?? `https://acme-${originCounter}.example`,
      label: `Acme Support ${originCounter}`,
    },
  });
  expect(identityRes.status).toBe(201);
  const identity = await readJson<IdentityDTO>(identityRes);

  const draftRes = await api('/api/v1/gateway/mail-drafts', {
    method: 'POST',
    cookie,
    body: {
      identityId: identity.id,
      toAddress: overrides.toAddress ?? 'support@acme.example',
      subject: overrides.subject ?? 'Account verification follow-up',
      body: overrides.body ?? 'Hello from my Clavis alias.',
    },
  });
  expect(draftRes.status).toBe(201);
  const draft = await readJson<MailDraftDTO>(draftRes);
  return { identity, draft };
}

async function createResendCredential(cookie: string, secretValue: string): Promise<ServiceCredentialDTO> {
  const res = await api('/api/v1/gateway/credentials', {
    method: 'POST',
    cookie,
    body: {
      service: 'Resend',
      groupName: 'mail',
      ownerMode: 'human',
      label: 'Fallback Resend',
      allowedDomains: ['api.resend.com'],
      allowedMethods: ['POST'],
      authInjection: { mode: 'bearer' },
      secretValue,
    },
  });
  expect(res.status).toBe(201);
  return readJson<ServiceCredentialDTO>(res);
}

describe('Cloudflare native SEND_EMAIL outbound mail drafts', () => {
  beforeEach(async () => {
    await resetState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('sends drafts out-of-the-box via real Miniflare SEND_EMAIL binding with zero BYO credentials', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const { draft } = await createIdentityAndDraft(cookie);

    const res = await api(`/api/v1/gateway/mail-drafts/${draft.id}/send`, {
      method: 'POST',
      cookie,
      body: {},
    });
    expect(res.status).toBe(200);
    const json = await readJson<{
      ok: boolean;
      provider: string;
      messageId?: string;
      draft: MailDraftDTO;
    }>(res);

    expect(json.ok).toBe(true);
    expect(json.provider).toBe(CLOUDFLARE_NATIVE_PROVIDER);
    expect(json.draft.status).toBe('sent');
    expect(json.draft.sentVia).toBe(CLOUDFLARE_NATIVE_PROVIDER);
    expect(json.draft.sendError).toBeNull();
    expect(json.messageId).toBeTruthy();

    // Verify Gateway audit log recorded the native send execution
    const auditRes = await api('/api/v1/gateway/audit?limit=10', { cookie });
    expect(auditRes.status).toBe(200);
    const auditText = await auditRes.text();
    expect(auditText).toContain(CLOUDFLARE_NATIVE_PROVIDER);
    expect(auditText).toContain('mail.send');
  });

  it('builds sanitized structured EmailMessageBuilder payloads without header CRLF injection', () => {
    const payload = buildNativeEmailPayload({
      from: 'alias@example.com\r\nBcc: evil@attacker.test',
      to: 'recipient@acme.example',
      replyTo: 'alias@example.com',
      subject: 'Hello\r\nX-Injected: yes',
      text: 'Plain body',
      html: '<p>Plain body</p>',
      headers: { 'X-Clavis-Draft-Id': 'draft-123\r\nEvil: 1' },
    });

    expect(payload.from).toBe('alias@example.com Bcc: evil@attacker.test');
    expect(payload.to).toBe('recipient@acme.example');
    expect(payload.replyTo).toBe('alias@example.com');
    expect(payload.subject).toBe('Hello X-Injected: yes');
    expect(payload.text).toBe('Plain body');
    expect(payload.html).toBe('<p>Plain body</p>');
    expect(payload.headers).toEqual({ 'X-Clavis-Draft-Id': 'draft-123 Evil: 1' });
  });

  it('passes structured EmailMessageBuilder to env.SEND_EMAIL.send and respects explicit BYO override', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const { identity, draft } = await createIdentityAndDraft(cookie);

    const capturedPayloads: unknown[] = [];
    const customEnv = {
      ...env,
      SEND_EMAIL: {
        send: async (msg: unknown) => {
          capturedPayloads.push(msg);
          return { messageId: '<native-msg-1@example.com>' };
        },
      } as unknown as SendEmail,
    };

    const nativeOut = await sendMailDraft(customEnv, { draftId: draft.id });
    expect(nativeOut.ok).toBe(true);
    expect(nativeOut.provider).toBe(CLOUDFLARE_NATIVE_PROVIDER);
    expect(nativeOut.messageId).toBe('<native-msg-1@example.com>');
    expect(capturedPayloads).toHaveLength(1);
    expect(capturedPayloads[0]).toEqual({
      from: identity.alias,
      to: draft.toAddress,
      replyTo: identity.alias,
      subject: draft.subject,
      text: draft.body,
      headers: { 'X-Clavis-Draft-Id': draft.id },
    });

    // Explicit BYO credentialId must bypass native SEND_EMAIL completely
    const resendSecret = 're_live_explicit_override_token_123456';
    const resendCred = await createResendCredential(cookie, resendSecret);
    const { draft: draft2 } = await createIdentityAndDraft(cookie, {
      toAddress: 'billing@acme.example',
      subject: 'Explicit BYO send',
    });

    const originalFetch = globalThis.fetch;
    let resendCalled = false;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.resend.com/emails') {
        resendCalled = true;
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${resendSecret}`);
        return new Response(JSON.stringify({ id: 're_explicit_1' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return originalFetch(input, init);
    });

    const explicitOut = await sendMailDraft(customEnv, {
      draftId: draft2.id,
      credentialId: resendCred.id,
    });
    expect(explicitOut.ok).toBe(true);
    expect(explicitOut.provider).toBe('Resend');
    expect(explicitOut.fallbackFrom).toBeUndefined();
    expect(resendCalled).toBe(true);
    expect(capturedPayloads).toHaveLength(1);
  });

  it('returns actionable errors with no BYO provider for Cloudflare plan/sender/quota errors and missing binding', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    const cases = [
      {
        label: 'E_RECIPIENT_PLAN_RESTRICTED',
        sendError: Object.assign(new Error('Destination address is not verified'), {
          code: 'E_RECIPIENT_PLAN_RESTRICTED',
        }),
        expectedCode: 'E_RECIPIENT_PLAN_RESTRICTED',
        expectedStatus: 403,
        expectedSnippets: ['Workers Free', 'Workers Paid', '3,000', '.eml'],
      },
      {
        label: 'E_SENDER_NOT_VERIFIED',
        sendError: new Error('E_SENDER_NOT_VERIFIED: sender domain is not verified'),
        expectedCode: 'E_SENDER_NOT_VERIFIED',
        expectedStatus: 403,
        expectedSnippets: ['cf-bounce._domainkey.example.com', 'Email preview', '.eml'],
      },
      {
        label: 'E_DAILY_LIMIT_EXCEEDED',
        sendError: new Error('E_DAILY_LIMIT_EXCEEDED: daily email limit reached'),
        expectedCode: 'E_DAILY_LIMIT_EXCEEDED',
        expectedStatus: 429,
        expectedSnippets: ['daily limit', 'Resend, Postmark, or SendGrid', '.eml'],
      },
    ] as const;

    for (const tc of cases) {
      const { draft } = await createIdentityAndDraft(cookie, { subject: `Case ${tc.label}` });
      const failingEnv = {
        ...env,
        SEND_EMAIL: {
          send: async () => {
            throw tc.sendError;
          },
        } as unknown as SendEmail,
      };
      const out = await sendMailDraft(failingEnv, { draftId: draft.id });
      expect(out.ok).toBe(false);
      expect(out.status).toBe(tc.expectedStatus);
      expect(out.errorCode).toBe(tc.expectedCode);
      expect(out.provider).toBe(CLOUDFLARE_NATIVE_PROVIDER);
      expect(out.draft.status).toBe('draft');
      expect(out.draft.sendError).toBeTruthy();
      for (const snippet of tc.expectedSnippets) {
        expect(out.error).toContain(snippet);
      }
    }

    // Missing SEND_EMAIL binding with no BYO provider
    const { draft: noBindingDraft } = await createIdentityAndDraft(cookie, {
      subject: 'Missing binding',
    });
    const noBindingEnv = { ...env, SEND_EMAIL: undefined };
    const unavailable = await sendMailDraft(noBindingEnv, { draftId: noBindingDraft.id });
    expect(unavailable.ok).toBe(false);
    expect(unavailable.status).toBe(400);
    expect(unavailable.errorCode).toBe('E_SEND_EMAIL_UNAVAILABLE');
    expect(unavailable.error).toContain('SEND_EMAIL');
    expect(unavailable.error).toContain('.eml');
  });

  it('automatically falls back to configured BYO provider on plan/sender/quota errors or missing binding', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const resendSecret = 're_live_fallback_secret_abcdef012345';
    await createResendCredential(cookie, resendSecret);

    const originalFetch = globalThis.fetch;
    let resendHits = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.resend.com/emails') {
        resendHits += 1;
        expect(new Headers(init?.headers).get('authorization')).toBe(`Bearer ${resendSecret}`);
        return new Response(JSON.stringify({ id: `re_fb_${resendHits}` }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return originalFetch(input, init);
    });

    const fallbackTriggers: Array<{ code: string; customEnv: Env }> = [
      {
        code: 'E_RECIPIENT_PLAN_RESTRICTED',
        customEnv: {
          ...env,
          SEND_EMAIL: {
            send: async () => {
              throw new Error('E_RECIPIENT_PLAN_RESTRICTED');
            },
          } as unknown as SendEmail,
        },
      },
      {
        code: 'E_SENDER_NOT_VERIFIED',
        customEnv: {
          ...env,
          SEND_EMAIL: {
            send: async () => {
              throw new Error('E_SENDER_NOT_VERIFIED');
            },
          } as unknown as SendEmail,
        },
      },
      {
        code: 'E_DAILY_LIMIT_EXCEEDED',
        customEnv: {
          ...env,
          SEND_EMAIL: {
            send: async () => {
              throw new Error('E_DAILY_LIMIT_EXCEEDED');
            },
          } as unknown as SendEmail,
        },
      },
      {
        code: 'E_SEND_EMAIL_UNAVAILABLE',
        customEnv: {
          ...env,
          SEND_EMAIL: undefined,
        },
      },
    ];

    for (const trigger of fallbackTriggers) {
      const { draft } = await createIdentityAndDraft(cookie, {
        subject: `Fallback ${trigger.code}`,
      });
      const out = await sendMailDraft(trigger.customEnv, { draftId: draft.id });
      expect(out.ok).toBe(true);
      expect(out.status).toBe(200);
      expect(out.provider).toBe('Resend');
      expect(out.fallbackFrom).toBe(CLOUDFLARE_NATIVE_PROVIDER);
      expect(out.fallbackReason).toBe(trigger.code);
      expect(out.draft.status).toBe('sent');
      expect(out.draft.sentVia).toBe('Resend');
    }

    expect(resendHits).toBe(fallbackTriggers.length);

    // Non-fallback transient error must NOT silently double-send via BYO
    const { draft: unknownErrDraft } = await createIdentityAndDraft(cookie, {
      subject: 'Unknown upstream error',
    });
    const unexpectedEnv = {
      ...env,
      SEND_EMAIL: {
        send: async () => {
          throw new Error('Internal transport timeout');
        },
      } as unknown as SendEmail,
    };
    const unknownOut = await sendMailDraft(unexpectedEnv, { draftId: unknownErrDraft.id });
    expect(unknownOut.ok).toBe(false);
    expect(unknownOut.status).toBe(502);
    expect(unknownOut.errorCode).toBe('E_SEND_EMAIL_FAILED');
    expect(resendHits).toBe(fallbackTriggers.length);
  });

  it('classifies error codes from both structured code properties and message strings', () => {
    expect(
      classifyCloudflareSendError({ code: 'E_RECIPIENT_PLAN_RESTRICTED', message: 'blocked' }),
    ).toMatchObject({
      code: 'E_RECIPIENT_PLAN_RESTRICTED',
      status: 403,
      fallbackEligible: true,
    });
    expect(
      classifyCloudflareSendError(new Error('Sender domain not verified for sending'), 'mail.acme.io'),
    ).toMatchObject({
      code: 'E_SENDER_NOT_VERIFIED',
      status: 403,
      fallbackEligible: true,
    });
    expect(classifyCloudflareSendError(new Error('Daily email limit exceeded'))).toMatchObject({
      code: 'E_DAILY_LIMIT_EXCEEDED',
      status: 429,
      fallbackEligible: true,
    });
  });

  it('normalizes bare LF and CR line endings to RFC 5322 CRLF in buildDraftEml', () => {
    const draft: MailDraftDTO = {
      id: 'draft-crlf-1',
      agentId: 'owner-console',
      identityId: 'id-1',
      toAddress: 'recipient@acme.example',
      subject: 'CRLF Check',
      body: 'Line 1\nLine 2\r\nLine 3\rLine 4',
      status: 'draft',
      sentVia: null,
      sendError: null,
      sentAt: null,
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
    };

    const eml = buildDraftEml('alias@example.com', draft);
    expect(eml).toContain('\r\n\r\nLine 1\r\nLine 2\r\nLine 3\r\nLine 4\r\n');
    expect(eml.replace(/\r\n/g, '')).not.toMatch(/[\r\n]/);
  });

  it('cancels BYO 200 and 302 bodies, rejects 302 redirects explicitly, and bounds oversized error responses', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const dynamicToken = ['re', 'live', crypto.randomUUID().replace(/-/g, '')].join('_');
    const resendCred = await createResendCredential(cookie, dynamicToken);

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

    const okStream = makeTrackedResponse(200, [new TextEncoder().encode('{"id":"ok-1"}')], {
      'content-type': 'application/json',
    });
    const redirStream = makeTrackedResponse(
      302,
      [new TextEncoder().encode('redirect body')],
      { location: 'https://169.254.169.254/latest' },
    );
    const bigErrChunks = Array.from({ length: 24 }, (_, idx) =>
      new TextEncoder().encode(
        idx === 0
          ? `upstream failed for ${dynamicToken} `.padEnd(2048, 'x')
          : `chunk-${idx}-`.padEnd(2048, 'y'),
      ),
    );
    const errStream = makeTrackedResponse(500, bigErrChunks);

    const queue = [okStream.response, redirStream.response, errStream.response];
    const originalFetch = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.resend.com/emails') {
        return queue.shift()!;
      }
      return originalFetch(input, init);
    });

    const { draft: d1 } = await createIdentityAndDraft(cookie, { subject: 'BYO 200 cancel' });
    const out1 = await sendMailDraft(env, { draftId: d1.id, credentialId: resendCred.id });
    expect(out1.ok).toBe(true);
    expect(okStream.stats().cancelled).toBe(true);

    const { draft: d2 } = await createIdentityAndDraft(cookie, { subject: 'BYO 302 reject' });
    const out2 = await sendMailDraft(env, { draftId: d2.id, credentialId: resendCred.id });
    expect(out2.ok).toBe(false);
    expect(out2.error).toContain('Resend redirect rejected (HTTP 302)');
    expect(redirStream.stats().cancelled).toBe(true);

    const { draft: d3 } = await createIdentityAndDraft(cookie, { subject: 'BYO 500 bounded' });
    const out3 = await sendMailDraft(env, { draftId: d3.id, credentialId: resendCred.id });
    expect(out3.ok).toBe(false);
    expect(out3.error).toContain('Resend returned HTTP 500');
    expect(out3.error).not.toContain(dynamicToken);
    expect(errStream.stats().pulled).toBeLessThan(bigErrChunks.length);
    expect(errStream.stats().cancelled).toBe(true);
  });

  it('enforces SecretShareStore zero-retention wiping, payload/JWK bounds, burned-empty guard, and malformed stored JWK safety', async () => {
    const gateway = getGatewayStub(env);

    expect(
      await gateway.createShareRpc({
        label: 'L'.repeat(121),
        cryptoVersion: 'clv1:share-aes256gcm',
        envelope: 'valid-ciphertext-payload',
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_share' });

    expect(
      await gateway.createShareRpc({
        label: 'Oversized Envelope',
        cryptoVersion: 'clv1:share-aes256gcm',
        envelope: 'e'.repeat(65_537),
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_share' });

    for (const badJwk of ['{not-json', '["array-not-object"]', JSON.stringify({ k: 'v'.repeat(8200) })]) {
      expect(
        await gateway.createShareRpc({
          label: 'Bad JWK',
          cryptoVersion: 'clv1:ecdh-p256-aes256gcm',
          envelope: 'valid-ciphertext-payload',
          senderPublicKeyJwkJson: badJwk,
        }),
      ).toMatchObject({ ok: false, status: 400, code: 'invalid_share' });
    }

    const revCreated = await gateway.createShareRpc({
      label: 'Revoke Wipe',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'ciphertext-must-be-wiped-on-revoke',
      burnAfterReading: false,
      maxViews: 5,
    });
    expect(revCreated.ok).toBe(true);
    const revId = revCreated.share!.id;
    expect(await gateway.revokeShareRpc(revId)).toEqual({ ok: true });
    const revEnvelope = await runInDurableObject(gateway, (_inst, state) => {
      const row = state.storage.sql
        .exec('SELECT envelope, revoked_at FROM secret_shares WHERE id = ?', revId)
        .toArray()[0] as { envelope: string; revoked_at: string | null } | undefined;
      return row ?? null;
    });
    expect(revEnvelope).not.toBeNull();
    expect(revEnvelope!.envelope).toBe('');
    expect(revEnvelope!.revoked_at).toBeTruthy();

    const expCreated = await gateway.createShareRpc({
      label: 'Expired Wipe',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'ciphertext-must-be-wiped-on-expiry',
      burnAfterReading: false,
      maxViews: 5,
    });
    expect(expCreated.ok).toBe(true);
    const expId = expCreated.share!.id;
    await runInDurableObject(gateway, (_inst, state) => {
      state.storage.sql.exec(
        'UPDATE secret_shares SET expires_at = ? WHERE id = ?',
        '2020-01-01T00:00:00.000Z',
        expId,
      );
    });
    expect(await gateway.claimShareRpc(expId)).toMatchObject({
      ok: false,
      status: 410,
      code: 'share_expired',
    });
    const expRow = await runInDurableObject(gateway, (_inst, state) => {
      return state.storage.sql
        .exec('SELECT envelope FROM secret_shares WHERE id = ?', expId)
        .toArray()[0] as { envelope: string } | undefined;
    });
    expect(expRow?.envelope).toBe('');

    const emptyEnvCreated = await gateway.createShareRpc({
      label: 'Empty Envelope Guard',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'temporary-ciphertext',
      burnAfterReading: false,
      maxViews: 5,
    });
    expect(emptyEnvCreated.ok).toBe(true);
    const emptyId = emptyEnvCreated.share!.id;
    await runInDurableObject(gateway, (_inst, state) => {
      state.storage.sql.exec("UPDATE secret_shares SET envelope = '' WHERE id = ?", emptyId);
    });
    expect(await gateway.claimShareRpc(emptyId)).toMatchObject({
      ok: false,
      status: 410,
      code: 'share_burned',
    });

    const legacyJwkCreated = await gateway.createShareRpc({
      label: 'Legacy Malformed JWK',
      cryptoVersion: 'clv1:ecdh-p256-aes256gcm',
      envelope: 'ciphertext-legacy-jwk',
      burnAfterReading: true,
    });
    expect(legacyJwkCreated.ok).toBe(true);
    const legacyId = legacyJwkCreated.share!.id;
    await runInDurableObject(gateway, (_inst, state) => {
      state.storage.sql.exec(
        'UPDATE secret_shares SET sender_public_key_jwk = ? WHERE id = ?',
        '{malformed-legacy-jwk',
        legacyId,
      );
    });
    const legacyClaimRes = await gateway.fetch(
      `https://do/shares/${encodeURIComponent(legacyId)}/claim`,
      { method: 'POST' },
    );
    expect(legacyClaimRes.status).toBe(200);
    const legacyClaimBody = await readJson<{ envelope: string; senderPublicKeyJwk: unknown }>(
      legacyClaimRes,
    );
    expect(legacyClaimBody.envelope).toBe('ciphertext-legacy-jwk');
    expect(legacyClaimBody.senderPublicKeyJwk).toBeNull();
  });
});
