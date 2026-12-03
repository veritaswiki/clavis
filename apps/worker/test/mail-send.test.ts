import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { IdentityDTO, MailDraftDTO, ServiceCredentialDTO } from '@clavis/shared';
import type { Env } from '../src/env';
import {
  CLOUDFLARE_NATIVE_PROVIDER,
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
});
