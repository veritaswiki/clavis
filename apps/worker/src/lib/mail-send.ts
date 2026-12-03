import {
  scrubSecretFromText,
  type IdentityDTO,
  type MailDraftDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getGatewayStub } from './account';
import { applyAuthInjection } from './custody-engine';
import { doJson } from './do';

/**
 * Zero-plaintext outbound email sending and RFC 5322 `.eml` export for
 * AI-generated or owner-authored Clavis mail drafts.
 *
 * Tier-1 default: Cloudflare native `env.SEND_EMAIL` binding (zero external API keys).
 * Tier-2 BYO fallback / explicit override: Resend, Postmark, or SendGrid stored in GatewayDO.
 */

export const CLOUDFLARE_NATIVE_PROVIDER = 'Cloudflare Email Sending' as const;

export type CloudflareSendErrorCode =
  | 'E_RECIPIENT_PLAN_RESTRICTED'
  | 'E_SENDER_NOT_VERIFIED'
  | 'E_DAILY_LIMIT_EXCEEDED'
  | 'E_SEND_EMAIL_UNAVAILABLE'
  | 'E_SEND_EMAIL_FAILED';

export interface ClassifiedCloudflareSendError {
  code: CloudflareSendErrorCode;
  status: number;
  fallbackEligible: boolean;
  message: string;
}

export interface NativeEmailInput {
  from: string;
  to: string;
  replyTo?: string;
  subject: string;
  text: string;
  html?: string;
  headers?: Record<string, string>;
}

export interface SendMailDraftResult {
  ok: boolean;
  status: number;
  draft: MailDraftDTO;
  provider?: string;
  messageId?: string;
  error?: string;
  errorCode?: CloudflareSendErrorCode | 'draft_already_sent';
  fallbackFrom?: string;
  fallbackReason?: CloudflareSendErrorCode;
}

interface OutboundProviderAdapter {
  name: 'Resend' | 'Postmark' | 'SendGrid';
  url: string;
  buildPayload: (input: {
    from: string;
    to: string;
    subject: string;
    text: string;
  }) => Record<string, unknown>;
}

const PROVIDERS: readonly OutboundProviderAdapter[] = [
  {
    name: 'Resend',
    url: 'https://api.resend.com/emails',
    buildPayload: ({ from, to, subject, text }) => ({ from, to: [to], subject, text }),
  },
  {
    name: 'Postmark',
    url: 'https://api.postmarkapp.com/email',
    buildPayload: ({ from, to, subject, text }) => ({
      From: from,
      To: to,
      Subject: subject,
      TextBody: text,
    }),
  },
  {
    name: 'SendGrid',
    url: 'https://api.sendgrid.com/v3/mail/send',
    buildPayload: ({ from, to, subject, text }) => ({
      personalizations: [{ to: [{ email: to }] }],
      from: { email: from },
      subject,
      content: [{ type: 'text/plain', value: text }],
    }),
  },
];

export function detectOutboundMailProvider(
  cred: Pick<ServiceCredentialDTO, 'service' | 'allowedDomains' | 'status'>,
): OutboundProviderAdapter | null {
  if (cred.status !== 'active') return null;
  const serviceLower = cred.service.toLowerCase();
  const domains = cred.allowedDomains.map((d) => d.toLowerCase());
  for (const adapter of PROVIDERS) {
    const host = new URL(adapter.url).hostname;
    if (
      domains.includes(host) ||
      domains.some((d) => d.startsWith('*.') && host.endsWith(d.slice(1))) ||
      serviceLower.includes(adapter.name.toLowerCase())
    ) {
      return adapter;
    }
  }
  return null;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').trim();
}

function extractDomain(email: string): string | null {
  const at = email.lastIndexOf('@');
  if (at <= 0 || at === email.length - 1) return null;
  return email.slice(at + 1).trim().toLowerCase() || null;
}

export function buildNativeEmailPayload(input: NativeEmailInput): EmailMessageBuilder {
  const headers: Record<string, string> = {};
  if (input.headers) {
    for (const [key, val] of Object.entries(input.headers)) {
      const cleanKey = sanitizeHeaderValue(key);
      const cleanVal = sanitizeHeaderValue(val);
      if (cleanKey && cleanVal) {
        headers[cleanKey] = cleanVal;
      }
    }
  }
  return {
    from: sanitizeHeaderValue(input.from),
    to: sanitizeHeaderValue(input.to),
    ...(input.replyTo ? { replyTo: sanitizeHeaderValue(input.replyTo) } : {}),
    subject: sanitizeHeaderValue(input.subject),
    text: input.text,
    ...(input.html ? { html: input.html } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  };
}

export function classifyCloudflareSendError(
  error: unknown,
  senderDomain?: string | null,
): ClassifiedCloudflareSendError {
  const rawCode =
    typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string'
      ? error.code.trim().toUpperCase()
      : '';
  const rawMessage = error instanceof Error ? error.message : String(error ?? '');
  const combined = `${rawCode} ${rawMessage}`;
  const domainLabel = senderDomain || '<your-domain>';

  if (
    rawCode === 'E_RECIPIENT_PLAN_RESTRICTED' ||
    /E_RECIPIENT_PLAN_RESTRICTED|destination address.*not verified|verified destination|plan restrict|workers free|arbitrary recipient/i.test(
      combined,
    )
  ) {
    return {
      code: 'E_RECIPIENT_PLAN_RESTRICTED',
      status: 403,
      fallbackEligible: true,
      message:
        'Cloudflare Email Sending rejected this recipient (E_RECIPIENT_PLAN_RESTRICTED): Workers Free plan restricts native SEND_EMAIL to verified destination addresses. Upgrade to Workers Paid (includes 3,000 free arbitrary-recipient emails/mo), configure a BYO provider (Resend, Postmark, or SendGrid) in AI Gateway Services, or export .eml to send manually.',
    };
  }

  if (
    rawCode === 'E_SENDER_NOT_VERIFIED' ||
    /E_SENDER_NOT_VERIFIED|sender.*not verified|domain.*not verified|not authorized to send|unverified sender|cf-bounce\._domainkey/i.test(
      combined,
    )
  ) {
    return {
      code: 'E_SENDER_NOT_VERIFIED',
      status: 403,
      fallbackEligible: true,
      message: `Cloudflare Email Sending rejected the sender address (E_SENDER_NOT_VERIFIED): enable Email Sending for ${domainLabel} in Cloudflare Dashboard (publish DKIM record cf-bounce._domainkey.${domainLabel} and disable Email preview for zero-retention privacy), configure a BYO provider (Resend, Postmark, or SendGrid), or export .eml to send manually.`,
    };
  }

  if (
    rawCode === 'E_DAILY_LIMIT_EXCEEDED' ||
    /E_DAILY_LIMIT_EXCEEDED|daily.*limit|quota exceeded|rate limit|too many emails/i.test(combined)
  ) {
    return {
      code: 'E_DAILY_LIMIT_EXCEEDED',
      status: 429,
      fallbackEligible: true,
      message:
        'Cloudflare Email Sending daily limit reached (E_DAILY_LIMIT_EXCEEDED): wait for the daily quota reset, configure a BYO provider (Resend, Postmark, or SendGrid) in AI Gateway Services, or export .eml to send manually.',
    };
  }

  const concise = rawMessage.trim().slice(0, 220) || 'Unknown Cloudflare Email Sending error';
  return {
    code: 'E_SEND_EMAIL_FAILED',
    status: 502,
    fallbackEligible: false,
    message: `Cloudflare Email Sending failed: ${concise}. You can also configure a BYO provider (Resend, Postmark, or SendGrid) in AI Gateway Services or export .eml to send manually.`,
  };
}

export function buildDraftEml(fromAlias: string, draft: MailDraftDTO): string {
  const date = new Date(draft.updatedAt || draft.createdAt || Date.now()).toUTCString();
  const headers = [
    `From: ${sanitizeHeaderValue(fromAlias)}`,
    `To: ${sanitizeHeaderValue(draft.toAddress)}`,
    `Subject: ${sanitizeHeaderValue(draft.subject)}`,
    `Date: ${date}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    `X-Clavis-Draft-Id: ${draft.id}`,
  ];
  return `${headers.join('\r\n')}\r\n\r\n${draft.body}\r\n`;
}

async function sendViaByoProvider(
  env: Env,
  gateway: DurableObjectStub,
  draft: MailDraftDTO,
  identity: IdentityDTO,
  chosenCred: ServiceCredentialDTO,
  fallbackMeta?: { from: string; reason: CloudflareSendErrorCode },
): Promise<SendMailDraftResult> {
  const adapter = detectOutboundMailProvider(chosenCred);
  if (!adapter) {
    return {
      ok: false,
      status: 400,
      draft,
      error: `Credential "${chosenCred.service}" is not a supported outbound mail provider (Resend, Postmark, or SendGrid).`,
    };
  }

  const startedAt = Date.now();
  const unwrapped = await doJson<{
    authorized: boolean;
    status?: number;
    error?: string;
    credential?: ServiceCredentialDTO;
    secretValue?: string;
    targetUrl?: string;
    targetHost?: string;
  }>(gateway, '/owner-probe', {
    method: 'POST',
    body: JSON.stringify({
      credentialId: chosenCred.id,
      url: adapter.url,
      allowLocalhostHttp: env.ENVIRONMENT === 'test',
    }),
  });

  if (!unwrapped.authorized || !unwrapped.credential || !unwrapped.secretValue || !unwrapped.targetUrl) {
    return {
      ok: false,
      status: unwrapped.status ?? 403,
      draft,
      provider: adapter.name,
      ...(fallbackMeta ? { fallbackFrom: fallbackMeta.from, fallbackReason: fallbackMeta.reason } : {}),
      error: unwrapped.error ?? 'Could not authorize outbound mail credential',
    };
  }

  const url = new URL(unwrapped.targetUrl);
  const headers = new Headers({
    Accept: 'application/json',
    'Content-Type': 'application/json',
  });
  applyAuthInjection(url, headers, unwrapped.credential.authInjection, unwrapped.secretValue);

  let httpStatus = 502;
  let sendOk = false;
  let sendError: string | null = null;

  try {
    const res = await fetch(url.toString(), {
      method: 'POST',
      headers,
      redirect: 'manual',
      body: JSON.stringify(
        adapter.buildPayload({
          from: identity.alias,
          to: draft.toAddress,
          subject: draft.subject,
          text: draft.body,
        }),
      ),
    });
    httpStatus = res.status;
    if (res.status >= 200 && res.status < 300) {
      sendOk = true;
    } else {
      const rawErr = (await res.text().catch(() => '')).slice(0, 300);
      const safeErr = scrubSecretFromText(rawErr, unwrapped.secretValue).scrubbed;
      sendError = `${adapter.name} returned HTTP ${res.status}${safeErr ? `: ${safeErr}` : ''}`;
    }
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : 'Network error';
    sendError = scrubSecretFromText(rawMsg, unwrapped.secretValue).scrubbed;
  }

  await doJson(gateway, '/record-execution', {
    method: 'POST',
    body: JSON.stringify({
      outcome: sendOk ? 'worked' : 'refused',
      refusalReason: sendError,
      principal: { id: 'owner-console', name: 'Owner Console' },
      credentialId: chosenCred.id,
      quotaCredKey: chosenCred.id,
      service: chosenCred.service,
      toolName: 'mail.send',
      actionSummary: `Send draft "${draft.subject.slice(0, 60)}" via ${adapter.name}`,
      targetHost: unwrapped.targetHost ?? url.hostname,
      httpMethod: 'POST',
      httpStatus,
      costEstimateUsd: 0,
      latencyMs: Date.now() - startedAt,
      countQuota: false,
    }),
  });

  const updated = await doJson<MailDraftDTO>(
    gateway,
    `/mail-drafts/${encodeURIComponent(draft.id)}/status`,
    {
      method: 'POST',
      body: JSON.stringify({
        ok: sendOk,
        sentVia: sendOk ? adapter.name : null,
        error: sendError,
      }),
    },
  );

  return {
    ok: sendOk,
    status: sendOk ? 200 : 502,
    draft: updated,
    provider: adapter.name,
    ...(fallbackMeta ? { fallbackFrom: fallbackMeta.from, fallbackReason: fallbackMeta.reason } : {}),
    ...(sendError ? { error: sendError } : {}),
  };
}

export async function sendMailDraft(
  env: Env,
  input: {
    draftId: string;
    credentialId?: string;
    markSentManually?: boolean;
  },
): Promise<SendMailDraftResult> {
  const gateway = getGatewayStub(env);
  const draft = await doJson<MailDraftDTO>(gateway, `/mail-drafts/${encodeURIComponent(input.draftId)}`);

  if (draft.status !== 'draft') {
    return {
      ok: false,
      status: 409,
      errorCode: 'draft_already_sent',
      draft,
      error:
        draft.status === 'sent'
          ? 'This mail draft has already been sent'
          : `Mail draft cannot be sent while status is "${draft.status}"`,
    };
  }

  if (input.markSentManually) {
    const updated = await doJson<MailDraftDTO>(
      gateway,
      `/mail-drafts/${encodeURIComponent(draft.id)}/status`,
      {
        method: 'POST',
        body: JSON.stringify({ ok: true, sentVia: 'manual' }),
      },
    );
    return { ok: true, status: 200, draft: updated, provider: 'manual' };
  }

  const identity = await doJson<IdentityDTO>(
    getAccountStub(env),
    `/identities/${encodeURIComponent(draft.identityId)}`,
  );

  const creds = await doJson<{ items: ServiceCredentialDTO[] }>(gateway, '/credentials');

  // Explicit BYO provider selection bypasses native SEND_EMAIL as requested by the user.
  if (input.credentialId) {
    const chosenCred = creds.items.find((c) => c.id === input.credentialId);
    if (!chosenCred) {
      return {
        ok: false,
        status: 400,
        draft,
        error:
          'Selected outbound email provider credential was not found in AI Gateway. Choose another provider or send via Cloudflare Email Sending.',
      };
    }
    return sendViaByoProvider(env, gateway, draft, identity, chosenCred);
  }

  const fallbackCred = creds.items.find((c) => detectOutboundMailProvider(c) !== null) ?? null;

  // Tier-1 zero-config default: Cloudflare native SEND_EMAIL binding.
  if (env.SEND_EMAIL) {
    const startedAt = Date.now();
    const payload = buildNativeEmailPayload({
      from: identity.alias,
      to: draft.toAddress,
      replyTo: identity.alias,
      subject: draft.subject,
      text: draft.body,
      headers: { 'X-Clavis-Draft-Id': draft.id },
    });

    try {
      const sendResult = await env.SEND_EMAIL.send(payload);
      const messageId =
        sendResult && typeof sendResult.messageId === 'string' ? sendResult.messageId : undefined;

      await doJson(gateway, '/record-execution', {
        method: 'POST',
        body: JSON.stringify({
          outcome: 'worked',
          refusalReason: null,
          principal: { id: 'owner-console', name: 'Owner Console' },
          credentialId: null,
          quotaCredKey: 'cloudflare-send-email',
          service: CLOUDFLARE_NATIVE_PROVIDER,
          toolName: 'mail.send',
          actionSummary: `Send draft "${draft.subject.slice(0, 60)}" via ${CLOUDFLARE_NATIVE_PROVIDER}`,
          targetHost: 'cloudflare:send_email',
          httpMethod: 'SEND',
          httpStatus: 200,
          costEstimateUsd: 0,
          latencyMs: Date.now() - startedAt,
          countQuota: false,
        }),
      }).catch(() => undefined);

      const updated = await doJson<MailDraftDTO>(
        gateway,
        `/mail-drafts/${encodeURIComponent(draft.id)}/status`,
        {
          method: 'POST',
          body: JSON.stringify({
            ok: true,
            sentVia: CLOUDFLARE_NATIVE_PROVIDER,
            error: null,
          }),
        },
      );

      return {
        ok: true,
        status: 200,
        draft: updated,
        provider: CLOUDFLARE_NATIVE_PROVIDER,
        ...(messageId ? { messageId } : {}),
      };
    } catch (err) {
      const classified = classifyCloudflareSendError(err, extractDomain(identity.alias));

      await doJson(gateway, '/record-execution', {
        method: 'POST',
        body: JSON.stringify({
          outcome: 'refused',
          refusalReason: `${classified.code}: ${classified.message}`.slice(0, 300),
          principal: { id: 'owner-console', name: 'Owner Console' },
          credentialId: null,
          quotaCredKey: 'cloudflare-send-email',
          service: CLOUDFLARE_NATIVE_PROVIDER,
          toolName: 'mail.send',
          actionSummary: `Send draft "${draft.subject.slice(0, 60)}" via ${CLOUDFLARE_NATIVE_PROVIDER}`,
          targetHost: 'cloudflare:send_email',
          httpMethod: 'SEND',
          httpStatus: classified.status,
          costEstimateUsd: 0,
          latencyMs: Date.now() - startedAt,
          countQuota: false,
        }),
      }).catch(() => undefined);

      if (classified.fallbackEligible && fallbackCred) {
        return sendViaByoProvider(env, gateway, draft, identity, fallbackCred, {
          from: CLOUDFLARE_NATIVE_PROVIDER,
          reason: classified.code,
        });
      }

      const updated = await doJson<MailDraftDTO>(
        gateway,
        `/mail-drafts/${encodeURIComponent(draft.id)}/status`,
        {
          method: 'POST',
          body: JSON.stringify({
            ok: false,
            sentVia: null,
            error: classified.message,
          }),
        },
      );

      return {
        ok: false,
        status: classified.status,
        draft: updated,
        provider: CLOUDFLARE_NATIVE_PROVIDER,
        errorCode: classified.code,
        error: classified.message,
      };
    }
  }

  // Native SEND_EMAIL binding unavailable: fall back to configured BYO provider if present.
  if (fallbackCred) {
    return sendViaByoProvider(env, gateway, draft, identity, fallbackCred, {
      from: CLOUDFLARE_NATIVE_PROVIDER,
      reason: 'E_SEND_EMAIL_UNAVAILABLE',
    });
  }

  const unavailableError =
    'Cloudflare native SEND_EMAIL binding is unavailable and no active BYO outbound email provider (Resend, Postmark, or SendGrid) is configured in AI Gateway. Enable the SEND_EMAIL binding in wrangler.jsonc / Cloudflare Dashboard, add a BYO provider under Services, or export .eml to send manually.';
  const updated = await doJson<MailDraftDTO>(
    gateway,
    `/mail-drafts/${encodeURIComponent(draft.id)}/status`,
    {
      method: 'POST',
      body: JSON.stringify({
        ok: false,
        sentVia: null,
        error: unavailableError,
      }),
    },
  );

  return {
    ok: false,
    status: 400,
    draft: updated,
    provider: CLOUDFLARE_NATIVE_PROVIDER,
    errorCode: 'E_SEND_EMAIL_UNAVAILABLE',
    error: unavailableError,
  };
}
