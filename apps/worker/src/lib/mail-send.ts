import {
  detectOutboundMailProvider,
  isLocalhost,
  scrubSecretFromText,
  type IdentityDTO,
  type MailDraftDTO,
  type OutboundMailProviderName,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type { GatewayDORpc } from '../durable/rpc-contracts';
import type { Env } from '../env';
import { getAccountStub, getGatewayStub } from './account';
import { DOError, doRpc } from './do';
import { extractEmailDomain, sanitizeHeaderValue } from './domain';
import { fetchWithTimeout, readBoundedResponseText } from './fetch';
import { applyAuthInjection } from './request-signing';
import { isNonProdEnv } from './secret-env';

export const CLOUDFLARE_NATIVE_PROVIDER = 'Cloudflare Email Sending' as const;

const MAX_BYO_ERROR_BYTES = 16 * 1024;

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

type OutboundMailPayloadInput = { from: string; to: string; subject: string; text: string };

const PROVIDER_PAYLOAD_BUILDERS: Record<
  OutboundMailProviderName,
  (input: OutboundMailPayloadInput) => Record<string, unknown>
> = {
  Resend: ({ from, to, subject, text }) => ({ from, to: [to], subject, text }),
  Postmark: ({ from, to, subject, text }) => ({ From: from, To: to, Subject: subject, TextBody: text }),
  SendGrid: ({ from, to, subject, text }) => ({
    personalizations: [{ to: [{ email: to }] }],
    from: { email: from },
    subject,
    content: [{ type: 'text/plain', value: text }],
  }),
};

const CF_SEND_ERROR_RULES: ReadonlyArray<{
  code: CloudflareSendErrorCode;
  status: number;
  pattern: RegExp;
  message: (domainLabel: string) => string;
}> = [
  {
    code: 'E_RECIPIENT_PLAN_RESTRICTED',
    status: 403,
    pattern: /E_RECIPIENT_PLAN_RESTRICTED|destination address.*not verified|verified destination|plan restrict|workers free|arbitrary recipient/i,
    message: () =>
      'Cloudflare Email Sending rejected this recipient (E_RECIPIENT_PLAN_RESTRICTED): Workers Free plan restricts native SEND_EMAIL to verified destination addresses. Upgrade to Workers Paid (includes 3,000 free arbitrary-recipient emails/mo), configure a BYO provider (Resend, Postmark, or SendGrid) in AI Gateway Services, or export .eml to send manually.',
  },
  {
    code: 'E_SENDER_NOT_VERIFIED',
    status: 403,
    pattern: /E_SENDER_NOT_VERIFIED|sender.*not verified|domain.*not verified|not authorized to send|unverified sender|cf-bounce\._domainkey/i,
    message: (domainLabel) =>
      `Cloudflare Email Sending rejected the sender address (E_SENDER_NOT_VERIFIED): enable Email Sending for ${domainLabel} in Cloudflare Dashboard (publish DKIM record cf-bounce._domainkey.${domainLabel} and disable Email preview for zero-retention privacy), configure a BYO provider (Resend, Postmark, or SendGrid), or export .eml to send manually.`,
  },
  {
    code: 'E_DAILY_LIMIT_EXCEEDED',
    status: 429,
    pattern: /E_DAILY_LIMIT_EXCEEDED|daily.*limit|quota exceeded|rate limit|too many emails/i,
    message: () =>
      'Cloudflare Email Sending daily limit reached (E_DAILY_LIMIT_EXCEEDED): wait for the daily quota reset, configure a BYO provider (Resend, Postmark, or SendGrid) in AI Gateway Services, or export .eml to send manually.',
  },
];

export function buildNativeEmailPayload(input: NativeEmailInput): EmailMessageBuilder {
  const headers: Record<string, string> = {};
  if (input.headers) {
    for (const [key, val] of Object.entries(input.headers)) {
      const cleanKey = sanitizeHeaderValue(key);
      const cleanVal = sanitizeHeaderValue(val);
      if (cleanKey && cleanVal) headers[cleanKey] = cleanVal;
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

  for (const rule of CF_SEND_ERROR_RULES) {
    if (rawCode === rule.code || rule.pattern.test(combined)) {
      return { code: rule.code, status: rule.status, fallbackEligible: true, message: rule.message(domainLabel) };
    }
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
  const parsedMs = Date.parse(draft.updatedAt || draft.createdAt || '');
  const date = new Date(Number.isFinite(parsedMs) ? parsedMs : Date.now()).toUTCString();
  const headers = [
    `From: ${sanitizeHeaderValue(fromAlias)}`,
    `To: ${sanitizeHeaderValue(draft.toAddress)}`,
    `Subject: ${sanitizeHeaderValue(draft.subject)}`,
    `Date: ${date}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    `X-Clavis-Draft-Id: ${sanitizeHeaderValue(draft.id)}`,
  ];
  const normalizedBody = draft.body.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '\r\n');
  return `${headers.join('\r\n')}\r\n\r\n${normalizedBody}\r\n`;
}

async function recordMailExecution(
  gateway: DurableObjectStub<GatewayDORpc>,
  params: {
    outcome: 'worked' | 'refused';
    refusalReason: string | null;
    credentialId: string | null;
    quotaCredKey: string;
    service: string;
    subject: string;
    targetHost: string;
    httpMethod: string;
    httpStatus: number;
    startedAt: number;
    swallowErrors?: boolean;
  },
): Promise<void> {
  const call = doRpc('gateway.recordExecution', () =>
    gateway.recordExecutionRpc({
      outcome: params.outcome,
      refusalReason: params.refusalReason,
      principal: { id: 'owner-console', name: 'Owner Console' },
      credentialId: params.credentialId,
      quotaCredKey: params.quotaCredKey,
      service: params.service,
      toolName: 'mail.send',
      actionSummary: `Send draft "${params.subject.slice(0, 60)}" via ${params.service}`,
      targetHost: params.targetHost,
      httpMethod: params.httpMethod,
      httpStatus: params.httpStatus,
      costEstimateUsd: 0,
      latencyMs: Date.now() - params.startedAt,
    }),
  );
  if (params.swallowErrors) {
    await call.catch(() => undefined);
    return;
  }
  await call;
}

async function sendViaByoProvider(
  env: Env,
  gateway: DurableObjectStub<GatewayDORpc>,
  draft: MailDraftDTO,
  identity: IdentityDTO,
  chosenCred: ServiceCredentialDTO,
  fallbackMeta?: { from: string; reason: CloudflareSendErrorCode },
): Promise<SendMailDraftResult> {
  const provider = detectOutboundMailProvider(chosenCred);
  if (!provider) {
    return {
      ok: false,
      status: 400,
      draft,
      error: `Credential "${chosenCred.service}" is not a supported outbound mail provider (Resend, Postmark, or SendGrid).`,
    };
  }
  const fb = fallbackMeta ? { fallbackFrom: fallbackMeta.from, fallbackReason: fallbackMeta.reason } : {};
  const startedAt = Date.now();
  const allowLocalhostHttp = isNonProdEnv(env);
  const unwrapped = await doRpc('gateway.ownerUnwrap', () =>
    gateway.ownerUnwrapRpc({
      credentialId: chosenCred.id,
      toolName: 'mail.send',
      httpMethod: 'POST',
      url: provider.url,
      allowLocalhostHttp,
    }),
  );
  if (!unwrapped.authorized && unwrapped.status === 404) {
    throw new DOError(404, unwrapped.code ?? 'credential_not_found', unwrapped.error ?? 'Service credential not found');
  }
  if (!unwrapped.authorized || !unwrapped.credential || !unwrapped.secretValue || !unwrapped.targetUrl) {
    return {
      ok: false,
      status: unwrapped.status ?? 403,
      draft,
      provider: provider.name,
      ...fb,
      error: unwrapped.error ?? 'Could not authorize outbound mail credential',
    };
  }

  let url: URL;
  try {
    url = new URL(unwrapped.targetUrl);
  } catch {
    return { ok: false, status: 400, draft, provider: provider.name, error: 'Outbound mail provider URL is malformed' };
  }
  const allowedProtocol =
    url.protocol === 'https:' || (allowLocalhostHttp && url.protocol === 'http:' && isLocalhost(url.hostname));
  if (!allowedProtocol || url.username || url.password) {
    return { ok: false, status: 403, draft, provider: provider.name, error: 'Outbound mail provider target URL violates HTTPS transport policy' };
  }

  const headers = new Headers({ Accept: 'application/json', 'Content-Type': 'application/json' });
  applyAuthInjection(url, headers, unwrapped.credential.authInjection, unwrapped.secretValue);

  let httpStatus = 502;
  let sendOk = false;
  let sendError: string | null = null;
  try {
    const res = await fetchWithTimeout(url.toString(), {
      method: 'POST',
      headers,
      redirect: 'manual',
      body: JSON.stringify(
        PROVIDER_PAYLOAD_BUILDERS[provider.name]({
          from: identity.alias,
          to: draft.toAddress,
          subject: draft.subject,
          text: draft.body,
        }),
      ),
    });
    httpStatus = res.status;
    if (String(res.type) === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel().catch(() => undefined);
      httpStatus = res.status || 302;
      sendError = `${provider.name} redirect rejected (HTTP ${httpStatus})`;
    } else if (res.status >= 200 && res.status < 300) {
      await res.body?.cancel().catch(() => undefined);
      sendOk = true;
    } else {
      const rawErr = (await readBoundedResponseText(res, MAX_BYO_ERROR_BYTES)).slice(0, 300);
      const safeErr = scrubSecretFromText(rawErr, unwrapped.secretValue).scrubbed;
      sendError = `${provider.name} returned HTTP ${res.status}${safeErr ? `: ${safeErr}` : ''}`;
    }
  } catch (err) {
    sendError = scrubSecretFromText(err instanceof Error ? err.message : 'Network error', unwrapped.secretValue).scrubbed;
  }

  await recordMailExecution(gateway, {
    outcome: sendOk ? 'worked' : 'refused',
    refusalReason: sendError,
    credentialId: chosenCred.id,
    quotaCredKey: chosenCred.id,
    service: chosenCred.service,
    subject: draft.subject,
    targetHost: unwrapped.targetHost ?? url.hostname,
    httpMethod: 'POST',
    httpStatus,
    startedAt,
  });

  const updated = await recordDraftStatus(gateway, draft.id, { ok: sendOk, sentVia: sendOk ? provider.name : null, error: sendError });
  return { ok: sendOk, status: sendOk ? 200 : 502, draft: updated, provider: provider.name, ...fb, ...(sendError ? { error: sendError } : {}) };
}

async function recordDraftStatus(
  gateway: DurableObjectStub<GatewayDORpc>,
  draftId: string,
  input: { ok: boolean; sentVia?: string | null; error?: string | null },
): Promise<MailDraftDTO> {
  const res = await doRpc('gateway.recordMailDraftStatus', () => gateway.recordMailDraftStatusRpc(draftId, input));
  if (!res.ok || !res.draft) {
    throw new DOError(res.status ?? 404, res.code ?? 'draft_not_found', res.error ?? 'Mail draft not found');
  }
  return res.draft;
}

export async function sendMailDraft(
  env: Env,
  input: { draftId: string; credentialId?: string; markSentManually?: boolean },
): Promise<SendMailDraftResult> {
  const gateway = getGatewayStub(env);
  const draftRes = await doRpc('gateway.getMailDraft', () => gateway.getMailDraftRpc(input.draftId));
  if (!draftRes.ok || !draftRes.draft) {
    throw new DOError(draftRes.status ?? 404, draftRes.code ?? 'draft_not_found', draftRes.error ?? 'Mail draft not found');
  }
  const draft = draftRes.draft;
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
    const updated = await recordDraftStatus(gateway, draft.id, { ok: true, sentVia: 'manual' });
    return { ok: true, status: 200, draft: updated, provider: 'manual' };
  }

  const identity = await doRpc('account.getIdentity', () => getAccountStub(env).getIdentityRpc(draft.identityId));
  if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');

  const creds = await doRpc('gateway.listCredentials', () => gateway.listCredentialsRpc());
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
      const messageId = sendResult && typeof sendResult.messageId === 'string' ? sendResult.messageId : undefined;
      await recordMailExecution(gateway, {
        outcome: 'worked',
        refusalReason: null,
        credentialId: null,
        quotaCredKey: 'cloudflare-send-email',
        service: CLOUDFLARE_NATIVE_PROVIDER,
        subject: draft.subject,
        targetHost: 'cloudflare:send_email',
        httpMethod: 'SEND',
        httpStatus: 200,
        startedAt,
        swallowErrors: true,
      });
      const updated = await recordDraftStatus(gateway, draft.id, { ok: true, sentVia: CLOUDFLARE_NATIVE_PROVIDER, error: null });
      return { ok: true, status: 200, draft: updated, provider: CLOUDFLARE_NATIVE_PROVIDER, ...(messageId ? { messageId } : {}) };
    } catch (err) {
      const classified = classifyCloudflareSendError(err, extractEmailDomain(identity.alias));
      await recordMailExecution(gateway, {
        outcome: 'refused',
        refusalReason: `${classified.code}: ${classified.message}`.slice(0, 300),
        credentialId: null,
        quotaCredKey: 'cloudflare-send-email',
        service: CLOUDFLARE_NATIVE_PROVIDER,
        subject: draft.subject,
        targetHost: 'cloudflare:send_email',
        httpMethod: 'SEND',
        httpStatus: classified.status,
        startedAt,
        swallowErrors: true,
      });
      if (classified.fallbackEligible && fallbackCred) {
        return sendViaByoProvider(env, gateway, draft, identity, fallbackCred, {
          from: CLOUDFLARE_NATIVE_PROVIDER,
          reason: classified.code,
        });
      }
      const updated = await recordDraftStatus(gateway, draft.id, { ok: false, sentVia: null, error: classified.message });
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

  if (fallbackCred) {
    return sendViaByoProvider(env, gateway, draft, identity, fallbackCred, {
      from: CLOUDFLARE_NATIVE_PROVIDER,
      reason: 'E_SEND_EMAIL_UNAVAILABLE',
    });
  }

  const unavailableError =
    'Cloudflare native SEND_EMAIL binding is unavailable and no active BYO outbound email provider (Resend, Postmark, or SendGrid) is configured in AI Gateway. Enable the SEND_EMAIL binding in wrangler.jsonc / Cloudflare Dashboard, add a BYO provider under Services, or export .eml to send manually.';
  const updated = await recordDraftStatus(gateway, draft.id, { ok: false, sentVia: null, error: unavailableError });
  return {
    ok: false,
    status: 400,
    draft: updated,
    provider: CLOUDFLARE_NATIVE_PROVIDER,
    errorCode: 'E_SEND_EMAIL_UNAVAILABLE',
    error: unavailableError,
  };
}
