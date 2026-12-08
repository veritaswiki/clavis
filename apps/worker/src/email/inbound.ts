import PostalMime, { type Address, type Mailbox } from 'postal-mime';
import {
  MAX_RAW_EMAIL_BYTES,
  MAX_TEXT_BODY_CHARS,
  canForwardOtpMail,
  classifyTrust,
  extractMessageSignals,
  htmlToText,
  parseAuthenticationResults,
  senderAlignment,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
import { extractEmailDomain, resolveEffectiveMailDomain } from '../lib/domain';
import { broadcastRealtime, recordAudit } from '../lib/effects';
import { readBoundedBytes } from '../lib/fetch';
import { nowIso, sha256Hex, sha256HexBytes } from '../lib/ids';
import { deleteR2KeysBatch } from '../lib/mail-ops';
import { mailR2Keys } from '../lib/r2-keys';
import { deliverWebPushToOwner } from '../lib/webpush';
import type { InboundMailRecord } from './types';
import { extractAttachmentMetadata } from './attachments';
import { sanitizeEmailHtml } from './sanitize';

export function buildMailNotificationUrl(identityId: string): string {
  return `/mail?identity=${encodeURIComponent(identityId)}`;
}

export async function handleInboundEmail(
  message: ForwardableEmailMessage,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  try {
    await processInbound(message, env);
  } catch (error) {
    console.error(
      'Inbound email processing failed',
      error instanceof Error ? error.name : 'unknown',
    );
  }
}

async function processInbound(message: ForwardableEmailMessage, env: Env): Promise<void> {
  const recipient = message.to.trim().toLowerCase();
  const at = recipient.lastIndexOf('@');
  if (at <= 0 || at === recipient.length - 1) return;
  const localPart = recipient.slice(0, at);
  const domain = recipient.slice(at + 1);

  const account = getAccountStub(env);
  const state = await doRpc('account.getAccountState', () => account.getAccountStateRpc());
  const configuredDomain = resolveEffectiveMailDomain(env, state.domain);
  if (!configuredDomain || configuredDomain !== domain) return;

  const resolved = await doRpc('account.resolveAlias', () =>
    account.resolveAliasRpc(localPart, domain),
  );
  const identity = resolved.identity;
  if (!identity || identity.status !== 'active') return;

  if (typeof message.rawSize === 'number' && message.rawSize > MAX_RAW_EMAIL_BYTES) {
    await message.raw?.cancel?.().catch(() => undefined);
    return;
  }
  const rawStream =
    message.raw instanceof ReadableStream ? message.raw : new Response(message.raw).body;
  const { bytes: rawBytes, truncated } = await readBoundedBytes(rawStream, MAX_RAW_EMAIL_BYTES);
  if (truncated || rawBytes.byteLength === 0) return;
  const raw = rawBytes.buffer as ArrayBuffer;

  const parsed = await PostalMime.parse(raw);
  const headers = parsed.headers.map((header) => ({ key: header.key, value: header.value }));
  const auth = parseAuthenticationResults(headers);
  const trust = classifyTrust(auth);

  const from = mailbox(parsed.from);
  const fromAddress = normalizeAddress(from?.address) ?? normalizeAddress(message.from) ?? 'unknown@invalid';
  const fromName = from?.name?.trim().slice(0, 200) || null;
  const replyTo = mailbox(parsed.replyTo?.[0])?.address ?? null;
  const fromDomain = extractEmailDomain(fromAddress);
  const alignment = senderAlignment(fromDomain ?? '', identity.site);

  const subject = sanitizeSubject(parsed.subject);
  const html = typeof parsed.html === 'string' ? parsed.html : '';
  const text = (typeof parsed.text === 'string' ? parsed.text : html ? htmlToText(html) : '').slice(
    0,
    MAX_TEXT_BODY_CHARS,
  );
  const signals = extractMessageSignals({ subject, text, html });
  const primaryOtp = signals.primaryOtp;
  const attachments = extractAttachmentMetadata(parsed.attachments);

  const id = crypto.randomUUID();
  const messageId = parsed.messageId?.trim() || headerValue(headers, 'message-id') || null;
  const messageIdHash = messageId
    ? await sha256Hex(`message-id:${messageId.toLowerCase()}`)
    : await sha256HexBytes(raw);

  const keys = mailR2Keys(identity.id, id);
  const rawKey = keys.raw;
  const bucket = env.MAIL_BUCKET;
  const htmlKey = bucket && html ? keys.html : null;
  const imagesKey = bucket && html ? keys.imagesHtml : null;
  const receivedAt = nowIso();
  const uploadedKeys: string[] = [];
  const identityStub = getIdentityStub(env, identity.id);
  let inserted: Awaited<ReturnType<typeof identityStub.insertMailRpc>>;
  try {
    if (bucket) {
      if (html) {
        const [blocked, withImages] = await Promise.all([
          sanitizeEmailHtml(html, { allowRemoteImages: false }),
          sanitizeEmailHtml(html, { allowRemoteImages: true }),
        ]);
        if (htmlKey) {
          await bucket.put(htmlKey, blocked, {
            httpMetadata: { contentType: 'text/html; charset=utf-8' },
          });
          uploadedKeys.push(htmlKey);
        }
        if (imagesKey) {
          await bucket.put(imagesKey, withImages, {
            httpMetadata: { contentType: 'text/html; charset=utf-8' },
          });
          uploadedKeys.push(imagesKey);
        }
      }

      await bucket.put(rawKey, raw, {
        httpMetadata: { contentType: 'message/rfc822' },
        customMetadata: {
          from: fromAddress,
          to: recipient,
          trust,
          receivedAt,
        },
      });
      uploadedKeys.push(rawKey);
    }

    const record: InboundMailRecord = {
      id,
      identityId: identity.id,
      messageIdHash,
      rfcMessageId: messageId ? messageId.slice(0, 500) : null,
      fromAddress,
      fromName,
      replyTo,
      toAddress: recipient,
      subject,
      receivedAt,
      auth,
      trust,
      senderAlignment: alignment,
      otpCode: primaryOtp?.code ?? null,
      otpConfidence: primaryOtp?.confidence ?? null,
      links: signals.links,
      attachments,
      r2Key: rawKey,
      imagesKey,
      size: rawBytes.byteLength,
      snippet: makeSnippet(text, subject),
      hasHtml: Boolean(bucket && html),
      textBody: text,
    };

    inserted = await doRpc('identity.insertMail', () => identityStub.insertMailRpc(record));
    if (!inserted.ok || !inserted.message) {
      throw new DOError(
        inserted.status ?? 400,
        inserted.code ?? 'invalid_mail',
        inserted.error ?? 'Mail record is incomplete',
      );
    }
  } catch (error) {
    if (bucket && uploadedKeys.length > 0) {
      await deleteR2KeysBatch(bucket, uploadedKeys);
    }
    throw error;
  }
  if (inserted.duplicate) {
    if (bucket && uploadedKeys.length > 0) {
      await deleteR2KeysBatch(bucket, uploadedKeys);
    }
    return;
  }

  await doRpc('account.recordMailStats', () =>
    account.recordMailStatsRpc(identity.id, receivedAt),
  );
  await recordAudit(env, {
    event: 'mail.received',
    actor: 'system',
    detail: {
      identityId: identity.id,
      trust,
      senderAlignment: alignment,
      hasOtp: Boolean(primaryOtp),
    },
  });

  await broadcastRealtime(env, {
    type: 'mail.received',
    identityId: identity.id,
    identityAlias: identity.alias,
    message: inserted.message,
  });

  if (
    canForwardOtpMail({
      auth,
      trust,
      senderAlignment: alignment,
      otp: primaryOtp,
    })
  ) {
    try {
      const forwarding = await doRpc('account.getOtpForwarding', () =>
        account.getOtpForwardingRpc(),
      );
      if (forwarding.enabled && forwarding.destination && typeof message.forward === 'function') {
        await message.forward(forwarding.destination);
        await recordAudit(env, {
          event: 'mail.otp_forwarded',
          actor: 'system',
          detail: { identityId: identity.id, trust, senderAlignment: alignment },
        });
      }
    } catch (error) {
      console.error('OTP forwarding failed', error instanceof Error ? error.message : 'unknown');
    }
  }

  try {
    const aligned = alignment === 'aligned' || alignment === 'subdomain';
    const body =
      primaryOtp && trust === 'verified' && aligned
        ? 'New verification code received — open Clavis to view.'
        : 'New message received — open Clavis to inspect.';
    await deliverWebPushToOwner(env, {
      title: `Clavis · ${identity.site}`,
      body,
      url: buildMailNotificationUrl(identity.id),
      tag: `mail-${identity.id}`,
    });
  } catch (error) {
    console.error('Web Push delivery failed', error instanceof Error ? error.message : 'unknown');
  }

  console.log(
    JSON.stringify({
      event: 'mail.processed',
      identityId: identity.id,
      trust,
      hasOtp: Boolean(primaryOtp),
      hasMagicLinks: signals.links.length > 0,
    }),
  );
}

function mailbox(address: Address | undefined): Mailbox | null {
  if (!address) return null;
  if ('group' in address && address.group) return address.group[0] ?? null;
  return 'address' in address ? address : null;
}

function normalizeAddress(value: string | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length < 3 || trimmed.length > 320) return null;
  if (!/^[^\s@]+@[^\s@]+$/.test(trimmed)) return null;
  return trimmed;
}

function sanitizeSubject(value: string | undefined): string {
  const subject = (value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return subject.slice(0, 998) || '(no subject)';
}

function headerValue(headers: Array<{ key: string; value: string }>, key: string): string | null {
  return headers.find((header) => header.key.toLowerCase() === key)?.value ?? null;
}

function makeSnippet(text: string, subject: string): string {
  const snippet = text.replace(/\s+/g, ' ').trim();
  return (snippet || subject).slice(0, 180);
}
