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
  type MailSummaryDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub } from '../lib/account';
import { doJson } from '../lib/do';
import { resolveEffectiveMailDomain } from '../lib/domain';
import { broadcastRealtime, recordAudit } from '../lib/effects';
import { nowIso, sha256Hex, sha256HexBytes } from '../lib/ids';
import { deliverWebPushToOwner } from '../lib/webpush';
import type { InboundMailRecord } from './types';
import { extractAttachmentMetadata } from './attachments';
import { sanitizeEmailHtml } from './sanitize';

export function buildMailNotificationUrl(identityId: string): string {
  return `/mail?identity=${encodeURIComponent(identityId)}`;
}

/**
 * Cloudflare Email Routing catch-all handler.
 *
 * Trust comes only from the first `Authentication-Results` header, and only
 * when its authserv-id is `mx.cloudflare.net` (Cloudflare prepends it after
 * checking SPF/DKIM/DMARC). A sender-supplied header is never trusted.
 *
 * Unknown, paused, and revoked aliases are silently dropped. Bouncing them
 * would create backscatter and confirm alias existence to spammers.
 */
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
  const state = await doJson<{ domain: string | null }>(account, '/state');
  const configuredDomain = resolveEffectiveMailDomain(env, state.domain);
  if (!configuredDomain || configuredDomain !== domain) return;

  const resolved = await doJson<{ identity: { id: string; alias: string; site: string; status: string } | null }>(
    account,
    '/identities/resolve',
    {
      method: 'POST',
      body: JSON.stringify({ localPart, domain }),
    },
  );
  const identity = resolved.identity;
  if (!identity || identity.status !== 'active') return;

  if (typeof message.rawSize === 'number' && message.rawSize > MAX_RAW_EMAIL_BYTES) return;
  const raw = await new Response(message.raw).arrayBuffer();
  if (raw.byteLength === 0 || raw.byteLength > MAX_RAW_EMAIL_BYTES) return;

  const parsed = await PostalMime.parse(raw);
  const headers = parsed.headers.map((header) => ({ key: header.key, value: header.value }));
  const auth = parseAuthenticationResults(headers);
  const trust = classifyTrust(auth);

  const from = mailbox(parsed.from);
  const fromAddress = normalizeAddress(from?.address) ?? normalizeAddress(message.from) ?? 'unknown@invalid';
  const fromName = from?.name?.trim().slice(0, 200) || null;
  const replyTo = mailbox(parsed.replyTo?.[0])?.address ?? null;
  const fromDomain = domainOf(fromAddress);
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

  const rawKey = `mail/${identity.id}/${id}.eml`;
  const htmlKey = html ? `mail/${identity.id}/${id}.html` : null;
  const imagesKey = html ? `mail/${identity.id}/${id}.images.html` : null;
  const receivedAt = nowIso();

  if (html) {
    const [blocked, withImages] = await Promise.all([
      sanitizeEmailHtml(html, { allowRemoteImages: false }),
      sanitizeEmailHtml(html, { allowRemoteImages: true }),
    ]);
    if (htmlKey) {
      await env.MAIL_BUCKET.put(htmlKey, blocked, {
        httpMetadata: { contentType: 'text/html; charset=utf-8' },
      });
    }
    if (imagesKey) {
      await env.MAIL_BUCKET.put(imagesKey, withImages, {
        httpMetadata: { contentType: 'text/html; charset=utf-8' },
      });
    }
  }

  await env.MAIL_BUCKET.put(rawKey, raw, {
    httpMetadata: { contentType: 'message/rfc822' },
    customMetadata: {
      from: fromAddress,
      to: recipient,
      trust,
      receivedAt,
    },
  });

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
    size: raw.byteLength,
    snippet: makeSnippet(text, subject),
    hasHtml: Boolean(html),
    textBody: text,
  };

  const identityStub = getIdentityStub(env, identity.id);
  const inserted = await doJson<{
    duplicate: boolean;
    message: MailSummaryDTO;
    identity: { messageCount: number; lastReceivedAt: string | null };
  }>(identityStub, '/mail', {
    method: 'POST',
    body: JSON.stringify({ message: record }),
  });
  if (inserted.duplicate) {
    // Clean up freshly written R2 objects so duplicate deliveries never orphan storage.
    const orphanKeys = [rawKey, ...(htmlKey ? [htmlKey] : []), ...(imagesKey ? [imagesKey] : [])];
    await Promise.all(orphanKeys.map((k) => env.MAIL_BUCKET.delete(k).catch(() => undefined)));
    return;
  }

  await doJson(account, `/identities/${encodeURIComponent(identity.id)}/mail-stats`, {
    method: 'POST',
    body: JSON.stringify({ receivedAt }),
  });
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

  // Optional OTP fast-forward for iOS/macOS native Mail AutoFill (default OFF).
  // Strict fail-closed gate: requires trusted Cloudflare auth with SPF=pass,
  // DKIM=pass, DMARC=pass, verified trust, exact/subdomain sender alignment,
  // and high-confidence OTP.
  if (
    canForwardOtpMail({
      auth,
      trust,
      senderAlignment: alignment,
      otp: primaryOtp,
    })
  ) {
    try {
      const forwarding = await doJson<{ enabled: boolean; destination: string | null }>(
        account,
        '/settings/otp-forwarding',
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

  // Optional encrypted Web Push (RFC 8291 + VAPID RFC 8292). Never puts raw OTP
  // codes or sensitive links into the push payload sent through FCM/APNs.
  // Fast-paths when no device subscriptions exist; auto-resolves DO-managed
  // VAPID keys when explicit Worker Secrets are not configured.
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

function domainOf(address: string): string | null {
  const at = address.lastIndexOf('@');
  if (at < 0 || at === address.length - 1) return null;
  return address.slice(at + 1).toLowerCase();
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
