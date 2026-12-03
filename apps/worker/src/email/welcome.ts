import { EmailMessage } from 'cloudflare:email';
import { bytesToBase64, CLAVIS_VERSION, utf8 } from '@clavis/shared';
import type { Env } from '../env';

export interface WelcomeHandoverInput {
  to: string;
  fromDomain: string;
  consoleUrl: string;
  adminEmail: string;
  initialPassword: string;
  mailDomain: string | null;
  vaultInitialized: boolean;
}

export interface WelcomeEmailResult {
  attempted: boolean;
  sent: boolean;
  to: string;
  from: string;
  error?: string;
}

function stripHeaderCtl(value: string): string {
  return value.replace(/[\r\n\u0000-\u001f\u007f]/g, '').trim();
}

function encodeRfc2047Utf8(value: string): string {
  return `=?UTF-8?B?${bytesToBase64(utf8(value))}?=`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toBase64MimeBody(content: string): string {
  const b64 = bytesToBase64(utf8(content));
  return b64.replace(/.{1,76}/g, '$&\r\n').trimEnd();
}

/**
 * Builds a clean, self-contained RFC 5322 `multipart/alternative` handover email
 * containing the newly deployed Clavis console URL, initial admin credentials,
 * project overview, and post-deploy quick-start steps.
 */
export function buildWelcomeHandoverEmail(input: WelcomeHandoverInput): {
  from: string;
  to: string;
  subject: string;
  raw: string;
} {
  const safeFromDomain = stripHeaderCtl(input.fromDomain).toLowerCase();
  const from = `noreply@${safeFromDomain}`;
  const to = stripHeaderCtl(input.to);
  const consoleUrl = stripHeaderCtl(input.consoleUrl);
  const adminEmail = stripHeaderCtl(input.adminEmail);
  const mailDomain = input.mailDomain ? stripHeaderCtl(input.mailDomain) : safeFromDomain;
  const subject = `Clavis Deployed — Admin Credentials & Quick Start (${mailDomain})`;
  const boundary = `clavis-handover-${crypto.randomUUID().replace(/-/g, '')}`;
  const messageId = `<welcome-${crypto.randomUUID()}@${safeFromDomain}>`;
  const dateHeader = new Date().toUTCString();

  const vaultNoteText = input.vaultInitialized
    ? 'Your zero-knowledge Vault is already initialized. To rotate your admin password, go to Settings -> Change Admin Password.'
    : 'Security note: Your zero-knowledge Vault passphrase is never transmitted by email. After signing in, create your independent Vault master passphrase locally in the browser, and rotate this initial login password in Settings -> Change Admin Password.';

  const textBody = [
    `Clavis v${CLAVIS_VERSION} is live on your Cloudflare account.`,
    '',
    '========================================',
    'Admin Credentials',
    '========================================',
    `Console URL:      ${consoleUrl}`,
    `Admin Email:      ${adminEmail}`,
    `Initial Password: ${input.initialPassword}`,
    `Mail Domain:      ${mailDomain}`,
    '',
    vaultNoteText,
    '',
    '========================================',
    'What Clavis Gives You',
    '========================================',
    '- Per-site email aliases on your own domain with origin binding, leak attribution, and SPF/DKIM/DMARC verification.',
    '- Zero-knowledge encrypted vault (Argon2id + AES-256-GCM) with Bitwarden-compatible mobile sync.',
    '- Console Passkey (WebAuthn) sign-in and native OIDC Identity Provider (PKCE S256 + ES256).',
    '- Sandboxed inbox with safe attachment previews, archival/deletion, and configurable retention policies.',
    '- AI credential custody gateway with Remote MCP (/mcp) and zero-plaintext draft sending.',
    '- Chrome & Firefox MV3 browser extensions with multi-language console support.',
    '',
    '========================================',
    'Quick Start (3 Steps)',
    '========================================',
    `1. Open ${consoleUrl}/login and sign in with the admin email and initial password above.`,
    input.vaultInitialized
      ? '2. Open Settings to rotate your admin login password and optionally register a Passkey.'
      : '2. Follow the prompt to create your local zero-knowledge Vault passphrase, then rotate your admin login password in Settings and optionally register a Passkey.',
    '3. Pair the Chrome / Firefox extension from the Extensions page, or configure Bitwarden sync and OIDC apps in Settings.',
    '',
    '— Clavis Self-Hosted Identity Layer (Zero-cost Cloudflare Email Routing)',
  ].join('\n');

  const htmlBody = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px;background:#0c0f14;color:#e6eaf2;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.6;">
  <div style="max-width:620px;margin:0 auto;background:#141922;border:1px solid #262f3f;border-radius:16px;padding:28px;">
    <div style="font-size:12px;letter-spacing:0.18em;text-transform:uppercase;color:#d6b26e;font-weight:600;">CLAVIS v${escapeHtml(CLAVIS_VERSION)} · SELF-HOSTED</div>
    <h1 style="margin:10px 0 6px;font-size:24px;color:#f8fafc;">Your Clavis instance is live</h1>
    <p style="margin:0 0 20px;font-size:14px;color:#9aa7bd;">Your Cloudflare-native email identity, zero-knowledge vault, OIDC IdP &amp; AI custody gateway is ready.</p>

    <div style="background:#0d1118;border:1px solid #2a3447;border-radius:12px;padding:16px 18px;margin-bottom:18px;">
      <div style="font-size:12px;color:#d6b26e;font-weight:600;margin-bottom:10px;">Admin Credentials</div>
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <tr><td style="padding:5px 0;color:#8e9bb0;width:130px;">Console URL</td><td style="padding:5px 0;"><a href="${escapeHtml(consoleUrl)}" style="color:#7dd3fc;text-decoration:none;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${escapeHtml(consoleUrl)}</a></td></tr>
        <tr><td style="padding:5px 0;color:#8e9bb0;">Admin Email</td><td style="padding:5px 0;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${escapeHtml(adminEmail)}</td></tr>
        <tr><td style="padding:5px 0;color:#8e9bb0;">Initial Password</td><td style="padding:5px 0;"><code style="background:#1c2433;border:1px solid #334155;border-radius:6px;padding:3px 8px;color:#fde68a;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;">${escapeHtml(input.initialPassword)}</code></td></tr>
        <tr><td style="padding:5px 0;color:#8e9bb0;">Mail Domain</td><td style="padding:5px 0;color:#cbd5e1;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${escapeHtml(mailDomain)}</td></tr>
      </table>
    </div>

    <div style="background:#241c0d;border:1px solid #6b4e16;border-radius:10px;padding:12px 14px;margin-bottom:20px;font-size:12.5px;color:#f5d08a;">
      ${escapeHtml(vaultNoteText)}
    </div>

    <h2 style="margin:0 0 10px;font-size:15px;color:#f8fafc;">What Clavis Gives You</h2>
    <ul style="margin:0 0 20px;padding-left:18px;font-size:13px;color:#b8c4d9;">
      <li style="margin-bottom:6px;"><strong>Per-site email aliases:</strong> Own-domain aliases bound by origin, with Cloudflare SPF/DKIM/DMARC checks and leak attribution.</li>
      <li style="margin-bottom:6px;"><strong>Zero-knowledge vault &amp; mobile sync:</strong> Client-side Argon2id + AES-256-GCM encryption with Bitwarden-compatible mobile sync.</li>
      <li style="margin-bottom:6px;"><strong>Passkeys &amp; native OIDC IdP:</strong> Sign in with Touch ID / Face ID and issue PKCE S256 + ES256 tokens for self-hosted apps.</li>
      <li style="margin-bottom:6px;"><strong>Sandboxed inbox &amp; AI custody gateway:</strong> Safe attachment previews, retention policies, Remote MCP (<code>/mcp</code>), and zero-plaintext draft sending.</li>
    </ul>

    <h2 style="margin:0 0 10px;font-size:15px;color:#f8fafc;">Quick Start</h2>
    <ol style="margin:0 0 22px;padding-left:18px;font-size:13px;color:#b8c4d9;">
      <li style="margin-bottom:6px;">Open <a href="${escapeHtml(consoleUrl)}/login" style="color:#7dd3fc;">${escapeHtml(consoleUrl)}/login</a> and sign in with the email and initial password above.</li>
      <li style="margin-bottom:6px;">${input.vaultInitialized ? 'Go to Settings to rotate your admin login password and optionally register a Passkey.' : 'Create your local zero-knowledge Vault passphrase when prompted, then rotate your admin login password in Settings.'}</li>
      <li>Pair the Chrome / Firefox MV3 extension from Extensions, or configure Bitwarden sync and OIDC clients in Settings.</li>
    </ol>

    <div style="border-top:1px solid #262f3f;padding-top:14px;font-size:11px;color:#64748b;">
      Sent automatically by your self-hosted Clavis Worker via zero-cost Cloudflare Email Routing. Save your credentials and delete this email once setup is complete.
    </div>
  </div>
</body>
</html>`;

  const raw = [
    `From: "Clavis" <${from}>`,
    `To: <${to}>`,
    `Subject: ${encodeRfc2047Utf8(subject)}`,
    `Date: ${dateHeader}`,
    `Message-ID: ${messageId}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset="utf-8"',
    'Content-Transfer-Encoding: base64',
    '',
    toBase64MimeBody(textBody),
    `--${boundary}`,
    'Content-Type: text/html; charset="utf-8"',
    'Content-Transfer-Encoding: base64',
    '',
    toBase64MimeBody(htmlBody),
    `--${boundary}--`,
    '',
  ].join('\r\n');

  return { from, to, subject, raw };
}

/**
 * Dispatches the one-time deployment handover email via Cloudflare's zero-cost
 * native `SEND_EMAIL` binding. Never throws so owner setup remains atomic.
 */
export async function sendWelcomeHandoverEmail(
  env: Pick<Env, 'SEND_EMAIL'>,
  input: WelcomeHandoverInput,
): Promise<WelcomeEmailResult> {
  const built = buildWelcomeHandoverEmail(input);
  if (!env.SEND_EMAIL) {
    return {
      attempted: true,
      sent: false,
      to: built.to,
      from: built.from,
      error: 'SEND_EMAIL Cloudflare Worker binding is not configured',
    };
  }
  try {
    const message = new EmailMessage(built.from, built.to, built.raw);
    await env.SEND_EMAIL.send(message);
    return {
      attempted: true,
      sent: true,
      to: built.to,
      from: built.from,
    };
  } catch (error) {
    return {
      attempted: true,
      sent: false,
      to: built.to,
      from: built.from,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}
