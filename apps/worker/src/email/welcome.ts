import { EmailMessage } from 'cloudflare:email';
import { bytesToBase64, CLAVIS_VERSION, escapeHtml, utf8 } from '@clavis/shared';
import type { Env } from '../env';
import { sanitizeHeaderValue } from '../lib/domain';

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

const MONO = 'ui-monospace,SFMono-Regular,Menlo,monospace';
const DIVIDER = '========================================';

const TEXT_FEATURES = [
  'Per-site email aliases on your own domain with origin binding, leak attribution, and SPF/DKIM/DMARC verification.',
  'Zero-knowledge encrypted vault (Argon2id + AES-256-GCM) with Bitwarden-compatible mobile sync.',
  'Console Passkey (WebAuthn) sign-in and native OIDC Identity Provider (PKCE S256 + ES256).',
  'Sandboxed inbox with safe attachment previews, archival/deletion, and configurable retention policies.',
  'AI credential custody gateway with Remote MCP (/mcp) and zero-plaintext draft sending.',
  'Chrome & Firefox MV3 browser extensions with multi-language console support.',
] as const;

const HTML_FEATURES: readonly (readonly [string, string])[] = [
  ['Per-site email aliases:', 'Own-domain aliases bound by origin, with Cloudflare SPF/DKIM/DMARC checks and leak attribution.'],
  ['Zero-knowledge vault &amp; mobile sync:', 'Client-side Argon2id + AES-256-GCM encryption with Bitwarden-compatible mobile sync.'],
  ['Passkeys &amp; native OIDC IdP:', 'Sign in with Touch ID / Face ID and issue PKCE S256 + ES256 tokens for self-hosted apps.'],
  ['Sandboxed inbox &amp; AI custody gateway:', 'Safe attachment previews, retention policies, Remote MCP (<code>/mcp</code>), and zero-plaintext draft sending.'],
];

function encodeRfc2047Utf8(value: string): string {
  return `=?UTF-8?B?${bytesToBase64(utf8(value))}?=`;
}

function toBase64MimeBody(content: string): string {
  return bytesToBase64(utf8(content)).replace(/.{1,76}/g, '$&\r\n').trimEnd();
}

function sanitizeAddrToken(value: string): string {
  return sanitizeHeaderValue(value, 'strip').replace(/[<>\s]/g, '');
}

function toSafeHttpHref(rawUrl: string, suffix = ''): string {
  try {
    const { protocol } = new URL(rawUrl);
    return protocol === 'http:' || protocol === 'https:' ? `${rawUrl}${suffix}` : '#';
  } catch {
    return '#';
  }
}

function toErrorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  try {
    return JSON.stringify(error) ?? String(error);
  } catch {
    return 'Unknown email delivery error';
  }
}

function renderTextSection(title: string, lines: readonly string[]): string[] {
  return ['', DIVIDER, title, DIVIDER, ...lines];
}

function renderMimePart(boundary: string, contentType: string, body: string): string[] {
  return [`--${boundary}`, `Content-Type: ${contentType}; charset="utf-8"`, 'Content-Transfer-Encoding: base64', '', toBase64MimeBody(body)];
}

export function buildWelcomeHandoverEmail(input: WelcomeHandoverInput): { from: string; to: string; subject: string; raw: string } {
  const safeFromDomain = sanitizeAddrToken(input.fromDomain).toLowerCase();
  const from = `noreply@${safeFromDomain}`;
  const to = sanitizeAddrToken(input.to);
  const consoleUrl = sanitizeHeaderValue(input.consoleUrl, 'strip');
  const adminEmail = sanitizeHeaderValue(input.adminEmail, 'strip');
  const cleanedMailDomain = input.mailDomain ? sanitizeHeaderValue(input.mailDomain, 'strip') : '';
  const mailDomain = cleanedMailDomain || safeFromDomain;
  const subject = `Clavis Deployed — Admin Credentials & Quick Start (${mailDomain})`;
  const boundary = `clavis-handover-${crypto.randomUUID().replace(/-/g, '')}`;
  const messageId = `<welcome-${crypto.randomUUID()}@${safeFromDomain}>`;
  const dateHeader = new Date().toUTCString();

  const vaultNoteText = input.vaultInitialized
    ? 'Your zero-knowledge Vault is already initialized. To rotate your admin password, go to Settings -> Change Admin Password.'
    : 'Security note: Your zero-knowledge Vault passphrase is never transmitted by email. After signing in, create your independent Vault master passphrase locally in the browser, and rotate this initial login password in Settings -> Change Admin Password.';

  const textBody = [
    `Clavis v${CLAVIS_VERSION} is live on your Cloudflare account.`,
    ...renderTextSection('Admin Credentials', [
      `Console URL:      ${consoleUrl}`,
      `Admin Email:      ${adminEmail}`,
      `Initial Password: ${input.initialPassword}`,
      `Mail Domain:      ${mailDomain}`,
    ]),
    '',
    vaultNoteText,
    ...renderTextSection('What Clavis Gives You', TEXT_FEATURES.map((item) => `- ${item}`)),
    ...renderTextSection('Quick Start (3 Steps)', [
      `1. Open ${consoleUrl}/login and sign in with the admin email and initial password above.`,
      input.vaultInitialized
        ? '2. Open Settings to rotate your admin login password and optionally register a Passkey.'
        : '2. Follow the prompt to create your local zero-knowledge Vault passphrase, then rotate your admin login password in Settings and optionally register a Passkey.',
      '3. Pair the Chrome / Firefox extension from the Extensions page, or configure Bitwarden sync and OIDC apps in Settings.',
    ]),
    '',
    '— Clavis Self-Hosted Identity Layer (Zero-cost Cloudflare Email Routing)',
  ].join('\n');

  const safeConsoleText = escapeHtml(consoleUrl);
  const safeConsoleHref = escapeHtml(toSafeHttpHref(consoleUrl));
  const safeLoginHref = escapeHtml(toSafeHttpHref(consoleUrl, '/login'));

  const credRows: readonly (readonly [string, string, string?])[] = [
    ['Console URL', `<a href="${safeConsoleHref}" style="color:#7dd3fc;text-decoration:none;font-family:${MONO};">${safeConsoleText}</a>`],
    ['Admin Email', escapeHtml(adminEmail), `color:#f8fafc;font-family:${MONO};`],
    ['Initial Password', `<code style="background:#1c2433;border:1px solid #334155;border-radius:6px;padding:3px 8px;color:#fde68a;font-family:${MONO};font-size:13px;">${escapeHtml(input.initialPassword)}</code>`],
    ['Mail Domain', escapeHtml(mailDomain), `color:#cbd5e1;font-family:${MONO};`],
  ];

  const credRowsHtml = credRows
    .map(([label, value, style], i) => `<tr><td style="padding:5px 0;color:#8e9bb0;${i === 0 ? 'width:130px;' : ''}">${label}</td><td style="padding:5px 0;${style ?? ''}">${value}</td></tr>`)
    .join('');

  const featuresHtml = HTML_FEATURES
    .map(([title, detail]) => `<li style="margin-bottom:6px;"><strong>${title}</strong> ${detail}</li>`)
    .join('');

  const stepsHtml = [
    `Open <a href="${safeLoginHref}" style="color:#7dd3fc;">${safeConsoleText}/login</a> and sign in with the email and initial password above.`,
    input.vaultInitialized
      ? 'Go to Settings to rotate your admin login password and optionally register a Passkey.'
      : 'Create your local zero-knowledge Vault passphrase when prompted, then rotate your admin login password in Settings.',
    'Pair the Chrome / Firefox MV3 extension from Extensions, or configure Bitwarden sync and OIDC clients in Settings.',
  ]
    .map((step, i, arr) => `<li${i < arr.length - 1 ? ' style="margin-bottom:6px;"' : ''}>${step}</li>`)
    .join('');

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
      <table style="width:100%;border-collapse:collapse;font-size:13px;">${credRowsHtml}</table>
    </div>
    <div style="background:#241c0d;border:1px solid #6b4e16;border-radius:10px;padding:12px 14px;margin-bottom:20px;font-size:12.5px;color:#f5d08a;">${escapeHtml(vaultNoteText)}</div>
    <h2 style="margin:0 0 10px;font-size:15px;color:#f8fafc;">What Clavis Gives You</h2>
    <ul style="margin:0 0 20px;padding-left:18px;font-size:13px;color:#b8c4d9;">${featuresHtml}</ul>
    <h2 style="margin:0 0 10px;font-size:15px;color:#f8fafc;">Quick Start</h2>
    <ol style="margin:0 0 22px;padding-left:18px;font-size:13px;color:#b8c4d9;">${stepsHtml}</ol>
    <div style="border-top:1px solid #262f3f;padding-top:14px;font-size:11px;color:#64748b;">Sent automatically by your self-hosted Clavis Worker via zero-cost Cloudflare Email Routing. Save your credentials and delete this email once setup is complete.</div>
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
    ...renderMimePart(boundary, 'text/plain', textBody),
    ...renderMimePart(boundary, 'text/html', htmlBody),
    `--${boundary}--`,
    '',
  ].join('\r\n');

  return { from, to, subject, raw };
}

export async function sendWelcomeHandoverEmail(
  env: Pick<Env, 'SEND_EMAIL'>,
  input: WelcomeHandoverInput,
): Promise<WelcomeEmailResult> {
  const built = buildWelcomeHandoverEmail(input);
  const base = { attempted: true, to: built.to, from: built.from };
  if (!env.SEND_EMAIL) {
    return { ...base, sent: false, error: 'SEND_EMAIL Cloudflare Worker binding is not configured' };
  }
  try {
    await env.SEND_EMAIL.send(new EmailMessage(built.from, built.to, built.raw));
    return { ...base, sent: true };
  } catch (error) {
    return { ...base, sent: false, error: toErrorMessage(error) };
  }
}
