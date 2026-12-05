import { fingerprintSecret } from './scrub';
import type { AuthInjectionMode, ServiceCredentialDTO } from './types';

/**
 * Single authoritative catalog of known AI / infrastructure API providers,
 * uniting the web console's quick-add presets and the extension's deterministic
 * API key detector so auth injection modes can never drift between them.
 */

export interface GatewayServicePreset {
  slug?: string;
  name: string;
  group: string;
  domains: readonly string[];
  methods: readonly string[];
  envVar: string;
  headerMode: AuthInjectionMode;
  headerName?: string;
  probeUrl: string;
  /** Whether to surface in the Console quick-preset row. */
  featured?: boolean;
  /** Optional deterministic key regex for extension one-click capture. */
  keyPattern?: RegExp;
  confidence?: number;
}

export interface DetectedApiKey {
  provider: string;
  token: string;
  fingerprint: string;
  suggestedDomains: string[];
  suggestedEnvVar: string;
  suggestedHeaderMode: AuthInjectionMode;
  suggestedHeaderName?: string;
  confidence: number;
}

/**
 * Explicit HTTPS developer-portal origin allowlist for automatic API key capture (B3).
 * Automatic DOM/copy key capture only activates on these known key-issuing consoles.
 */
export const DEVELOPER_PORTAL_KEY_CAPTURE_HOSTS: readonly string[] = [
  'platform.openai.com',
  'console.anthropic.com',
  'github.com',
  'dashboard.stripe.com',
  'dash.cloudflare.com',
  'login.tailscale.com',
  'resend.com',
  'linear.app',
  'api.slack.com',
  'aistudio.google.com',
  'console.cloud.google.com',
  'vercel.com',
  'supabase.com',
];

export function isAllowedKeyCaptureOrigin(rawUrl: string | undefined | null): boolean {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    return DEVELOPER_PORTAL_KEY_CAPTURE_HOSTS.includes(host);
  } catch {
    return false;
  }
}

type KeyCaptureTuple = readonly [
  name: string,
  domains: readonly string[],
  envVar: string,
  headerMode: AuthInjectionMode,
  keyPattern: RegExp,
  confidence: number,
  headerName?: string,
];

const KEY_CAPTURE_SPECS: readonly KeyCaptureTuple[] = [
  ['OpenAI', ['api.openai.com'], 'OPENAI_API_KEY', 'bearer', /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,}\b/g, 98],
  ['Anthropic', ['api.anthropic.com'], 'ANTHROPIC_API_KEY', 'header', /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{24,}\b/g, 98, 'x-api-key'],
  ['Google Gemini', ['generativelanguage.googleapis.com'], 'GEMINI_API_KEY', 'header', /\bAIza[0-9A-Za-z_-]{35}\b/g, 97, 'x-goog-api-key'],
  ['GitHub', ['api.github.com'], 'GITHUB_TOKEN', 'bearer', /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{36,})\b/g, 97],
  ['Cloudflare', ['api.cloudflare.com'], 'CLOUDFLARE_API_TOKEN', 'bearer', /\bcf_(?:pat|api)_[A-Za-z0-9_-]{24,}\b/g, 95],
  ['Tailscale', ['api.tailscale.com'], 'TAILSCALE_API_KEY', 'bearer', /\btskey-(?:api|auth|client)-[A-Za-z0-9_-]{20,}\b/g, 96],
  // Linear personal API keys (`lin_api_*`) authenticate via bare `Authorization: <key>` (no Bearer prefix).
  ['Linear', ['api.linear.app'], 'LINEAR_API_KEY', 'header', /\blin_api_[A-Za-z0-9]{24,}\b/g, 95, 'Authorization'],
  ['Stripe', ['api.stripe.com'], 'STRIPE_SECRET_KEY', 'bearer', /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/g, 97],
  ['Slack', ['slack.com'], 'SLACK_BOT_TOKEN', 'bearer', /\bxox[baprs]-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{16,}\b/g, 95],
  ['Resend', ['api.resend.com'], 'RESEND_API_KEY', 'bearer', /\bre_[A-Za-z0-9_]{24,}\b/g, 92],
];

const GATEWAY_CONSOLE_META: readonly Pick<
  GatewayServicePreset,
  'slug' | 'group' | 'methods' | 'probeUrl' | 'featured'
>[] = [
  { slug: 'openai', group: 'llm', methods: ['GET', 'POST'], probeUrl: 'https://api.openai.com/v1/models', featured: true },
  { slug: 'anthropic', group: 'llm', methods: ['GET', 'POST'], probeUrl: 'https://api.anthropic.com/v1/models', featured: true },
  { slug: 'google-gemini', group: 'llm', methods: ['GET', 'POST'], probeUrl: 'https://generativelanguage.googleapis.com/v1beta/models', featured: true },
  { slug: 'github', group: 'code', methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], probeUrl: 'https://api.github.com/user', featured: true },
  { slug: 'cloudflare', group: 'infra', methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], probeUrl: 'https://api.cloudflare.com/client/v4/user/tokens/verify', featured: true },
  { slug: 'tailscale', group: 'infra', methods: ['GET', 'POST', 'PUT', 'DELETE'], probeUrl: 'https://api.tailscale.com/api/v2/tailnet/-/devices', featured: true },
  { slug: 'linear', group: 'work', methods: ['POST'], probeUrl: 'https://api.linear.app/graphql', featured: true },
  { slug: 'stripe', group: 'payments', methods: ['GET', 'POST', 'DELETE'], probeUrl: 'https://api.stripe.com/v1/account' },
  { slug: 'slack', group: 'work', methods: ['GET', 'POST'], probeUrl: 'https://slack.com/api/auth.test' },
  { slug: 'resend', group: 'mail', methods: ['GET', 'POST'], probeUrl: 'https://api.resend.com/domains' },
];

export const GATEWAY_SERVICE_PRESETS: readonly GatewayServicePreset[] = /*#__PURE__*/ KEY_CAPTURE_SPECS.map(
  ([name, domains, envVar, headerMode, keyPattern, confidence, headerName], idx) => ({
    name,
    ...GATEWAY_CONSOLE_META[idx]!,
    domains,
    envVar,
    headerMode,
    ...(headerName ? { headerName } : {}),
    keyPattern,
    confidence,
  }),
);

export function detectApiKeyCandidates(text: string): DetectedApiKey[] {
  if (!text || text.length < 16) return [];
  const seen = new Set<string>();
  const results: DetectedApiKey[] = [];
  for (const [name, domains, envVar, headerMode, keyPattern, confidence, headerName] of KEY_CAPTURE_SPECS) {
    keyPattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = keyPattern.exec(text)) !== null) {
      const token = match[0];
      if (seen.has(token)) continue;
      seen.add(token);
      results.push({
        provider: name,
        token,
        fingerprint: fingerprintSecret(token),
        suggestedDomains: [...domains],
        suggestedEnvVar: envVar,
        suggestedHeaderMode: headerMode,
        ...(headerName ? { suggestedHeaderName: headerName } : {}),
        confidence,
      });
    }
  }
  return results;
}

export type OutboundMailProviderName = 'Resend' | 'Postmark' | 'SendGrid';

export interface OutboundMailProviderSpec {
  name: OutboundMailProviderName;
  host: string;
  url: string;
}

export const OUTBOUND_MAIL_PROVIDERS: readonly OutboundMailProviderSpec[] = [
  { name: 'Resend', host: 'api.resend.com', url: 'https://api.resend.com/emails' },
  { name: 'Postmark', host: 'api.postmarkapp.com', url: 'https://api.postmarkapp.com/email' },
  { name: 'SendGrid', host: 'api.sendgrid.com', url: 'https://api.sendgrid.com/v3/mail/send' },
] as const;

/**
 * Detect whether an active Gateway service credential targets a supported BYO
 * outbound mail provider (Resend, Postmark, or SendGrid), including wildcard
 * allowed domains such as `*.resend.com`.
 */
export function detectOutboundMailProvider(
  cred: Pick<ServiceCredentialDTO, 'service' | 'allowedDomains' | 'status'>,
): OutboundMailProviderSpec | null {
  if (cred.status !== 'active') return null;
  const serviceLower = cred.service.toLowerCase();
  const domains = cred.allowedDomains.map((d) => d.trim().toLowerCase().replace(/\.$/, ''));
  for (const provider of OUTBOUND_MAIL_PROVIDERS) {
    const host = provider.host;
    if (
      domains.includes(host) ||
      domains.some(
        (d) =>
          d.startsWith('*.') &&
          d.length > 2 &&
          host.endsWith(d.slice(1)) &&
          host.length > d.length - 1,
      ) ||
      serviceLower.includes(provider.name.toLowerCase())
    ) {
      return provider;
    }
  }
  return null;
}

/** True when a Gateway service credential can be used to send outbound mail drafts. */
export function isOutboundMailCredential(
  cred: Pick<ServiceCredentialDTO, 'service' | 'allowedDomains' | 'status'>,
): boolean {
  return detectOutboundMailProvider(cred) !== null;
}
