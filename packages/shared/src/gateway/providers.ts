import { fingerprintSecret } from './scrub';
import type { AuthInjectionMode, ServiceCredentialDTO } from './types';

/**
 * Single authoritative catalog of known AI / infrastructure API providers,
 * uniting the web console's quick-add presets and the extension's deterministic
 * API key detector so auth injection modes can never drift between them.
 */

export interface GatewayServicePreset {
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

export const GATEWAY_SERVICE_PRESETS: readonly GatewayServicePreset[] = [
  {
    name: 'OpenAI',
    group: 'llm',
    domains: ['api.openai.com'],
    methods: ['GET', 'POST'],
    envVar: 'OPENAI_API_KEY',
    headerMode: 'bearer',
    probeUrl: 'https://api.openai.com/v1/models',
    featured: true,
    keyPattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,}\b/g,
    confidence: 98,
  },
  {
    name: 'Anthropic',
    group: 'llm',
    domains: ['api.anthropic.com'],
    methods: ['GET', 'POST'],
    envVar: 'ANTHROPIC_API_KEY',
    headerMode: 'header',
    headerName: 'x-api-key',
    probeUrl: 'https://api.anthropic.com/v1/models',
    featured: true,
    keyPattern: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{24,}\b/g,
    confidence: 98,
  },
  {
    name: 'GitHub',
    group: 'code',
    domains: ['api.github.com'],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    envVar: 'GITHUB_TOKEN',
    headerMode: 'bearer',
    probeUrl: 'https://api.github.com/user',
    featured: true,
    keyPattern: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{36,})\b/g,
    confidence: 97,
  },
  {
    name: 'Cloudflare',
    group: 'infra',
    domains: ['api.cloudflare.com'],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    envVar: 'CLOUDFLARE_API_TOKEN',
    headerMode: 'bearer',
    probeUrl: 'https://api.cloudflare.com/client/v4/user/tokens/verify',
    featured: true,
    keyPattern: /\bcf_(?:pat|api)_[A-Za-z0-9_-]{24,}\b/g,
    confidence: 95,
  },
  {
    name: 'Tailscale',
    group: 'infra',
    domains: ['api.tailscale.com'],
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    envVar: 'TAILSCALE_API_KEY',
    headerMode: 'bearer',
    probeUrl: 'https://api.tailscale.com/api/v2/tailnet/-/devices',
    featured: true,
    keyPattern: /\btskey-(?:api|auth|client)-[A-Za-z0-9_-]{20,}\b/g,
    confidence: 96,
  },
  {
    name: 'Linear',
    group: 'work',
    domains: ['api.linear.app'],
    methods: ['POST'],
    envVar: 'LINEAR_API_KEY',
    // Linear personal API keys (`lin_api_*`) authenticate via bare `Authorization: <key>` (no Bearer prefix).
    headerMode: 'header',
    headerName: 'Authorization',
    probeUrl: 'https://api.linear.app/graphql',
    featured: true,
    keyPattern: /\blin_api_[A-Za-z0-9]{24,}\b/g,
    confidence: 95,
  },
  {
    name: 'Stripe',
    group: 'payments',
    domains: ['api.stripe.com'],
    methods: ['GET', 'POST', 'DELETE'],
    envVar: 'STRIPE_SECRET_KEY',
    headerMode: 'bearer',
    probeUrl: 'https://api.stripe.com/v1/account',
    keyPattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/g,
    confidence: 97,
  },
  {
    name: 'Slack',
    group: 'work',
    domains: ['slack.com'],
    methods: ['GET', 'POST'],
    envVar: 'SLACK_BOT_TOKEN',
    headerMode: 'bearer',
    probeUrl: 'https://slack.com/api/auth.test',
    keyPattern: /\bxox[baprs]-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{16,}\b/g,
    confidence: 95,
  },
  {
    name: 'Resend',
    group: 'mail',
    domains: ['api.resend.com'],
    methods: ['GET', 'POST'],
    envVar: 'RESEND_API_KEY',
    headerMode: 'bearer',
    probeUrl: 'https://api.resend.com/domains',
    keyPattern: /\bre_[A-Za-z0-9_]{24,}\b/g,
    confidence: 92,
  },
];

export function detectApiKeyCandidates(text: string): DetectedApiKey[] {
  if (!text || text.length < 16) return [];
  const seen = new Set<string>();
  const results: DetectedApiKey[] = [];
  for (const preset of GATEWAY_SERVICE_PRESETS) {
    if (!preset.keyPattern) continue;
    preset.keyPattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = preset.keyPattern.exec(text)) !== null) {
      const token = match[0];
      if (seen.has(token)) continue;
      seen.add(token);
      results.push({
        provider: preset.name,
        token,
        fingerprint: fingerprintSecret(token),
        suggestedDomains: [...preset.domains],
        suggestedEnvVar: preset.envVar,
        suggestedHeaderMode: preset.headerMode,
        ...(preset.headerName ? { suggestedHeaderName: preset.headerName } : {}),
        confidence: preset.confidence ?? 95,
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
