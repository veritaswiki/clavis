import { getDomain } from 'tldts';
import { isIpAddress, isLocalhost } from './origin';

export type DomainRole = 'app' | 'mail';

export interface ParsedDomain {
  /** Canonical lowercase hostname without trailing dot, e.g. `clavis.example.com`. */
  hostname: string;
  /** Registrable eTLD+1 domain, e.g. `example.com`. */
  registrableDomain: string;
  /** Canonical HTTPS origin (`https://clavis.example.com`). */
  origin: string;
  /** True when hostname equals its registrable domain (apex). */
  isApex: boolean;
  role: DomainRole;
}

export type DomainValidationResult =
  | { ok: true; value: ParsedDomain }
  | { ok: false; error: string };

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RESERVED_SUFFIXES = [
  '.local',
  '.localhost',
  '.internal',
  '.lan',
  '.localdomain',
  '.home.arpa',
  '.arpa',
] as const;

export function isWorkersDevHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  return host === 'workers.dev' || host.endsWith('.workers.dev');
}

function isReservedInternalDomain(hostname: string): boolean {
  return RESERVED_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

/**
 * Strictly validate and canonicalize an RFC-compliant hostname for either:
 * - `app`: Clavis Worker custom domain (e.g. `clavis.example.com`)
 * - `mail`: Clavis Email Routing domain for `@domain` aliases (e.g. `example.com`)
 *
 * Rejects schemes, paths, queries, fragments, credentials, ports, wildcards,
 * IP literals, localhost, reserved internal TLDs, single-label hosts, and
 * bare public suffixes. For `app`, also rejects `workers.dev` subdomains.
 */
export function parseDomainForRole(input: string, role: DomainRole): DomainValidationResult {
  const example = role === 'app' ? 'clavis.example.com' : 'example.com';
  const trimmed = input.trim();
  if (!trimmed) {
    return { ok: false, error: `Enter a domain name, for example ${example}` };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: 'Domain name cannot contain whitespace' };
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    return {
      ok: false,
      error: `Enter a bare hostname without http:// or https:// (for example ${example})`,
    };
  }
  if (trimmed.includes('@')) {
    return { ok: false, error: 'Enter a domain name only, without an email local part or credentials' };
  }
  if (trimmed.includes('*')) {
    return { ok: false, error: 'Wildcard domains are not supported; enter an exact hostname' };
  }
  if (/[/?#]/.test(trimmed)) {
    return { ok: false, error: 'Enter a hostname only (no path, query string, or fragment)' };
  }
  if (trimmed.includes(':')) {
    return { ok: false, error: 'Enter a hostname only without a port or IPv6 literal' };
  }

  const normalized = trimmed.toLowerCase().replace(/\.$/, '');
  if (!normalized || normalized.startsWith('.') || normalized.endsWith('.') || normalized.includes('..')) {
    return { ok: false, error: `Enter a valid hostname, for example ${example}` };
  }
  if (normalized.length > 253) {
    return { ok: false, error: 'Domain name exceeds the 253-character DNS limit' };
  }
  if (isIpAddress(normalized)) {
    return { ok: false, error: 'IP addresses are not supported; enter a domain name' };
  }
  if (isLocalhost(normalized) || isReservedInternalDomain(normalized)) {
    return { ok: false, error: 'Local or internal hostnames cannot be bound as a public domain' };
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    return { ok: false, error: `Enter a full domain name, for example ${example}` };
  }
  for (const label of labels) {
    if (!label || label.length > 63 || !LABEL_RE.test(label)) {
      return {
        ok: false,
        error: 'Each domain label must use letters, digits, or internal hyphens (max 63 chars)',
      };
    }
  }
  const tld = labels[labels.length - 1] ?? '';
  if (/^\d+$/.test(tld)) {
    return { ok: false, error: 'Top-level domain cannot be purely numeric' };
  }

  if (role === 'app' && isWorkersDevHost(normalized)) {
    return {
      ok: false,
      error:
        'workers.dev is Cloudflare’s default Worker domain; enter your own domain (for example clavis.example.com)',
    };
  }

  const registrableDomain = getDomain(normalized, { allowPrivateDomains: true });
  if (!registrableDomain || !registrableDomain.includes('.')) {
    return { ok: false, error: 'Enter a registrable domain, not a bare public suffix' };
  }

  return {
    ok: true,
    value: {
      hostname: normalized,
      registrableDomain,
      origin: `https://${normalized}`,
      isApex: normalized === registrableDomain,
      role,
    },
  };
}

export function parseCustomDomain(input: string): DomainValidationResult {
  return parseDomainForRole(input, 'app');
}

export function parseMailDomain(input: string): DomainValidationResult {
  return parseDomainForRole(input, 'mail');
}

export function normalizeCustomDomain(input: string): string | null {
  const parsed = parseCustomDomain(input);
  return parsed.ok ? parsed.value.hostname : null;
}

export function normalizeMailDomain(input: string): string | null {
  const parsed = parseMailDomain(input);
  return parsed.ok ? parsed.value.hostname : null;
}

/** Suggest the parent registrable domain for mail aliases given an app hostname (e.g. clavis.example.com -> example.com). */
export function suggestMailDomainFromAppDomain(appDomain: string): string | null {
  const parsed = parseCustomDomain(appDomain);
  return parsed.ok ? parsed.value.registrableDomain : null;
}

export const CLOUDFLARE_R2_DASHBOARD_URL = 'https://dash.cloudflare.com/?to=/:account/r2/overview';
export const CLOUDFLARE_WORKERS_DASHBOARD_URL =
  'https://dash.cloudflare.com/?to=/:account/workers-and-pages';
export const CLOUDFLARE_EMAIL_ROUTING_DASHBOARD_URL =
  'https://dash.cloudflare.com/?to=/:account/:zone/email/routing/overview';

const CLOUDFLARE_CONNECT_TOKEN_PERMISSIONS = [
  { key: 'zone', type: 'read' },
  { key: 'dns', type: 'edit' },
  { key: 'workers_scripts', type: 'edit' },
  { key: 'workers_routes', type: 'edit' },
  { key: 'email_routing', type: 'edit' },
  { key: 'email_sending', type: 'edit' },
] as const;

/**
 * Build a Cloudflare Dashboard User API Token template URL pre-populated with
 * the minimal permissions required for Clavis one-click Custom Domain + Email Routing
 * + Email Sending onboarding.
 */
export function buildCloudflareTokenTemplateUrl(name = 'Clavis One-Time Setup'): string {
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(CLOUDFLARE_CONNECT_TOKEN_PERMISSIONS),
    accountId: '*',
    zoneId: 'all',
    name,
  });
  return `https://dash.cloudflare.com/profile/api-tokens?${params.toString()}`;
}

/**
 * Combine an optional subdomain prefix (empty or "@" for zone apex, or labels like "clavis" / "app.id")
 * with a Cloudflare zone name and validate the resulting app custom domain.
 */
export function composeSubdomainHostname(
  subdomainPrefix: string,
  zoneName: string,
): DomainValidationResult {
  const zoneRes = parseMailDomain(zoneName);
  if (!zoneRes.ok) {
    return { ok: false, error: `Invalid zone name: ${zoneRes.error}` };
  }
  const zone = zoneRes.value.hostname;
  const cleanedPrefix = subdomainPrefix.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!cleanedPrefix || cleanedPrefix === '@') {
    return parseCustomDomain(zone);
  }
  if (cleanedPrefix === zone || cleanedPrefix.endsWith(`.${zone}`)) {
    return parseCustomDomain(cleanedPrefix);
  }
  return parseCustomDomain(`${cleanedPrefix}.${zone}`);
}

/** Build the copy-ready turnkey deploy command for binding a custom domain (and optional mail domain). */
export function buildDeployCommand(options: {
  customDomain?: string | null;
  mailDomain?: string | null;
} = {}): string {
  const parts = ['pnpm run deploy'];
  const flags: string[] = [];
  const custom = options.customDomain ? normalizeCustomDomain(options.customDomain) : null;
  const mail = options.mailDomain ? normalizeMailDomain(options.mailDomain) : null;
  if (custom) flags.push(`--domain ${custom}`);
  if (mail) flags.push(`--mail-domain ${mail}`);
  if (flags.length > 0) {
    parts.push('--', ...flags);
  }
  return parts.join(' ');
}
