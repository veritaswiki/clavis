import { getDomain, parse } from 'tldts';
import type { AliasStatus, OriginMatch } from './types';

/**
 * Strict origin and eTLD+1 handling.
 *
 * The anti-phishing invariant is simple: an alias may only be filled silently
 * on the exact origin it was created for. A sibling subdomain of the same
 * registrable domain is a *confirmation* case, never an automatic fill. A
 * different registrable domain is always a block.
 */

export interface ParsedSiteOrigin {
  /** Normalized URL origin, including a non-default port. */
  origin: string;
  hostname: string;
  protocol: 'https:' | 'http:';
  /** Effective port (`443` / `80` when omitted). */
  port: string;
  /** eTLD+1 with private suffixes included, or the host for IP/localhost. */
  registrableDomain: string;
  site: string;
  label: string;
  isIp: boolean;
  isLocalhost: boolean;
}

export type OriginParseResult =
  | { ok: true; value: ParsedSiteOrigin }
  | { ok: false; error: string };

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_BRACKETED = /^\[[0-9a-f:.]+\]$/i;
const HOSTNAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ASCII_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

/**
 * Validates a same-origin relative redirect target, rejecting protocol-relative
 * URLs (`//...`), backslash prefixes (`/\...`), and ASCII control characters.
 */
export function resolveSafeNextPath(raw: string | null | undefined): string {
  if (
    !raw ||
    !raw.startsWith('/') ||
    raw.startsWith('//') ||
    raw.startsWith('/\\') ||
    ASCII_CONTROL_CHAR_RE.test(raw)
  ) {
    return '/';
  }
  return raw;
}

export function isIpAddress(hostname: string): boolean {
  if (IPV6_BRACKETED.test(hostname)) return true;
  if (!IPV4.test(hostname)) return false;
  return hostname.split('.').every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

export function isLocalhost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '[::1]' ||
    host === '::1' ||
    (isIpAddress(host) && host.startsWith('127.'))
  );
}

export function siteLabel(registrableDomain: string): string {
  const first = registrableDomain.split('.')[0] ?? '';
  if (!first || first.startsWith('xn--')) return 'site';
  const cleaned = first.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16);
  return cleaned || 'site';
}

/**
 * Parse and normalize a user-supplied site origin.
 *
 * Bare hostnames are upgraded to HTTPS. Paths, queries, fragments, credentials,
 * and plain HTTP (except localhost) are rejected.
 */
export function parseSiteOrigin(input: string): OriginParseResult {
  const trimmed = input.trim();
  if (!trimmed) return { ok: false, error: 'Enter a site origin, for example https://github.com' };
  if (trimmed.length > 2048) return { ok: false, error: 'Origin is too long' };

  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return { ok: false, error: 'That does not look like a valid origin' };
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { ok: false, error: 'Only http(s) origins are supported' };
  }
  if (url.username || url.password) {
    return { ok: false, error: 'Origins cannot contain credentials' };
  }
  if (url.pathname !== '/' || url.search || url.hash) {
    return { ok: false, error: 'Enter an origin only (no path, query, or fragment)' };
  }

  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) return { ok: false, error: 'Origin is missing a hostname' };
  if (!isIpAddress(hostname) && !HOSTNAME.test(hostname)) {
    return { ok: false, error: 'Hostname contains invalid characters' };
  }

  const local = isLocalhost(hostname);
  const ip = isIpAddress(hostname);
  if (url.protocol === 'http:' && !local) {
    return { ok: false, error: 'HTTPS is required (HTTP is only allowed for localhost)' };
  }

  let registrableDomain: string;
  if (local) {
    registrableDomain = hostname;
  } else if (ip) {
    registrableDomain = hostname;
  } else {
    const domain = getDomain(hostname, { allowPrivateDomains: true });
    if (!domain) {
      return { ok: false, error: 'Enter a registrable domain, not a public suffix' };
    }
    // tldts returns the input for single-label hosts; reject those.
    if (!domain.includes('.')) {
      return { ok: false, error: 'Enter a registrable domain, not a single label' };
    }
    registrableDomain = domain;
  }

  const parsed = parse(hostname, { allowPrivateDomains: true });
  const effectiveIp = ip || parsed.isIp === true;
  const origin = `${url.protocol}//${hostname}${url.port ? `:${url.port}` : ''}`;

  return {
    ok: true,
    value: {
      origin,
      hostname,
      protocol: url.protocol,
      port: url.port || (url.protocol === 'https:' ? '443' : '80'),
      registrableDomain,
      site: registrableDomain,
      label: siteLabel(registrableDomain),
      isIp: effectiveIp,
      isLocalhost: local,
    },
  };
}

export function normalizeOrigin(input: string): string | null {
  const parsed = parseSiteOrigin(input);
  return parsed.ok ? parsed.value.origin : null;
}

/**
 * Canonical strict origin normalizer for a Clavis Worker / API base URL
 * (used by CLI, Extension API client, Popup, and Options).
 *
 * Upgrades bare hostnames to HTTPS, rejects embedded credentials and
 * non-localhost HTTP, and strips any pasted path/query/fragment to return
 * a normalized origin (`https://clavis.example.com` or `http://localhost:8787`).
 */
export function normalizeServiceOrigin(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Enter your Clavis Worker URL, for example https://clavis.example.com');
  }
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new Error(`Invalid Clavis Worker URL: ${raw}`);
  }
  if (url.username || url.password) {
    throw new Error('Clavis Worker URL cannot contain embedded credentials');
  }
  if (url.protocol === 'http:' && !isLocalhost(url.hostname)) {
    throw new Error(
      `Refusing insecure http:// for remote host "${url.hostname}"; use https:// instead`,
    );
  }
  const parsed = parseSiteOrigin(url.origin);
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }
  return parsed.value.origin;
}

function prettifySiteLabel(registrableDomain: string): string {
  const stem = registrableDomain.split('.')[0] ?? registrableDomain;
  if (!stem) return registrableDomain;
  return stem.charAt(0).toUpperCase() + stem.slice(1);
}

/**
 * Normalizes any user-pasted URL or bare hostname into a clean Clavis site origin.
 * Example: "github.com/login?next=%2F" -> { origin: "https://github.com", site: "github.com", suggestedLabel: "Github", cleaned: true }
 */
export function normalizeUserOrigin(raw: string): {
  origin: string;
  site: string;
  suggestedLabel: string;
  cleaned: boolean;
} | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const direct = parseSiteOrigin(trimmed);
  if (direct.ok) {
    const cleaned = direct.value.origin !== trimmed;
    return {
      origin: direct.value.origin,
      site: direct.value.site,
      suggestedLabel: prettifySiteLabel(direct.value.registrableDomain),
      cleaned,
    };
  }

  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const url = new URL(withScheme);
    if (url.username || url.password) return null;
    const candidate = `${url.protocol}//${url.host}`;
    const parsed = parseSiteOrigin(candidate);
    if (parsed.ok) {
      return {
        origin: parsed.value.origin,
        site: parsed.value.site,
        suggestedLabel: prettifySiteLabel(parsed.value.registrableDomain),
        cleaned: true,
      };
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Cleans a pasted URL, email address, or trailing slash into a bare email domain.
 * Example: "https://mail.example.com/inbox" -> "mail.example.com"
 */
export function normalizeUserDomain(raw: string): string {
  let value = raw.trim().toLowerCase();
  if (!value) return '';
  if (value.includes('@')) {
    value = value.split('@').pop() ?? value;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
    try {
      value = new URL(value).hostname;
    } catch {
      // fall through
    }
  } else if (value.includes('/')) {
    value = value.split('/')[0] ?? value;
  }
  return value.replace(/\.$/, '').trim();
}

const FREEMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'yahoo.com',
  'proton.me',
  'protonmail.com',
  'fastmail.com',
  'aol.com',
  'qq.com',
  '163.com',
]);

export function suggestCustomDomainFromEmail(email: string | null | undefined): string | null {
  if (!email || !email.includes('@')) return null;
  const domain = email.split('@')[1]?.trim().toLowerCase();
  if (!domain || !domain.includes('.') || FREEMAIL_DOMAINS.has(domain)) return null;
  return domain;
}

/**
 * Compare two origins.
 *
 * `exact`      — identical normalized origin (safe to autofill).
 * `registrable`— same scheme/port/eTLD+1 but a different host (confirm first).
 * `none`       — anything else, including IP/localhost mismatches.
 */
export function compareOrigins(a: string, b: string): OriginMatch {
  const left = parseSiteOrigin(a);
  const right = parseSiteOrigin(b);
  if (!left.ok || !right.ok) return 'none';
  if (left.value.origin === right.value.origin) return 'exact';
  if (left.value.isIp || right.value.isIp || left.value.isLocalhost || right.value.isLocalhost) {
    return 'none';
  }
  if (
    left.value.protocol === right.value.protocol &&
    left.value.port === right.value.port &&
    left.value.registrableDomain === right.value.registrableDomain
  ) {
    return 'registrable';
  }
  return 'none';
}

/**
 * Classify the From domain against the identity's registrable domain.
 * Subdomains are aligned; a different registrable domain is a mismatch.
 */
export function senderAlignment(senderDomain: string, identitySite: string): 'aligned' | 'subdomain' | 'mismatch' | 'unknown' {
  const sender = senderDomain.trim().toLowerCase().replace(/\.$/, '');
  const site = identitySite.trim().toLowerCase().replace(/\.$/, '');
  if (!sender || !site) return 'unknown';
  if (sender === site) return 'aligned';

  const senderIsIp = isIpAddress(sender);
  const siteIsIp = isIpAddress(site) || isLocalhost(site);
  if (senderIsIp || siteIsIp) return 'mismatch';

  if (sender.endsWith(`.${site}`)) return 'subdomain';
  const senderRegistrable = getDomain(sender, { allowPrivateDomains: true });
  const siteRegistrable = getDomain(site, { allowPrivateDomains: true });
  if (senderRegistrable && siteRegistrable && senderRegistrable === siteRegistrable) {
    return 'aligned';
  }
  return 'mismatch';
}

export type AutofillAction = 'fill' | 'confirm' | 'create' | 'block';

export interface AutofillDecision {
  action: AutofillAction;
  reason: string;
}

export interface AutofillInput {
  match: OriginMatch;
  identity: { origin: string; status: AliasStatus } | null;
  pageOrigin: string;
}

/**
 * The final client-side gate before touching a page's form fields.
 *
 * This deliberately re-checks the server's match and origin locally so a
 * compromised or buggy backend response cannot cause a cross-origin fill.
 */
export function decideAutofill(input: AutofillInput): AutofillDecision {
  const page = parseSiteOrigin(input.pageOrigin);
  if (!page.ok) return { action: 'block', reason: 'This page origin is not valid.' };
  if (page.value.protocol === 'http:' && !page.value.isLocalhost) {
    return { action: 'block', reason: 'Clavis refuses to fill credentials on an insecure page.' };
  }

  if (!input.identity) {
    if (input.match !== 'none') return { action: 'block', reason: 'The identity response was inconsistent.' };
    return { action: 'create', reason: 'No alias exists for this site yet.' };
  }

  if (input.match === 'exact') {
    if (input.identity.origin !== page.value.origin) {
      return { action: 'block', reason: 'Origin mismatch: the alias belongs to a different site.' };
    }
    if (input.identity.status === 'active') {
      return { action: 'fill', reason: 'Exact origin match.' };
    }
    return {
      action: 'block',
      reason: input.identity.status === 'paused' ? 'This alias is paused.' : 'This alias has been revoked.',
    };
  }

  if (input.match === 'registrable') {
    if (input.identity.status !== 'active') {
      return { action: 'block', reason: 'This alias is not active.' };
    }
    if (compareOrigins(page.value.origin, input.identity.origin) !== 'registrable') {
      return { action: 'block', reason: 'The alias is not bound to this registrable domain.' };
    }
    return {
      action: 'confirm',
      reason: `This alias belongs to ${input.identity.origin}, a sibling subdomain. Confirm before using it.`,
    };
  }

  return { action: 'block', reason: 'The alias is bound to a different domain.' };
}
