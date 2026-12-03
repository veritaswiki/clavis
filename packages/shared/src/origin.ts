import { getDomain, parse } from 'tldts';
import {
  isIpAddress,
  isLocalhost,
  normalizeOrigin,
  normalizeServiceOrigin,
  normalizeUserDomain,
  parseBasicOrigin,
  resolveSafeNextPath,
  siteLabel,
  suggestCustomDomainFromEmail,
  type BasicOriginParseResult,
  type ParsedBasicOrigin,
} from './host';
import type { AliasStatus, OriginMatch } from './types';

export {
  isIpAddress,
  isLocalhost,
  normalizeOrigin,
  normalizeServiceOrigin,
  normalizeUserDomain,
  parseBasicOrigin,
  resolveSafeNextPath,
  siteLabel,
  suggestCustomDomainFromEmail,
  type BasicOriginParseResult,
  type ParsedBasicOrigin,
};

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

/**
 * Parse and normalize a user-supplied site origin.
 *
 * Bare hostnames are upgraded to HTTPS. Paths, queries, fragments, credentials,
 * and plain HTTP (except localhost) are rejected.
 */
export function parseSiteOrigin(input: string): OriginParseResult {
  const basic = parseBasicOrigin(input);
  if (!basic.ok) return basic;

  const { origin, hostname, protocol, port, isIp: ip, isLocalhost: local } = basic.value;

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

  return {
    ok: true,
    value: {
      origin,
      hostname,
      protocol,
      port,
      registrableDomain,
      site: registrableDomain,
      label: siteLabel(registrableDomain),
      isIp: effectiveIp,
      isLocalhost: local,
    },
  };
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
