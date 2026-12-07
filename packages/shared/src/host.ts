/**
 * Zero-dependency host, IP, and basic origin utilities (no `tldts` PSL trie).
 *
 * Callers that only need URL/origin normalization, IP/localhost/SSRF checks, or
 * safe redirect validation should import from `@clavis/shared/host` (or rely on
 * tree-shaking via `"sideEffects": false`) so bundlers never pull in `tldts`.
 */

export interface ParsedBasicOrigin {
  /** Normalized URL origin, including a non-default port. */
  origin: string;
  hostname: string;
  protocol: 'https:' | 'http:';
  /** Effective port (`443` / `80` when omitted). */
  port: string;
  isIp: boolean;
  isLocalhost: boolean;
}

export type BasicOriginParseResult =
  | { ok: true; value: ParsedBasicOrigin }
  | { ok: false; error: string };

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const CANONICAL_IPV4 = /^(?:(?:0|[1-9]\d{0,2})\.){3}(?:0|[1-9]\d{0,2})$/;
const NUMERIC_IPV4_PART = /^(?:0x[0-9a-f]+|\d+)$/i;
const IPV6_ZONE_RE = /^[a-z0-9._~%-]+$/i;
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
  const trimmed = hostname.trim();
  if (!trimmed) return false;
  const hasOpen = trimmed.startsWith('[');
  const hasClose = trimmed.endsWith(']');
  if (hasOpen !== hasClose) return false;
  if (hasOpen) {
    const inner = trimmed.slice(1, -1);
    return inner.includes(':') && parseIpv6Hextets(inner) !== null;
  }
  if (trimmed.includes(':')) {
    return parseIpv6Hextets(trimmed) !== null;
  }
  if (!IPV4.test(trimmed)) return false;
  return trimmed.split('.').every((part) => {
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

export function isWorkersDevHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  return host === 'workers.dev' || host.endsWith('.workers.dev');
}

function isPrivateIpv4Octets(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Hextets(raw: string): number[] | null {
  const percentIdx = raw.indexOf('%');
  let addr = raw;
  if (percentIdx !== -1) {
    const zone = raw.slice(percentIdx + 1);
    if (!zone || !IPV6_ZONE_RE.test(zone)) return null;
    addr = raw.slice(0, percentIdx);
  }
  const lower = addr.toLowerCase();
  const doubleColonParts = lower.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(tok)) return null;
        const octets = tok.split('.').map(Number);
        if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(doubleColonParts[0], doubleColonParts.length === 1);
  if (!left) return null;
  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(doubleColonParts[1], true);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateOrReservedHost(hostname: string): boolean {
  const trimmed = hostname.trim().toLowerCase();
  if (!trimmed) return true;
  if (trimmed.includes('..') && !trimmed.includes(':')) return true;
  const host = trimmed.replace(/\.+$/, '');
  if (!host) return true;
  if (isLocalhost(host)) return true;
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host.endsWith('.metadata.goog') ||
    host === 'metadata' ||
    host.endsWith('.internal') ||
    host === 'local' ||
    host.endsWith('.local')
  ) {
    return true;
  }
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (unbracketed.includes(':')) {
    const h = parseIpv6Hextets(unbracketed);
    if (!h) return true;
    const allZero = h.every((v) => v === 0);
    const isLoopback = h.slice(0, 7).every((v) => v === 0) && h[7] === 1;
    if (allZero || isLoopback) return true;
    if ((h[0] & 0xffc0) === 0xfe80) return true;
    if ((h[0] & 0xffc0) === 0xfec0) return true;
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    if ((h[0] & 0xff00) === 0xff00) return true;
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
    if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0db8)) return true;
    if (h[0] === 0x2002) return true;
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return true;
    }
    const isV4Translated =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0;
    if (isV4Translated) return true;
    const isV4Mapped = h.slice(0, 5).every((v) => v === 0) && h[5] === 0xffff;
    const isV4Compat = h.slice(0, 6).every((v) => v === 0);
    if (isV4Mapped || isV4Compat) {
      const octets = [h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff];
      return isPrivateIpv4Octets(octets);
    }
    return false;
  }
  if (CANONICAL_IPV4.test(unbracketed)) {
    return isPrivateIpv4Octets(unbracketed.split('.').map(Number));
  }
  const parts = unbracketed.split('.');
  if (parts.length >= 1 && parts.length <= 4 && parts.every((part) => NUMERIC_IPV4_PART.test(part))) {
    return true;
  }
  return false;
}

export function siteLabel(registrableDomain: string): string {
  const first = registrableDomain.split('.')[0] ?? '';
  if (!first || first.startsWith('xn--')) return 'site';
  const cleaned = first.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16);
  return cleaned || 'site';
}

/**
 * Compact zero-`tldts` parser for already-canonical `http(s)` origins (such as
 * `window.location.origin` or server-stored `identity.origin`). Returns `null`
 * instead of verbose UI error copy so size-sensitive bundles stay lean.
 */
export function parseCanonicalOrigin(input: string): ParsedBasicOrigin | null {
  const trimmed = input.trim();
  if (!trimmed || trimmed.length > 2048 || ASCII_CONTROL_CHAR_RE.test(trimmed)) return null;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) return null;
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) return null;
  const ip = isIpAddress(hostname);
  if (!ip && !HOSTNAME.test(hostname)) return null;
  const local = isLocalhost(hostname);
  if (url.protocol === 'http:' && !local) return null;
  if (!local && !ip && !hostname.includes('.')) return null;
  return {
    origin: `${url.protocol}//${hostname}${url.port ? `:${url.port}` : ''}`,
    hostname,
    protocol: url.protocol,
    port: url.port || (url.protocol === 'https:' ? '443' : '80'),
    isIp: ip,
    isLocalhost: local,
  };
}

/**
 * Pure zero-`tldts` origin parser and validator.
 *
 * Bare hostnames are upgraded to HTTPS. Paths, queries, fragments, credentials,
 * control characters, single-label remote hosts, and plain HTTP (except localhost)
 * are rejected. Does not perform Public Suffix List (eTLD+1) classification; use
 * `parseSiteOrigin` from `@clavis/shared/origin` when registrable domain matching is needed.
 */
export function parseBasicOrigin(input: string): BasicOriginParseResult {
  const trimmed = input.trim();
  if (!trimmed) return { ok: false, error: 'Enter a site origin, for example https://github.com' };
  if (trimmed.length > 2048) return { ok: false, error: 'Origin is too long' };
  if (ASCII_CONTROL_CHAR_RE.test(trimmed)) {
    return { ok: false, error: 'That does not look like a valid origin' };
  }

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
  const ip = isIpAddress(hostname);
  if (!ip && !HOSTNAME.test(hostname)) {
    return { ok: false, error: 'Hostname contains invalid characters' };
  }

  const local = isLocalhost(hostname);
  if (url.protocol === 'http:' && !local) {
    return { ok: false, error: 'HTTPS is required (HTTP is only allowed for localhost)' };
  }
  if (!local && !ip && !hostname.includes('.')) {
    return { ok: false, error: 'Enter a registrable domain, not a single label' };
  }

  const origin = `${url.protocol}//${hostname}${url.port ? `:${url.port}` : ''}`;
  return {
    ok: true,
    value: {
      origin,
      hostname,
      protocol: url.protocol,
      port: url.port || (url.protocol === 'https:' ? '443' : '80'),
      isIp: ip,
      isLocalhost: local,
    },
  };
}

export function normalizeOrigin(input: string): string | null {
  const parsed = parseBasicOrigin(input);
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
  if (trimmed.length > 2048 || ASCII_CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(`Invalid Clavis Worker URL: ${raw}`);
  }
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new Error(`Invalid Clavis Worker URL: ${raw}`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('Only http(s) origins are supported');
  }
  if (url.username || url.password) {
    throw new Error('Clavis Worker URL cannot contain embedded credentials');
  }
  if (url.protocol === 'http:' && !isLocalhost(url.hostname)) {
    throw new Error(
      `Refusing insecure http:// for remote host "${url.hostname}"; use https:// instead`,
    );
  }
  const parsed = parseBasicOrigin(url.origin);
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }
  return parsed.value.origin;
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

const FREEMAIL_DOMAINS = /*#__PURE__*/ new Set([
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
