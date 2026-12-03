import { isIpAddress, isLocalhost } from '../origin';
import { evaluateUrlPathPolicy, extractRawUrlPath } from './path-policy';

function isPrivateIpv4Octets(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Cloud metadata / link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking (RFC 2544)
  if (a >= 224) return true; // Multicast (224.0.0.0/4) & reserved/broadcast (240.0.0.0/4)
  return false;
}

function parseIpv6Hextets(raw: string): number[] | null {
  const lower = raw.toLowerCase().split('%')[0]; // Strip zone ID if any
  const doubleColonParts = lower.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (i === tokens.length - 1 && tok.includes('.')) {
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

  const left = parseSide(doubleColonParts[0]);
  if (!left) return null;
  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(doubleColonParts[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Private / reserved / cloud-metadata host detection for strict anti-SSRF protection.
 */
export function isPrivateOrReservedHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!host) return true;
  if (isLocalhost(host)) return true;
  if (host === 'metadata.google.internal' || host === 'metadata' || host.endsWith('.internal')) {
    return true;
  }
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  // IPv6 loopback, unspecified, link-local, unique-local, multicast, IPv4-mapped/compatible
  if (unbracketed.includes(':')) {
    const h = parseIpv6Hextets(unbracketed);
    if (!h) return true; // Fail closed on malformed IPv6
    const allZero = h.every((v) => v === 0);
    const isLoopback = h.slice(0, 7).every((v) => v === 0) && h[7] === 1;
    if (allZero || isLoopback) return true;
    if ((h[0] & 0xffc0) === 0xfe80) return true; // Link-local fe80::/10
    if ((h[0] & 0xfe00) === 0xfc00) return true; // Unique local fc00::/7
    if ((h[0] & 0xff00) === 0xff00) return true; // Multicast ff00::/8
    // NAT64 well-known prefix (64:ff9b::/96)
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return true;
    }
    // IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96)
    const isV4Mapped = h.slice(0, 5).every((v) => v === 0) && h[5] === 0xffff;
    const isV4Compat = h.slice(0, 6).every((v) => v === 0);
    if (isV4Mapped || isV4Compat) {
      const octets = [h[6] >> 8, h[6] & 0xff, h[7] >> 8, h[7] & 0xff];
      return isPrivateIpv4Octets(octets);
    }
    return false;
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(unbracketed)) {
    return isPrivateIpv4Octets(unbracketed.split('.').map(Number));
  }
  // Numeric / hex / octal single-integer IP literals (e.g. 0x7f000001, 2130706433)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(unbracketed)) {
    return true;
  }
  return false;
}

export function normalizeDomainPattern(pattern: string): string | null {
  const trimmed = pattern.trim().toLowerCase().replace(/\.$/, '');
  if (!trimmed || trimmed.length > 253) return null;
  if (trimmed.startsWith('*.')) {
    const base = trimmed.slice(2);
    if (!base.includes('.') || !/^[a-z0-9.-]+$/.test(base)) return null;
    return `*.${base}`;
  }
  if (!/^[a-z0-9.-]+$/.test(trimmed)) return null;
  return trimmed;
}

export function matchesDomainWhitelist(hostname: string, allowedDomains: readonly string[]): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!host || allowedDomains.length === 0) return false;
  for (const rawPattern of allowedDomains) {
    const pattern = normalizeDomainPattern(rawPattern);
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // `.example.com`
      if (host.endsWith(suffix) && host.length > suffix.length) return true;
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

export type TargetValidationResult =
  | { ok: true; url: URL; hostname: string; canonicalPath: string }
  | { ok: false; reason: string };

export interface TargetValidationOptions {
  allowLocalhostHttp?: boolean;
  allowedPaths?: readonly string[];
  deniedPaths?: readonly string[];
}

export function validateUpstreamTarget(
  rawUrl: string,
  allowedDomains: readonly string[],
  options: TargetValidationOptions = {},
): TargetValidationResult {
  const trimmed = rawUrl.trim();
  const extractedPath = extractRawUrlPath(trimmed);
  if (!extractedPath.ok) {
    return { ok: false, reason: extractedPath.reason };
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'Target URL is malformed' };
  }
  if (url.username || url.password) {
    return { ok: false, reason: 'Target URL cannot contain embedded credentials' };
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const localAllowed = Boolean(options.allowLocalhostHttp && isLocalhost(hostname));

  if (url.protocol !== 'https:' && !(localAllowed && url.protocol === 'http:')) {
    return { ok: false, reason: 'Only HTTPS upstream targets are permitted' };
  }
  if (!localAllowed && (isPrivateOrReservedHost(hostname) || isIpAddress(hostname))) {
    return { ok: false, reason: 'Blocked private, loopback, or metadata IP target (anti-SSRF)' };
  }
  if (!matchesDomainWhitelist(hostname, allowedDomains)) {
    return {
      ok: false,
      reason: `Host "${hostname}" is not in this credential's allowed domain whitelist`,
    };
  }
  const pathCheck = evaluateUrlPathPolicy(extractedPath.rawPath, {
    allowedPaths: options.allowedPaths,
    deniedPaths: options.deniedPaths,
  });
  if (!pathCheck.ok) {
    return { ok: false, reason: pathCheck.reason };
  }
  url.pathname =
    pathCheck.trailingSlash && pathCheck.canonicalPath !== '/'
      ? `${pathCheck.canonicalPath}/`
      : pathCheck.canonicalPath;
  return { ok: true, url, hostname, canonicalPath: pathCheck.canonicalPath };
}
