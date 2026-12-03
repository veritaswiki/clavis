import { isIpAddress, isLocalhost, isPrivateOrReservedHost } from '../host';
import { evaluateUrlPathPolicy, extractRawUrlPath } from './path-policy';

export { isPrivateOrReservedHost };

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
