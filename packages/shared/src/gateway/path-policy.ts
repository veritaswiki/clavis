/**
 * Strict URL path canonicalization and glob policy matching for Clavis AI Key-Custody Gateway.
 *
 * Security invariants:
 * - Fail closed on encoded path separators (`%2F`, `%5C`), raw backslashes (`\`),
 *   semicolon matrix parameters (`;` / `%3B`), control characters or whitespace
 *   (raw or percent-encoded), malformed percent-escapes, and path traversal escaping root.
 * - Decode RFC 3986 unreserved percent-escapes BEFORE resolving `.` / `..` segments so
 *   obfuscated traversal like `/v1/%2e%2e/admin` is normalized accurately.
 * - `deniedPaths` ALWAYS overrides `allowedPaths`.
 * - If `allowedPaths` is non-empty, the canonical path MUST match at least one pattern.
 * - Segment-based DP glob matching (`*` single segment, `**` zero-or-more segments)
 *   runs in guaranteed O(P * S) time with zero regex backtracking risk.
 */

export type PathCanonicalizationResult =
  | { ok: true; canonicalPath: string; trailingSlash: boolean }
  | { ok: false; reason: string };

export interface PathPolicyConfig {
  allowedPaths?: readonly string[];
  deniedPaths?: readonly string[];
}

export type PathPolicyEvaluationResult =
  | { ok: true; canonicalPath: string; trailingSlash: boolean; matchedRule?: string }
  | { ok: false; reason: string; canonicalPath?: string };

const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const RAW_CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f-\x9f\s]/;
const URL_CONTROL_RE = /[\x00-\x1f\x7f-\x9f]/;
const HEX_PAIR_RE = /^[0-9A-Fa-f]{2}$/;
const MAX_PATTERN_LENGTH = 512;

function isRfc3986Unreserved(byte: number): boolean {
  return (
    (byte >= 0x41 && byte <= 0x5a) || // A-Z
    (byte >= 0x61 && byte <= 0x7a) || // a-z
    (byte >= 0x30 && byte <= 0x39) || // 0-9
    byte === 0x2d || // -
    byte === 0x2e || // .
    byte === 0x5f || // _
    byte === 0x7e // ~
  );
}

/**
 * Extract the raw path component from an absolute URL BEFORE WHATWG `new URL()`
 * normalizes dot segments, converts backslashes to slashes, or strips tabs/newlines.
 */
export function extractRawUrlPath(
  rawUrl: string,
): { ok: true; rawPath: string } | { ok: false; reason: string } {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return { ok: false, reason: 'Target URL is empty' };
  }
  if (URL_CONTROL_RE.test(rawUrl)) {
    return { ok: false, reason: 'Target URL contains control characters' };
  }
  const schemeMatch = SCHEME_PREFIX_RE.exec(rawUrl);
  if (!schemeMatch) {
    return { ok: false, reason: 'Target URL must include a valid scheme and authority' };
  }
  const afterScheme = rawUrl.slice(schemeMatch[0].length);
  let authorityEnd = afterScheme.length;
  for (let i = 0; i < afterScheme.length; i += 1) {
    const ch = afterScheme[i];
    if (ch === '\\') {
      return { ok: false, reason: 'Raw backslash is not permitted in target URL' };
    }
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const authority = afterScheme.slice(0, authorityEnd);
  if (!authority || RAW_CONTROL_OR_SPACE_RE.test(authority)) {
    return { ok: false, reason: 'Target URL authority is malformed or contains whitespace' };
  }
  if (authorityEnd === afterScheme.length || afterScheme[authorityEnd] !== '/') {
    return { ok: true, rawPath: '/' };
  }
  let pathEnd = afterScheme.length;
  for (let i = authorityEnd; i < afterScheme.length; i += 1) {
    const ch = afterScheme[i];
    if (ch === '?' || ch === '#') {
      pathEnd = i;
      break;
    }
  }
  return { ok: true, rawPath: afterScheme.slice(authorityEnd, pathEnd) };
}

function decodeAndValidateRawPath(
  rawPath: string,
): { ok: true; decoded: string } | { ok: false; reason: string } {
  if (typeof rawPath !== 'string' || rawPath.length === 0 || !rawPath.startsWith('/')) {
    return { ok: false, reason: 'URL path must start with "/"' };
  }
  if (RAW_CONTROL_OR_SPACE_RE.test(rawPath)) {
    return { ok: false, reason: 'URL path contains control characters or whitespace' };
  }
  if (rawPath.includes('\\')) {
    return { ok: false, reason: 'Raw backslash is not permitted in URL path' };
  }
  if (rawPath.includes(';')) {
    return { ok: false, reason: 'Semicolon matrix parameters are not permitted in URL path' };
  }
  if (rawPath.includes('?') || rawPath.includes('#')) {
    return { ok: false, reason: 'URL path must not contain query or fragment delimiters' };
  }

  let decoded = '';
  for (let i = 0; i < rawPath.length; i += 1) {
    const ch = rawPath[i]!;
    if (ch !== '%') {
      decoded += ch;
      continue;
    }
    const hex = rawPath.slice(i + 1, i + 3);
    if (!HEX_PAIR_RE.test(hex)) {
      return { ok: false, reason: 'Malformed percent-encoding in URL path' };
    }
    const byte = Number.parseInt(hex, 16);
    if (byte === 0x2f) {
      return { ok: false, reason: 'Encoded slash (%2F) is not permitted in URL path' };
    }
    if (byte === 0x5c) {
      return { ok: false, reason: 'Encoded backslash (%5C) is not permitted in URL path' };
    }
    if (byte === 0x3b) {
      return { ok: false, reason: 'Encoded semicolon (%3B) is not permitted in URL path' };
    }
    if (byte <= 0x1f || byte === 0x7f) {
      return { ok: false, reason: 'Encoded control character is not permitted in URL path' };
    }
    if (isRfc3986Unreserved(byte)) {
      decoded += String.fromCharCode(byte);
    } else {
      decoded += `%${hex.toUpperCase()}`;
    }
    i += 2;
  }

  return { ok: true, decoded };
}

/**
 * Strictly canonicalize a raw URL path:
 * - Rejects raw/encoded separators (`\`, `%2F`, `%5C`), `;` / `%3B`, control chars/whitespace,
 *   malformed percent-escapes, and root-escaping traversal (`..`).
 * - Decodes RFC 3986 unreserved percent-escapes (`%2e` -> `.`, `%41` -> `A`, etc.).
 * - Collapses repeated slashes, resolves `.` and `..`, and strips trailing slash (except `/`).
 */
export function canonicalizeUrlPath(rawPath: string): PathCanonicalizationResult {
  const step = decodeAndValidateRawPath(rawPath);
  if (!step.ok) return step;

  const decoded = step.decoded;
  const rawEndsWithSlash = decoded.length > 1 && decoded.endsWith('/');
  const rawSegments = decoded.split('/');
  const stack: string[] = [];

  for (const seg of rawSegments) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (stack.length === 0) {
        return { ok: false, reason: 'URL path traversal escapes root' };
      }
      stack.pop();
      continue;
    }
    stack.push(seg);
  }

  const canonicalPath = stack.length === 0 ? '/' : `/${stack.join('/')}`;
  const trailingSlash = canonicalPath !== '/' && rawEndsWithSlash;
  return { ok: true, canonicalPath, trailingSlash };
}

/**
 * Validate and normalize a path policy glob pattern (`allowedPaths` / `deniedPaths`).
 * Supports exact segments, `*` (single-segment wildcard), and `**` (multi-segment wildcard).
 * Returns `null` when malformed.
 */
export function normalizePathPattern(rawPattern: string): string | null {
  if (typeof rawPattern !== 'string') return null;
  const trimmed = rawPattern.trim();
  if (!trimmed || trimmed.length > MAX_PATTERN_LENGTH || !trimmed.startsWith('/')) {
    return null;
  }
  const decodedStep = decodeAndValidateRawPath(trimmed);
  if (!decodedStep.ok) return null;

  const rawSegments = decodedStep.decoded.split('/');
  const normalized: string[] = [];
  for (const seg of rawSegments) {
    if (seg === '') continue;
    if (seg === '.' || seg === '..') return null;
    if (seg.includes('**') && seg !== '**') return null;
    if (seg === '**' && normalized[normalized.length - 1] === '**') continue;
    normalized.push(seg);
  }
  return normalized.length === 0 ? '/' : `/${normalized.join('/')}`;
}

function splitCanonicalSegments(canonicalPath: string): string[] {
  if (canonicalPath === '/') return [];
  return canonicalPath.slice(1).split('/');
}

function matchSingleSegment(patternSeg: string, pathSeg: string): boolean {
  if (patternSeg === '*') return pathSeg.length > 0;
  if (!patternSeg.includes('*')) return patternSeg === pathSeg;

  // Linear-space wildcard matching within a single path segment
  const m = patternSeg.length;
  const n = pathSeg.length;
  let p = 0;
  let s = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (s < n) {
    if (p < m && patternSeg[p] === pathSeg[s]) {
      p += 1;
      s += 1;
    } else if (p < m && patternSeg[p] === '*') {
      starIdx = p;
      matchIdx = s;
      p += 1;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < m && patternSeg[p] === '*') {
    p += 1;
  }
  return p === m;
}

function matchSegmentGlobs(patternSegs: readonly string[], pathSegs: readonly string[]): boolean {
  const sLen = pathSegs.length;
  let prev = new Array<boolean>(sLen + 1).fill(false);
  prev[0] = true;

  for (const pat of patternSegs) {
    const curr = new Array<boolean>(sLen + 1).fill(false);
    if (pat === '**') {
      curr[0] = prev[0]!;
      for (let s = 1; s <= sLen; s += 1) {
        curr[s] = prev[s]! || curr[s - 1]!;
      }
    } else {
      for (let s = 1; s <= sLen; s += 1) {
        curr[s] = prev[s - 1]! && matchSingleSegment(pat, pathSegs[s - 1]!);
      }
    }
    prev = curr;
  }
  return prev[sLen]!;
}

/**
 * Match a canonical URL path against a single glob pattern (`*` single segment, `**` multi-segment).
 * Fails closed (`false`) if either input is malformed.
 */
export function matchesPathPattern(rawPath: string, rawPattern: string): boolean {
  const canon = canonicalizeUrlPath(rawPath);
  if (!canon.ok) return false;
  const pattern = normalizePathPattern(rawPattern);
  if (!pattern) return false;
  return matchSegmentGlobs(
    splitCanonicalSegments(pattern),
    splitCanonicalSegments(canon.canonicalPath),
  );
}

/**
 * Canonicalize a raw path (or full URL) and evaluate `deniedPaths` / `allowedPaths` policy.
 * - Always canonicalizes strictly first (fails closed on traversal / encoded separator / matrix params).
 * - `deniedPaths` ALWAYS wins over `allowedPaths`.
 * - If `allowedPaths` is non-empty, at least one pattern must match.
 */
export function evaluateUrlPathPolicy(
  rawPathOrUrl: string,
  policy: PathPolicyConfig = {},
): PathPolicyEvaluationResult {
  let rawPath = rawPathOrUrl;
  if (SCHEME_PREFIX_RE.test(rawPathOrUrl)) {
    const extracted = extractRawUrlPath(rawPathOrUrl);
    if (!extracted.ok) return extracted;
    rawPath = extracted.rawPath;
  }

  const canon = canonicalizeUrlPath(rawPath);
  if (!canon.ok) return canon;

  const pathSegs = splitCanonicalSegments(canon.canonicalPath);
  const deniedPaths = policy.deniedPaths ?? [];
  const allowedPaths = policy.allowedPaths ?? [];

  for (const rawDenied of deniedPaths) {
    const normalized = normalizePathPattern(rawDenied);
    if (!normalized) {
      return {
        ok: false,
        reason: 'Credential deniedPaths policy contains an invalid pattern (fail-closed)',
        canonicalPath: canon.canonicalPath,
      };
    }
    if (matchSegmentGlobs(splitCanonicalSegments(normalized), pathSegs)) {
      return {
        ok: false,
        reason: `Path "${canon.canonicalPath}" is blocked by credential deniedPaths policy (${normalized})`,
        canonicalPath: canon.canonicalPath,
      };
    }
  }

  if (allowedPaths.length > 0) {
    let matchedRule: string | undefined;
    for (const rawAllowed of allowedPaths) {
      const normalized = normalizePathPattern(rawAllowed);
      if (!normalized) {
        return {
          ok: false,
          reason: 'Credential allowedPaths policy contains an invalid pattern (fail-closed)',
          canonicalPath: canon.canonicalPath,
        };
      }
      if (!matchedRule && matchSegmentGlobs(splitCanonicalSegments(normalized), pathSegs)) {
        matchedRule = normalized;
      }
    }
    if (!matchedRule) {
      return {
        ok: false,
        reason: `Path "${canon.canonicalPath}" is not permitted by this credential's allowedPaths policy`,
        canonicalPath: canon.canonicalPath,
      };
    }
    return {
      ok: true,
      canonicalPath: canon.canonicalPath,
      trailingSlash: canon.trailingSlash,
      matchedRule,
    };
  }

  return {
    ok: true,
    canonicalPath: canon.canonicalPath,
    trailingSlash: canon.trailingSlash,
  };
}
