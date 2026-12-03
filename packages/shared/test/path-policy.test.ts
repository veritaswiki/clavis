import { describe, expect, it } from 'vitest';
import {
  bytesToBase64,
  canonicalizeUrlPath,
  evaluateUrlPathPolicy,
  extractRawUrlPath,
  matchesPathPattern,
  normalizePathPattern,
  scrubResponseHeaders,
  scrubSecretFromText,
  utf8,
  validateUpstreamTarget,
} from '../src/index';

describe('strict URL path canonicalization', () => {
  it('canonicalizes valid paths, dot segments, repeated slashes, and unreserved percent-escapes', () => {
    expect(canonicalizeUrlPath('/')).toEqual({ ok: true, canonicalPath: '/', trailingSlash: false });
    expect(canonicalizeUrlPath('///')).toEqual({ ok: true, canonicalPath: '/', trailingSlash: false });
    expect(canonicalizeUrlPath('/v1/models')).toEqual({
      ok: true,
      canonicalPath: '/v1/models',
      trailingSlash: false,
    });
    expect(canonicalizeUrlPath('/v1//models///')).toEqual({
      ok: true,
      canonicalPath: '/v1/models',
      trailingSlash: true,
    });
    expect(canonicalizeUrlPath('/v1/./chat/../models')).toEqual({
      ok: true,
      canonicalPath: '/v1/models',
      trailingSlash: false,
    });
    expect(canonicalizeUrlPath('/v1/a/b/../..')).toEqual({
      ok: true,
      canonicalPath: '/v1',
      trailingSlash: false,
    });
    expect(canonicalizeUrlPath('/v1/a/../..')).toEqual({
      ok: true,
      canonicalPath: '/',
      trailingSlash: false,
    });
    // RFC 3986 unreserved percent-escapes decoded before dot resolution
    expect(canonicalizeUrlPath('/v1/%6d%6f%64%65%6c%73/%7euser')).toEqual({
      ok: true,
      canonicalPath: '/v1/models/~user',
      trailingSlash: false,
    });
    expect(canonicalizeUrlPath('/v1/public/%2e%2e/admin')).toEqual({
      ok: true,
      canonicalPath: '/v1/admin',
      trailingSlash: false,
    });
    // Reserved/non-ASCII percent-escapes stay encoded with normalized uppercase hex
    expect(canonicalizeUrlPath('/bucket/my%20file%3a1.txt')).toEqual({
      ok: true,
      canonicalPath: '/bucket/my%20file%3A1.txt',
      trailingSlash: false,
    });
  });

  it('fails closed on encoded separators, raw backslashes, matrix params, control chars/whitespace, malformed escapes, and root-escaping traversal', () => {
    const rejected: Array<[string, RegExp]> = [
      ['/v1/public%2fadmin', /%2F/i],
      ['/v1/public%2F..%2Fadmin', /%2F/i],
      ['/v1/public%5cadmin', /%5C/i],
      ['/v1/public%5Cadmin', /%5C/i],
      ['/v1\\admin', /backslash/i],
      ['/v1/public;bypass/admin', /semicolon|matrix/i],
      ['/v1/users;jsessionid=123', /semicolon|matrix/i],
      ['/v1/users%3badmin', /%3B/i],
      ['/v1/users%3Badmin', /%3B/i],
      ['/v1/foo bar', /control|whitespace/i],
      ['/v1/foo\tbar', /control|whitespace/i],
      ['/v1/foo\r\nbar', /control|whitespace/i],
      ['/v1/foo\x00bar', /control|whitespace/i],
      ['/v1/foo\x7fbar', /control|whitespace/i],
      ['/v1/foo\u00a0bar', /control|whitespace/i],
      ['/v1/foo%00bar', /control/i],
      ['/v1/foo%0abar', /control/i],
      ['/v1/foo%0dbar', /control/i],
      ['/v1/foo%1fbar', /control/i],
      ['/v1/foo%7fbar', /control/i],
      ['/v1/%', /percent/i],
      ['/v1/%2', /percent/i],
      ['/v1/%ZZ', /percent/i],
      ['/..', /escapes root/i],
      ['/../admin', /escapes root/i],
      ['/v1/../../admin', /escapes root/i],
      ['/v1/%2e%2e/%2e%2e/etc/passwd', /escapes root/i],
      ['/v1/.%2e/%2E./secret', /escapes root/i],
      ['v1/models', /start with "\/"/i],
      ['', /start with "\/"/i],
      ['/v1/models?x=1', /query|fragment/i],
      ['/v1/models#frag', /query|fragment/i],
    ];

    for (const [path, pattern] of rejected) {
      const res = canonicalizeUrlPath(path);
      expect(res.ok, `expected "${path}" to be rejected`).toBe(false);
      if (!res.ok) {
        expect(res.reason).toMatch(pattern);
      }
    }
  });

  it('extracts raw URL paths before WHATWG URL normalization hides traversal or backslashes', () => {
    expect(extractRawUrlPath('https://api.example.com/v1/../../admin')).toEqual({
      ok: true,
      rawPath: '/v1/../../admin',
    });
    expect(extractRawUrlPath('https://api.example.com')).toEqual({
      ok: true,
      rawPath: '/',
    });
    expect(extractRawUrlPath('https://api.example.com?a=1')).toEqual({
      ok: true,
      rawPath: '/',
    });
    expect(extractRawUrlPath('https://api.example.com\\admin').ok).toBe(false);
    expect(extractRawUrlPath('https://api.example.com/v1\t/admin').ok).toBe(false);
  });
});

describe('URL path glob pattern matching & policy precedence', () => {
  it('validates and normalizes path patterns and rejects malformed ones', () => {
    expect(normalizePathPattern('/v1/models/')).toBe('/v1/models');
    expect(normalizePathPattern('/v1///**//**/admin/')).toBe('/v1/**/admin');
    expect(normalizePathPattern('/')).toBe('/');
    expect(normalizePathPattern('/v1/files/*.json')).toBe('/v1/files/*.json');

    expect(normalizePathPattern('v1/models')).toBeNull();
    expect(normalizePathPattern('/v1/../admin')).toBeNull();
    expect(normalizePathPattern('/v1/./admin')).toBeNull();
    expect(normalizePathPattern('/v1/foo**bar')).toBeNull();
    expect(normalizePathPattern('/v1/a;b')).toBeNull();
    expect(normalizePathPattern('/v1/a%2fb')).toBeNull();
    expect(normalizePathPattern('/v1/a\\b')).toBeNull();
    expect(normalizePathPattern('/v1/a b')).toBeNull();
    expect(normalizePathPattern('/v1/a?q=1')).toBeNull();
  });

  it('matches single-segment (*) and multi-segment (**) globs with strict segment boundaries', () => {
    expect(matchesPathPattern('/', '/')).toBe(true);
    expect(matchesPathPattern('/v1', '/')).toBe(false);

    expect(matchesPathPattern('/v1/models', '/v1/models')).toBe(true);
    expect(matchesPathPattern('/v1/models/', '/v1/models')).toBe(true);
    expect(matchesPathPattern('/v1/models2', '/v1/models')).toBe(false);

    // Single-segment wildcard (*)
    expect(matchesPathPattern('/v1/models/gpt-4', '/v1/models/*')).toBe(true);
    expect(matchesPathPattern('/v1/models', '/v1/models/*')).toBe(false);
    expect(matchesPathPattern('/v1/models/gpt-4/extra', '/v1/models/*')).toBe(false);
    expect(matchesPathPattern('/v1/files/report-1.json', '/v1/files/*.json')).toBe(true);
    expect(matchesPathPattern('/v1/files/report-1.yaml', '/v1/files/*.json')).toBe(false);
    expect(matchesPathPattern('/v1/files/sub/report.json', '/v1/files/*.json')).toBe(false);
    expect(matchesPathPattern('/a', '/*')).toBe(true);
    expect(matchesPathPattern('/', '/*')).toBe(false);
    expect(matchesPathPattern('/a/b', '/*')).toBe(false);

    // Multi-segment wildcard (**)
    expect(matchesPathPattern('/', '/**')).toBe(true);
    expect(matchesPathPattern('/a/b/c', '/**')).toBe(true);
    expect(matchesPathPattern('/v1/repos', '/v1/repos/**')).toBe(true);
    expect(matchesPathPattern('/v1/repos/octo/clavis/issues', '/v1/repos/**')).toBe(true);
    expect(matchesPathPattern('/v1/repositories', '/v1/repos/**')).toBe(false);
    expect(matchesPathPattern('/v1/status', '/v1/**/status')).toBe(true);
    expect(matchesPathPattern('/v1/jobs/42/status', '/v1/**/status')).toBe(true);
    expect(matchesPathPattern('/v1/jobs/42/status/raw', '/v1/**/status')).toBe(false);
  });

  it('enforces deny-overrides-allow and fails closed on traversal/obfuscation attempts', () => {
    const policy = {
      allowedPaths: ['/v1/**'],
      deniedPaths: ['/v1/admin/**', '/v1/billing/delete'],
    };

    expect(evaluateUrlPathPolicy('/v1/models', policy).ok).toBe(true);
    expect(evaluateUrlPathPolicy('/v1/chat/completions', policy).ok).toBe(true);
    expect(evaluateUrlPathPolicy('/v2/models', policy).ok).toBe(false);

    // deniedPaths always wins over allowedPaths — including canonicalized equivalents
    expect(evaluateUrlPathPolicy('/v1/admin', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/admin/', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/admin/users', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1//admin//users', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/public/../admin/users', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/public/%2e%2e/admin/users', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/%61%64%6d%69%6e/users', policy).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/billing/delete/', policy).ok).toBe(false);

    // Empty allowedPaths allows all valid paths unless denied
    expect(evaluateUrlPathPolicy('/anything/here', { deniedPaths: ['/secret/**'] }).ok).toBe(true);
    expect(evaluateUrlPathPolicy('/secret/key', { deniedPaths: ['/secret/**'] }).ok).toBe(false);

    // Invalid configured patterns fail closed
    expect(evaluateUrlPathPolicy('/v1/models', { deniedPaths: ['bad-no-slash'] }).ok).toBe(false);
    expect(evaluateUrlPathPolicy('/v1/models', { allowedPaths: ['/v1/../bad'] }).ok).toBe(false);
  });

  it('integrates path policy and canonicalization into validateUpstreamTarget before new URL() hides attacks', () => {
    const ok = validateUpstreamTarget(
      'https://api.openai.com/v1//chat/./completions?stream=false',
      ['api.openai.com'],
      { allowedPaths: ['/v1/chat/*'], deniedPaths: ['/v1/admin/**'] },
    );
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.canonicalPath).toBe('/v1/chat/completions');
      expect(ok.url.pathname).toBe('/v1/chat/completions');
      expect(ok.url.search).toBe('?stream=false');
    }

    // Raw traversal escaping root MUST be rejected even though WHATWG URL clamps /v1/../../ to /
    expect(
      validateUpstreamTarget('https://api.openai.com/v1/../../v1/models', ['api.openai.com'], {
        allowedPaths: ['/v1/**'],
      }).ok,
    ).toBe(false);

    // Raw backslash MUST be rejected even though WHATWG URL converts \ to /
    expect(
      validateUpstreamTarget('https://api.openai.com/v1\\models', ['api.openai.com'], {
        allowedPaths: ['/v1/**'],
      }).ok,
    ).toBe(false);

    // Semicolon matrix param bypass MUST be rejected
    expect(
      validateUpstreamTarget('https://api.openai.com/v1/models;v=2', ['api.openai.com'], {
        allowedPaths: ['/v1/**'],
      }).ok,
    ).toBe(false);

    // Encoded slash bypass MUST be rejected
    expect(
      validateUpstreamTarget('https://api.openai.com/v1/public%2f..%2fadmin', ['api.openai.com'], {
        allowedPaths: ['/v1/**'],
        deniedPaths: ['/v1/admin/**'],
      }).ok,
    ).toBe(false);

    // Preserves legitimate %20 and trailing slash for S3/R2 prefixes
    const s3 = validateUpstreamTarget(
      'https://my-bucket.r2.cloudflarestorage.com/folder/my%20file/',
      ['*.r2.cloudflarestorage.com'],
      { allowedPaths: ['/folder/**'] },
    );
    expect(s3.ok).toBe(true);
    if (s3.ok) {
      expect(s3.canonicalPath).toBe('/folder/my%20file');
      expect(s3.url.pathname).toBe('/folder/my%20file/');
    }
  });

  it('scrubs derived Basic auth header values even for short 4-char credentials', () => {
    const shortCred = 'u:pw';
    const b64 = bytesToBase64(utf8(shortCred));
    const basicVal = `Basic ${b64}`;
    const body = JSON.stringify({ echoedHeader: basicVal, rawB64: b64 });
    const res = scrubSecretFromText(body, shortCred, [basicVal, b64]);
    expect(res.scrubbed).not.toContain(b64);
    expect(res.scrubbed).not.toContain(basicVal);
    expect(res.redactions).toBe(2);

    const headers = new Headers({
      'x-echo-auth': basicVal,
      'content-type': 'application/json',
    });
    const hRes = scrubResponseHeaders(headers, shortCred, [basicVal, b64]);
    expect(hRes.headers['x-echo-auth']).toBe('[REDACTED_BY_CLAVIS]');
    expect(hRes.headers['content-type']).toBe('application/json');
  });
});
