import { describe, expect, it } from 'vitest';
import {
  compareOrigins,
  decideAutofill,
  isIpAddress,
  normalizeOrigin,
  parseSiteOrigin,
  senderAlignment,
  siteLabel,
} from '../src/origin';

describe('parseSiteOrigin', () => {
  it('normalizes bare hostnames to HTTPS origins', () => {
    const parsed = parseSiteOrigin('GitHub.com');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.origin).toBe('https://github.com');
    expect(parsed.value.registrableDomain).toBe('github.com');
    expect(parsed.value.label).toBe('github');
  });

  it('drops default ports and trailing dots', () => {
    const parsed = parseSiteOrigin('https://example.com.:443');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.origin).toBe('https://example.com');
    expect(parsed.value.hostname).toBe('example.com');
  });

  it('rejects paths, queries, fragments, and credentials', () => {
    expect(parseSiteOrigin('https://example.com/login').ok).toBe(false);
    expect(parseSiteOrigin('https://example.com/?q=1').ok).toBe(false);
    expect(parseSiteOrigin('https://example.com/#x').ok).toBe(false);
    expect(parseSiteOrigin(`https://user:${'pw'}@example.com`).ok).toBe(false);
  });

  it('requires HTTPS except on localhost', () => {
    expect(parseSiteOrigin('http://example.com').ok).toBe(false);
    expect(parseSiteOrigin('http://localhost:3000').ok).toBe(true);
    expect(parseSiteOrigin('http://127.0.0.1:8787').ok).toBe(true);
  });

  it('rejects public suffixes and unsupported schemes', () => {
    expect(parseSiteOrigin('https://com').ok).toBe(false);
    expect(parseSiteOrigin('https://co.uk').ok).toBe(false);
    expect(parseSiteOrigin('javascript://example.com').ok).toBe(false);
    expect(parseSiteOrigin('').ok).toBe(false);
  });

  it('handles private suffixes such as github.io', () => {
    const parsed = parseSiteOrigin('https://alice.github.io');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.registrableDomain).toBe('alice.github.io');
    expect(siteLabel(parsed.value.registrableDomain)).toBe('alice');
  });

  it('handles IPv4 and IPv6 origins', () => {
    expect(isIpAddress('192.168.1.1')).toBe(true);
    expect(isIpAddress('999.1.1.1')).toBe(false);
    const v4 = parseSiteOrigin('https://192.168.1.10');
    expect(v4.ok && v4.value.isIp).toBe(true);
    const v6 = parseSiteOrigin('https://[::1]:8443');
    expect(v6.ok).toBe(true);
    if (!v6.ok) return;
    expect(v6.value.isLocalhost).toBe(true);
  });

  it('normalizes internationalized hostnames to punycode', () => {
    const parsed = parseSiteOrigin('https://bücher.example');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.hostname).toBe('xn--bcher-kva.example');
  });
});

describe('compareOrigins', () => {
  it('returns exact for identical normalized origins', () => {
    expect(compareOrigins('https://github.com', 'https://github.com:443/')).toBe('exact');
  });

  it('returns registrable for sibling subdomains on the same scheme and port', () => {
    expect(compareOrigins('https://app.example.com', 'https://www.example.com')).toBe('registrable');
    expect(compareOrigins('https://a.example.co.uk', 'https://b.example.co.uk')).toBe('registrable');
  });

  it('never treats a different registrable domain as related', () => {
    expect(compareOrigins('https://example.com', 'https://example.com.evil.test')).toBe('none');
    expect(compareOrigins('https://a.github.io', 'https://b.github.io')).toBe('none');
    expect(compareOrigins('https://example.com', 'https://example.org')).toBe('none');
  });

  it('does not bridge schemes or ports', () => {
    expect(compareOrigins('http://app.example.com', 'https://www.example.com')).toBe('none');
    expect(compareOrigins('https://app.example.com:8443', 'https://www.example.com')).toBe('none');
  });

  it('treats localhost and IP origins as exact-only', () => {
    expect(compareOrigins('http://localhost:3000', 'http://localhost:4000')).toBe('none');
    expect(compareOrigins('https://192.168.1.1', 'https://192.168.1.2')).toBe('none');
  });
});

describe('senderAlignment', () => {
  it('recognizes aligned senders and subdomains', () => {
    expect(senderAlignment('github.com', 'github.com')).toBe('aligned');
    expect(senderAlignment('mail.github.com', 'github.com')).toBe('subdomain');
    expect(senderAlignment('accounts.google.com', 'google.com')).toBe('subdomain');
  });

  it('flags unrelated sender domains', () => {
    expect(senderAlignment('sendgrid.net', 'github.com')).toBe('mismatch');
    expect(senderAlignment('github.com.evil.test', 'github.com')).toBe('mismatch');
    expect(senderAlignment('b.github.io', 'a.github.io')).toBe('mismatch');
  });

  it('returns unknown for empty input', () => {
    expect(senderAlignment('', 'github.com')).toBe('unknown');
  });
});

describe('decideAutofill', () => {
  const identity = { origin: 'https://app.example.com', status: 'active' as const };

  it('fills silently only for an exact active origin match', () => {
    expect(
      decideAutofill({ match: 'exact', identity, pageOrigin: 'https://app.example.com' }).action,
    ).toBe('fill');
  });

  it('blocks when the server says exact but the identity origin differs', () => {
    expect(
      decideAutofill({ match: 'exact', identity, pageOrigin: 'https://evil.example' }).action,
    ).toBe('block');
  });

  it('requires confirmation for a sibling subdomain', () => {
    expect(
      decideAutofill({ match: 'registrable', identity, pageOrigin: 'https://www.example.com' }).action,
    ).toBe('confirm');
  });

  it('blocks paused and revoked aliases', () => {
    expect(
      decideAutofill({
        match: 'exact',
        identity: { origin: 'https://app.example.com', status: 'paused' },
        pageOrigin: 'https://app.example.com',
      }).action,
    ).toBe('block');
    expect(
      decideAutofill({
        match: 'registrable',
        identity: { origin: 'https://app.example.com', status: 'revoked' },
        pageOrigin: 'https://www.example.com',
      }).action,
    ).toBe('block');
  });

  it('offers creation only when there is no identity for this site', () => {
    expect(
      decideAutofill({ match: 'none', identity: null, pageOrigin: 'https://newsite.dev' }).action,
    ).toBe('create');
  });

  it('refuses to operate on insecure pages', () => {
    expect(
      decideAutofill({ match: 'exact', identity, pageOrigin: 'http://app.example.com' }).action,
    ).toBe('block');
  });

  it('blocks a registrable match that is actually a different domain', () => {
    expect(
      decideAutofill({
        match: 'registrable',
        identity,
        pageOrigin: 'https://app.example.org',
      }).action,
    ).toBe('block');
  });
});

import {
  isPrivateOrReservedHost,
  isWorkersDevHost,
  normalizeServiceOrigin,
  parseBasicOrigin,
  parseCanonicalOrigin,
  resolveSafeNextPath,
} from '../src/host';

describe('normalizeOrigin & zero-tldts host helpers', () => {
  it('returns null for invalid input', () => {
    expect(normalizeOrigin('not a url')).toBeNull();
    expect(normalizeOrigin('https://singlelabel')).toBeNull();
    expect(normalizeOrigin('http://example.com')).toBeNull();
    expect(normalizeOrigin('https://Example.COM.:443')).toBe('https://example.com');
    expect(normalizeOrigin('http://localhost:8787')).toBe('http://localhost:8787');
  });

  it('validates canonical and service origins cleanly without tldts', () => {
    expect(parseBasicOrigin('https://github.com').ok).toBe(true);
    expect(parseBasicOrigin('https://singlelabel').ok).toBe(false);
    expect(parseCanonicalOrigin('https://app.example.com')?.origin).toBe('https://app.example.com');
    expect(parseCanonicalOrigin('http://app.example.com')).toBeNull();
    expect(parseCanonicalOrigin('http://localhost:3000')?.isLocalhost).toBe(true);
    expect(normalizeServiceOrigin('clavis.example.com/setup')).toBe('https://clavis.example.com');
    expect(() => normalizeServiceOrigin('https://singlelabel')).toThrow(/single label/i);
    expect(isWorkersDevHost('my-worker.workers.dev')).toBe(true);
    expect(isPrivateOrReservedHost('169.254.169.254')).toBe(true);
    expect(resolveSafeNextPath('//evil.example')).toBe('/');
  });
});
