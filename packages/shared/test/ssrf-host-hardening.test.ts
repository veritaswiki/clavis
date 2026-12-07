import { describe, expect, it } from 'vitest';
import { isIpAddress, isPrivateOrReservedHost } from '../src/host';
import {
  matchesDomainWhitelist,
  normalizeDomainPattern,
  validateUpstreamTarget,
} from '../src/gateway/ssrf';

describe('isIpAddress IPv6 and malformed literal validation', () => {
  it('accepts valid unbracketed and bracketed IPv6 addresses including zone IDs', () => {
    expect(isIpAddress('::1')).toBe(true);
    expect(isIpAddress('[::1]')).toBe(true);
    expect(isIpAddress('fe80::1')).toBe(true);
    expect(isIpAddress('[fe80::1%25eth0]')).toBe(true);
    expect(isIpAddress('fe80::1%eth0')).toBe(true);
    expect(isIpAddress('2001:4860:4860::8888')).toBe(true);
    expect(isIpAddress('[2001:4860:4860::8888]')).toBe(true);
    expect(isIpAddress('1.1.1.1')).toBe(true);
  });

  it('rejects malformed IPv6, mismatched brackets, and hostnames', () => {
    expect(isIpAddress('[:::invalid:::]')).toBe(false);
    expect(isIpAddress('[::1')).toBe(false);
    expect(isIpAddress('::1]')).toBe(false);
    expect(isIpAddress('[1.1.1.1]')).toBe(false);
    expect(isIpAddress('[fe80::1%]')).toBe(false);
    expect(isIpAddress('1.2.3.4::1')).toBe(false);
    expect(isIpAddress('api.github.com')).toBe(false);
  });
});

describe('isPrivateOrReservedHost SSRF hardening', () => {
  it('blocks IPv6 tunnel, translation, site-local, discard, documentation, and local NAT64 prefixes', () => {
    expect(isPrivateOrReservedHost('[2002:a9fe:a9fe::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[2002:7f00:0001::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[::ffff:0:a9fe:a9fe]')).toBe(true);
    expect(isPrivateOrReservedHost('[2001:0000:4136:e378:8000:63bf:3fff:fdd2]')).toBe(true);
    expect(isPrivateOrReservedHost('[fec0::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[100::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[2001:db8::1]')).toBe(true);
    expect(isPrivateOrReservedHost('[64:ff9b:1::1]')).toBe(true);
  });

  it('blocks RFC 6890 IPv4 reserved ranges', () => {
    expect(isPrivateOrReservedHost('192.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('192.0.2.1')).toBe(true);
    expect(isPrivateOrReservedHost('192.88.99.1')).toBe(true);
    expect(isPrivateOrReservedHost('198.51.100.1')).toBe(true);
    expect(isPrivateOrReservedHost('203.0.113.1')).toBe(true);
  });

  it('blocks cloud metadata, .local domains, and multi-trailing-dot bypasses', () => {
    expect(isPrivateOrReservedHost('metadata.goog')).toBe(true);
    expect(isPrivateOrReservedHost('metadata.goog.')).toBe(true);
    expect(isPrivateOrReservedHost('metadata.google.internal..')).toBe(true);
    expect(isPrivateOrReservedHost('printer.local')).toBe(true);
    expect(isPrivateOrReservedHost('printer.local.')).toBe(true);
  });

  it('blocks abbreviated, octal, and hexadecimal IPv4 literals fail-closed', () => {
    expect(isPrivateOrReservedHost('127.1')).toBe(true);
    expect(isPrivateOrReservedHost('10.1')).toBe(true);
    expect(isPrivateOrReservedHost('0177.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('012.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('0x7f.0.0.1')).toBe(true);
    expect(isPrivateOrReservedHost('0x7f.1')).toBe(true);
  });

  it('allows public IPv4, IPv6, and domain hostnames', () => {
    expect(isPrivateOrReservedHost('1.1.1.1')).toBe(false);
    expect(isPrivateOrReservedHost('2606:4700:4700::1111')).toBe(false);
    expect(isPrivateOrReservedHost('[2606:4700:4700::1111]')).toBe(false);
    expect(isPrivateOrReservedHost('api.github.com')).toBe(false);
  });
});

describe('normalizeDomainPattern and matchesDomainWhitelist hardening', () => {
  it('rejects malformed DNS patterns with empty labels or leading/trailing hyphens', () => {
    expect(normalizeDomainPattern('*..example.com')).toBeNull();
    expect(normalizeDomainPattern('a..b.com')).toBeNull();
    expect(normalizeDomainPattern('-bad.com')).toBeNull();
    expect(normalizeDomainPattern('bad-.com')).toBeNull();
    expect(normalizeDomainPattern('api.github.com..')).toBeNull();
  });

  it('accepts valid exact and wildcard domain patterns', () => {
    expect(normalizeDomainPattern('api.github.com')).toBe('api.github.com');
    expect(normalizeDomainPattern('*.openai.com')).toBe('*.openai.com');
    expect(normalizeDomainPattern('localhost')).toBe('localhost');
    expect(matchesDomainWhitelist('api.openai.com', ['*.openai.com'])).toBe(true);
    expect(matchesDomainWhitelist('api.openai.com..', ['*.openai.com'])).toBe(false);
  });
});

describe('validateUpstreamTarget SSRF and hostname hardening', () => {
  it('rejects 6to4, Teredo, metadata.goog, and multi-trailing-dot bypasses', () => {
    expect(validateUpstreamTarget('https://[2002:a9fe:a9fe::1]/latest', ['*']).ok).toBe(false);
    expect(
      validateUpstreamTarget('https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/', ['*']).ok,
    ).toBe(false);
    expect(
      validateUpstreamTarget('https://metadata.goog/computeMetadata/v1/', ['metadata.goog']).ok,
    ).toBe(false);
    expect(
      validateUpstreamTarget('https://metadata.google.internal../computeMetadata/v1/', [
        'metadata.google.internal',
      ]).ok,
    ).toBe(false);
    expect(
      validateUpstreamTarget('https://api.github.com../repos', ['api.github.com']).ok,
    ).toBe(false);
  });

  it('allows whitelisted HTTPS targets and localhost HTTP when allowLocalhostHttp is enabled', () => {
    const httpsRes = validateUpstreamTarget('https://api.github.com/repos', ['api.github.com']);
    expect(httpsRes.ok).toBe(true);

    const wildcardRes = validateUpstreamTarget('https://api.openai.com/v1/models', [
      '*.openai.com',
    ]);
    expect(wildcardRes.ok).toBe(true);

    const localRes = validateUpstreamTarget('http://localhost:8787/health', ['localhost'], {
      allowLocalhostHttp: true,
    });
    expect(localRes.ok).toBe(true);
  });
});
