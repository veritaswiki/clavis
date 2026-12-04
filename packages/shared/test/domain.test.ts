import { describe, expect, it } from 'vitest';
import {
  buildCloudflareTokenTemplateUrl,
  buildDeployCommand,
  composeSubdomainHostname,
  isWorkersDevHost,
  normalizeCustomDomain,
  normalizeMailDomain,
  parseCustomDomain,
  parseMailDomain,
  suggestMailDomainFromAppDomain,
  suggestSubdomainPrefixForZone,
} from '../src/domain';

describe('custom app domain validation & canonicalization', () => {
  it('canonicalizes valid subdomains and apex domains', () => {
    const sub = parseCustomDomain('  Clavis.Example.COM. ');
    expect(sub).toEqual({
      ok: true,
      value: {
        hostname: 'clavis.example.com',
        registrableDomain: 'example.com',
        origin: 'https://clavis.example.com',
        isApex: false,
        role: 'app',
      },
    });

    const apex = parseCustomDomain('example.co.uk');
    expect(apex).toEqual({
      ok: true,
      value: {
        hostname: 'example.co.uk',
        registrableDomain: 'example.co.uk',
        origin: 'https://example.co.uk',
        isApex: true,
        role: 'app',
      },
    });

    expect(normalizeCustomDomain('a-1.sub.example.org')).toBe('a-1.sub.example.org');
  });

  it('rejects schemes, paths, queries, fragments, ports, credentials, and wildcards', () => {
    const invalid = [
      '',
      '   ',
      'https://clavis.example.com',
      'http://clavis.example.com',
      'clavis.example.com/setup',
      'clavis.example.com?a=1',
      'clavis.example.com#hash',
      'clavis.example.com:8443',
      'user@clavis.example.com',
      '*.example.com',
      'clavis.*.example.com',
      'clavis example.com',
      'clavis..example.com',
      '.clavis.example.com',
      'clavis.example.com..',
    ];
    for (const candidate of invalid) {
      const res = parseCustomDomain(candidate);
      expect(res.ok, `expected "${candidate}" to be rejected`).toBe(false);
    }
  });

  it('rejects IPs, localhost, reserved internal domains, single labels, and bare public suffixes', () => {
    const invalid = [
      '127.0.0.1',
      '192.168.1.10',
      '8.8.8.8',
      '[::1]',
      '::1',
      'localhost',
      'app.localhost',
      'clavis.local',
      'clavis.internal',
      'clavis.lan',
      'clavis.home.arpa',
      'intranet',
      'com',
      'co.uk',
      '-bad.example.com',
      'bad-.example.com',
      'under_score.example.com',
      'clavis.1234',
    ];
    for (const candidate of invalid) {
      const res = parseCustomDomain(candidate);
      expect(res.ok, `expected "${candidate}" to be rejected`).toBe(false);
    }
  });

  it('enforces RFC 1035 label (63) and total hostname (253) length limits', () => {
    const okLabel = 'a'.repeat(63);
    expect(parseCustomDomain(`${okLabel}.example.com`).ok).toBe(true);

    const tooLongLabel = 'a'.repeat(64);
    expect(parseCustomDomain(`${tooLongLabel}.example.com`).ok).toBe(false);

    // 4 * 60 + 4 dots + 'com' (3) = 247 <= 253
    const valid247 = `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}.com`;
    expect(valid247.length).toBeLessThanOrEqual(253);
    expect(parseCustomDomain(valid247).ok).toBe(true);

    // > 253 chars
    const tooLong256 = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}.com`;
    expect(tooLong256.length).toBeGreaterThan(253);
    expect(parseCustomDomain(tooLong256).ok).toBe(false);
  });

  it('distinguishes app custom domains from workers.dev and mail routing domains', () => {
    expect(isWorkersDevHost('clavis.demo.workers.dev')).toBe(true);
    expect(isWorkersDevHost('workers.dev')).toBe(true);
    expect(isWorkersDevHost('clavis.example.com')).toBe(false);

    const workersDevApp = parseCustomDomain('clavis.demo.workers.dev');
    expect(workersDevApp.ok).toBe(false);
    if (!workersDevApp.ok) {
      expect(workersDevApp.error).toContain('workers.dev');
    }

    const mail = parseMailDomain('mail.example.com');
    expect(mail).toEqual({
      ok: true,
      value: {
        hostname: 'mail.example.com',
        registrableDomain: 'example.com',
        origin: 'https://mail.example.com',
        isApex: false,
        role: 'mail',
      },
    });
    expect(normalizeMailDomain('Example.COM.')).toBe('example.com');
    expect(normalizeMailDomain('https://example.com')).toBeNull();
    expect(suggestMailDomainFromAppDomain('clavis.example.com')).toBe('example.com');
  });

  it('builds copy-ready deploy commands from validated domains', () => {
    expect(buildDeployCommand()).toBe('pnpm run deploy');
    expect(buildDeployCommand({ customDomain: 'Clavis.Example.com' })).toBe(
      'pnpm run deploy -- --domain clavis.example.com',
    );
    expect(
      buildDeployCommand({ customDomain: 'clavis.example.com', mailDomain: 'example.com' }),
    ).toBe('pnpm run deploy -- --domain clavis.example.com --mail-domain example.com');
    // Invalid inputs are safely omitted rather than producing shell-injectable commands.
    expect(buildDeployCommand({ customDomain: 'bad; rm -rf /' })).toBe('pnpm run deploy');
  });

  it('composes subdomain hostnames cleanly and generates Cloudflare token template URLs', () => {
    const sub = composeSubdomainHostname('clavis', 'cardo.wiki');
    expect(sub.ok).toBe(true);
    if (sub.ok) expect(sub.value.hostname).toBe('clavis.cardo.wiki');

    const nested = composeSubdomainHostname('  Vault.EU ', 'Example.COM');
    expect(nested.ok).toBe(true);
    if (nested.ok) expect(nested.value.hostname).toBe('vault.eu.example.com');

    const apexEmpty = composeSubdomainHostname('', 'cardo.wiki');
    expect(apexEmpty.ok).toBe(true);
    if (apexEmpty.ok) expect(apexEmpty.value.hostname).toBe('cardo.wiki');

    const apexAt = composeSubdomainHostname('@', 'cardo.wiki');
    expect(apexAt.ok).toBe(true);
    if (apexAt.ok) expect(apexAt.value.hostname).toBe('cardo.wiki');

    const fullEcho = composeSubdomainHostname('clavis.cardo.wiki', 'cardo.wiki');
    expect(fullEcho.ok).toBe(true);
    if (fullEcho.ok) expect(fullEcho.value.hostname).toBe('clavis.cardo.wiki');

    expect(composeSubdomainHostname('bad_label', 'cardo.wiki').ok).toBe(false);
    expect(composeSubdomainHostname('*.evil', 'cardo.wiki').ok).toBe(false);

    expect(suggestSubdomainPrefixForZone('cardo.wiki')).toBe('clavis');
    expect(suggestSubdomainPrefixForZone('clavis.wiki')).toBe('app');
    expect(suggestSubdomainPrefixForZone('CLAVIS.example.com.')).toBe('app');

    const url = new URL(buildCloudflareTokenTemplateUrl());
    expect(url.origin).toBe('https://dash.cloudflare.com');
    expect(url.pathname).toBe('/');
    expect(url.searchParams.get('to')).toBe('/:account/api-tokens');
    const keys = JSON.parse(url.searchParams.get('permissionGroupKeys') ?? '[]') as Array<{
      key: string;
      type: string;
    }>;
    // Canonical Cloudflare permission group IDs (Account API Token template)
    expect(keys.some((k) => k.key === 'c8fed203ed3043cba015a93ad1616f1f' && k.type === 'read')).toBe(true); // Zone Read
    expect(keys.some((k) => k.key === '3030687196b94b638145a3953da2b699' && k.type === 'edit')).toBe(true); // Zone Settings Write
    expect(keys.some((k) => k.key === 'e086da7e2179491d91ee5f35b3ca210a' && k.type === 'edit')).toBe(true); // Workers Scripts Write
    expect(keys.some((k) => k.key === '79b3ec0d10ce4148a8f8bdc0cc5f97f2' && k.type === 'edit')).toBe(true); // Email Routing Rules Write
    expect(keys.some((k) => k.key === '5df633d6b41c42bcaf5b4a62b9d14b64' && k.type === 'edit')).toBe(true); // Email Sending Write
  });
});
