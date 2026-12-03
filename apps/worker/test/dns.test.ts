import { beforeEach, describe, expect, it } from 'vitest';
import {
  CLOUDFLARE_SENDING_DKIM_SELECTOR,
  checkCloudflareEmailRouting,
  checkCloudflareEmailSendingDkim,
} from '../src/email/dns';
import { normalizeEmailDomain } from '../src/lib/domain';

describe('Cloudflare Email Routing MX check', () => {
  it('accepts route*.mx.cloudflare.net records', async () => {
    const fake = (async () =>
      new Response(
        JSON.stringify({
          Status: 0,
          Answer: [
            { data: '10 route1.mx.cloudflare.net.' },
            { data: '20 route2.mx.cloudflare.net.' },
          ],
        }),
        { headers: { 'content-type': 'application/dns-json' } },
      )) as unknown as typeof fetch;
    const result = await checkCloudflareEmailRouting('example.com', fake);
    expect(result.checked).toBe(true);
    expect(result.cloudflare).toBe(true);
    expect(result.records).toEqual(['route1.mx.cloudflare.net', 'route2.mx.cloudflare.net']);
    expect(result.error).toBeNull();
  });

  it('reports non-Cloudflare MX records', async () => {
    const fake = (async () =>
      new Response(
        JSON.stringify({ Status: 0, Answer: [{ data: '10 aspmx.l.google.com.' }] }),
      )) as unknown as typeof fetch;
    const result = await checkCloudflareEmailRouting('example.com', fake);
    expect(result.checked).toBe(true);
    expect(result.cloudflare).toBe(false);
    expect(result.error).toContain('No Cloudflare');
  });

  it('handles NXDOMAIN and transport errors without throwing', async () => {
    const nxdomain = (async () =>
      new Response(JSON.stringify({ Status: 3 }))) as unknown as typeof fetch;
    const missing = await checkCloudflareEmailRouting('does-not-exist.test', nxdomain);
    expect(missing.checked).toBe(false);
    expect(missing.error).toContain('does not exist');

    const broken = (async () => {
      throw new Error('network down');
    }) as unknown as typeof fetch;
    const failed = await checkCloudflareEmailRouting('example.com', broken);
    expect(failed.checked).toBe(false);
    expect(failed.error).toBeTruthy();
  });

  it('includes non-blocking cf-bounce._domainkey DKIM status in MX check results', async () => {
    const fake = (async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('type=MX')) {
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [{ data: '10 route1.mx.cloudflare.net.' }],
          }),
          { headers: { 'content-type': 'application/dns-json' } },
        );
      }
      expect(url).toContain(encodeURIComponent(`${CLOUDFLARE_SENDING_DKIM_SELECTOR}.example.com`));
      return new Response(
        JSON.stringify({
          Status: 0,
          Answer: [
            {
              type: 16,
              data: '"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"',
            },
          ],
        }),
        { headers: { 'content-type': 'application/dns-json' } },
      );
    }) as unknown as typeof fetch;

    const result = await checkCloudflareEmailRouting('example.com', fake);
    expect(result.checked).toBe(true);
    expect(result.cloudflare).toBe(true);
    expect(result.sendingDkim).toEqual({
      checked: true,
      configured: true,
      recordName: 'cf-bounce._domainkey.example.com',
      records: ['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'],
      hint: null,
    });
  });
});

describe('Cloudflare Email Sending DKIM check (cf-bounce._domainkey)', () => {
  it('accepts delegated CNAME records and multi-chunk TXT DKIM records', async () => {
    const cnameFetch = (async () =>
      new Response(
        JSON.stringify({
          Status: 0,
          Answer: [{ type: 5, data: 'cf-bounce._domainkey.cloudflare.net.' }],
        }),
      )) as unknown as typeof fetch;
    const cnameRes = await checkCloudflareEmailSendingDkim('Example.COM.', cnameFetch);
    expect(cnameRes.checked).toBe(true);
    expect(cnameRes.configured).toBe(true);
    expect(cnameRes.recordName).toBe('cf-bounce._domainkey.example.com');
    expect(cnameRes.records).toEqual(['cf-bounce._domainkey.cloudflare.net']);
    expect(cnameRes.hint).toBeNull();

    const chunkedTxtFetch = (async () =>
      new Response(
        JSON.stringify({
          Status: 0,
          Answer: [{ type: 16, data: '"v=DKIM1; " "p=ABCDEF1234567890ABCDEF"' }],
        }),
      )) as unknown as typeof fetch;
    const txtRes = await checkCloudflareEmailSendingDkim('example.com', chunkedTxtFetch);
    expect(txtRes.checked).toBe(true);
    expect(txtRes.configured).toBe(true);
    expect(txtRes.records).toEqual(['v=DKIM1; p=ABCDEF1234567890ABCDEF']);
  });

  it('returns non-blocking hint on NXDOMAIN or network errors', async () => {
    const nxdomain = (async () =>
      new Response(JSON.stringify({ Status: 3 }))) as unknown as typeof fetch;
    const missing = await checkCloudflareEmailSendingDkim('example.com', nxdomain);
    expect(missing.checked).toBe(true);
    expect(missing.configured).toBe(false);
    expect(missing.recordName).toBe('cf-bounce._domainkey.example.com');
    expect(missing.hint).toContain('cf-bounce._domainkey.example.com');
    expect(missing.hint).toContain('Email preview');

    const failedFetch = (async () => {
      throw new Error('timeout');
    }) as unknown as typeof fetch;
    const failed = await checkCloudflareEmailSendingDkim('example.com', failedFetch);
    expect(failed.checked).toBe(false);
    expect(failed.configured).toBe(false);
    expect(failed.hint).toContain('non-blocking');

    // RFC 6376 revoked DKIM key (`v=DKIM1; p=`) must NOT be reported as configured
    const revokedFetch = (async () =>
      new Response(
        JSON.stringify({
          Status: 0,
          Answer: [{ type: 16, data: '"v=DKIM1; p="' }],
        }),
      )) as unknown as typeof fetch;
    const revoked = await checkCloudflareEmailSendingDkim('example.com', revokedFetch);
    expect(revoked.checked).toBe(true);
    expect(revoked.configured).toBe(false);
    expect(revoked.records).toEqual([]);
    expect(revoked.hint).toContain('cf-bounce._domainkey.example.com');
  });
});

describe('email domain normalization', () => {
  it('accepts registrable and subdomains', () => {
    expect(normalizeEmailDomain('Example.COM.')).toBe('example.com');
    expect(normalizeEmailDomain('mail.example.com')).toBe('mail.example.com');
  });

  it('rejects IPs, localhost, public suffixes, and malformed labels', () => {
    expect(normalizeEmailDomain('127.0.0.1')).toBeNull();
    expect(normalizeEmailDomain('localhost')).toBeNull();
    expect(normalizeEmailDomain('com')).toBeNull();
    expect(normalizeEmailDomain('-bad.example.com')).toBeNull();
    expect(normalizeEmailDomain('exa mple.com')).toBeNull();
  });
});
