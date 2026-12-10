import { describe, expect, it } from 'vitest';
import {
  canForwardOtpMail,
  classifyTrust,
  isSuspiciousSender,
  parseAuthenticationResults,
} from '../src/auth-results';
import { CLOUDFLARE_AUTHSERV_ID } from '../src/types';
import type { AuthVerdict, SenderAlignment, TrustLevel } from '../src/types';

describe('parseAuthenticationResults hardening', () => {
  it('unfolds multiline CRLF/LF headers and truncates oversized headers to 4000 chars', () => {
    const folded =
      `${CLOUDFLARE_AUTHSERV_ID};\r\n` +
      ' spf=pass smtp.mailfrom=alerts@Example.COM;\n' +
      '\tdkim=pass header.d=Example.COM;\r\n' +
      '\tdmarc=pass header.from=Example.COM';

    const parsed = parseAuthenticationResults([{ key: '  Authentication-Results ', value: folded }]);
    expect(parsed.present).toBe(true);
    expect(parsed.trusted).toBe(true);
    expect(parsed.spf).toBe('pass');
    expect(parsed.spfDomain).toBe('example.com');
    expect(parsed.dkim).toBe('pass');
    expect(parsed.dkimDomain).toBe('example.com');
    expect(parsed.dmarc).toBe('pass');
    expect(parsed.dmarcDomain).toBe('example.com');

    const padding = 'x'.repeat(4500);
    const oversized = `${CLOUDFLARE_AUTHSERV_ID}; spf=pass smtp.mailfrom=a@example.com; comment=${padding}; dmarc=pass header.from=example.com`;
    const truncated = parseAuthenticationResults([{ key: 'Authentication-Results', value: oversized }]);
    expect(truncated.trusted).toBe(true);
    expect(truncated.raw?.length).toBe(4000);
    expect(truncated.spf).toBe('pass');
    expect(truncated.dmarc).toBe('none');
  });

  it('normalizes trailing dot and case on authserv-id and trustedAuthserv', () => {
    const res = parseAuthenticationResults(
      [
        {
          key: 'Authentication-Results',
          value: 'MX.CLOUDFLARE.NET.; spf=pass smtp.mailfrom=u@bank.example.com',
        },
      ],
      '  mx.cloudflare.net  ',
    );
    expect(res.trusted).toBe(true);
    expect(res.authservId).toBe('mx.cloudflare.net');
    expect(res.spf).toBe('pass');
    expect(res.spfDomain).toBe('bank.example.com');

    const emptyTrusted = parseAuthenticationResults(
      [{ key: 'Authentication-Results', value: 'mx.cloudflare.net; spf=pass' }],
      '   ',
    );
    expect(emptyTrusted.trusted).toBe(false);
    expect(emptyTrusted.spf).toBe('unknown');
  });

  it('selects passing DKIM signature over earlier failing signature and falls back to header.i', () => {
    const multiDkim = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value:
          `${CLOUDFLARE_AUTHSERV_ID}; ` +
          'dkim=fail header.d=bad.example.com; ' +
          'dkim=pass header.d=Good.Example.COM',
      },
    ]);
    expect(multiDkim.dkim).toBe('pass');
    expect(multiDkim.dkimDomain).toBe('good.example.com');

    const identityFallback = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: `${CLOUDFLARE_AUTHSERV_ID}; dkim=pass header.i=@Sub.Example.COM`,
      },
    ]);
    expect(identityFallback.dkim).toBe('pass');
    expect(identityFallback.dkimDomain).toBe('sub.example.com');

    const emptyHeaderDFallback = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: `${CLOUDFLARE_AUTHSERV_ID}; dkim=pass header.d="" header.i=signer@Mail.Example.ORG`,
      },
    ]);
    expect(emptyHeaderDFallback.dkim).toBe('pass');
    expect(emptyHeaderDFallback.dkimDomain).toBe('mail.example.org');
  });

  it('prefers smtp.mailfrom over smtp.helo and cleans angle brackets and trailing punctuation', () => {
    const multiSpf = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value:
          `${CLOUDFLARE_AUTHSERV_ID}; ` +
          'spf=fail smtp.helo=helo.bad.example.com; ' +
          'spf=pass smtp.mailfrom=<user@Example.COM>;,',
      },
    ]);
    expect(multiSpf.spf).toBe('pass');
    expect(multiSpf.spfDomain).toBe('example.com');

    const heloOnly = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: `${CLOUDFLARE_AUTHSERV_ID}; spf=pass smtp.helo=mail.example.com`,
      },
    ]);
    expect(heloOnly.spf).toBe('pass');
    expect(heloOnly.spfDomain).toBeNull();
  });

  it('handles quoted property values and parenthesized comments', () => {
    const parsed = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value:
          `${CLOUDFLARE_AUTHSERV_ID} (Cloudflare Email Routing); ` +
          'spf=pass (domain of sender designates IP) smtp.mailfrom="<no-reply@Auth.Example.COM>"; ' +
          `dkim=pass (2048-bit rsa key) header.b="ab cd ef" header.d='Mail.Example.COM'; ` +
          'dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from="Example.COM"',
      },
    ]);
    expect(parsed.trusted).toBe(true);
    expect(parsed.spf).toBe('pass');
    expect(parsed.spfDomain).toBe('auth.example.com');
    expect(parsed.dkim).toBe('pass');
    expect(parsed.dkimDomain).toBe('mail.example.com');
    expect(parsed.dmarc).toBe('pass');
    expect(parsed.dmarcDomain).toBe('example.com');
  });

  it('recognizes all AuthVerdict values and maps unrecognized verdicts to unknown', () => {
    const verdicts: AuthVerdict[] = [
      'pass',
      'fail',
      'softfail',
      'neutral',
      'none',
      'temperror',
      'permerror',
    ];

    for (const verdict of verdicts) {
      const res = parseAuthenticationResults([
        {
          key: 'Authentication-Results',
          value: `${CLOUDFLARE_AUTHSERV_ID}; spf=${verdict.toUpperCase()} smtp.mailfrom=a@example.com`,
        },
      ]);
      expect(res.spf).toBe(verdict);
    }

    const unrecognized = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: `${CLOUDFLARE_AUTHSERV_ID}; spf=bogus smtp.mailfrom=a@example.com; dkim=invalid; dmarc=mystery`,
      },
    ]);
    expect(unrecognized.spf).toBe('unknown');
    expect(unrecognized.dkim).toBe('unknown');
    expect(unrecognized.dmarc).toBe('unknown');
  });

  it('fails closed on missing, empty, or malformed headers and tracks untrustedHeaderCount', () => {
    const missing = parseAuthenticationResults([]);
    expect(missing.present).toBe(false);
    expect(missing.trusted).toBe(false);
    expect(missing.raw).toBeNull();
    expect(missing.spf).toBe('unknown');

    const emptyVal = parseAuthenticationResults([
      { key: 'Authentication-Results', value: '   ' },
      { key: 'Authentication-Results', value: `${CLOUDFLARE_AUTHSERV_ID}; spf=pass` },
    ]);
    expect(emptyVal.present).toBe(true);
    expect(emptyVal.trusted).toBe(false);
    expect(emptyVal.authservId).toBeNull();
    expect(emptyVal.untrustedHeaderCount).toBe(1);

    const malformed = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: `${CLOUDFLARE_AUTHSERV_ID}; ; notamethod; =pass; 123=pass; spf=pass smtp.mailfrom=badaddress`,
      },
    ]);
    expect(malformed.trusted).toBe(true);
    expect(malformed.spf).toBe('pass');
    expect(malformed.spfDomain).toBeNull();
    expect(malformed.dkim).toBe('none');
    expect(malformed.dmarc).toBe('none');
  });
});

describe('canForwardOtpMail fail-closed matrix', () => {
  const baseInput = () => ({
    auth: {
      present: true,
      trusted: true,
      spf: 'pass' as AuthVerdict,
      dkim: 'pass' as AuthVerdict,
      dmarc: 'pass' as AuthVerdict,
    },
    trust: 'verified' as TrustLevel,
    senderAlignment: 'aligned' as SenderAlignment,
    otp: { code: '123456', confidence: 65 },
  });

  it('allows forwarding for aligned and subdomain senders when all checks pass', () => {
    expect(canForwardOtpMail(baseInput())).toBe(true);
    expect(canForwardOtpMail({ ...baseInput(), senderAlignment: 'subdomain' })).toBe(true);
  });

  it.each([
    ['NaN confidence', { otp: { code: '123456', confidence: Number.NaN } }],
    ['+Infinity confidence', { otp: { code: '123456', confidence: Number.POSITIVE_INFINITY } }],
    ['-Infinity confidence', { otp: { code: '123456', confidence: Number.NEGATIVE_INFINITY } }],
    ['below-threshold confidence 64', { otp: { code: '123456', confidence: 64 } }],
    ['whitespace-only code', { otp: { code: '   \t\n ', confidence: 99 } }],
    ['empty code', { otp: { code: '', confidence: 99 } }],
    ['null otp', { otp: null }],
    ['undefined otp', { otp: undefined }],
    ['present: false', { auth: { ...baseInput().auth, present: false } }],
    ['trusted: false', { auth: { ...baseInput().auth, trusted: false } }],
    ['spf != pass', { auth: { ...baseInput().auth, spf: 'softfail' as AuthVerdict } }],
    ['dkim != pass', { auth: { ...baseInput().auth, dkim: 'fail' as AuthVerdict } }],
    ['dmarc != pass', { auth: { ...baseInput().auth, dmarc: 'none' as AuthVerdict } }],
    ['trust: dkim_only', { trust: 'dkim_only' as TrustLevel }],
    ['trust: unverified', { trust: 'unverified' as TrustLevel }],
    ['trust: untrusted', { trust: 'untrusted' as TrustLevel }],
    ['alignment: mismatch', { senderAlignment: 'mismatch' as SenderAlignment }],
    ['alignment: unknown', { senderAlignment: 'unknown' as SenderAlignment }],
  ])('returns false for %s', (_label, overrides) => {
    expect(canForwardOtpMail({ ...baseInput(), ...overrides })).toBe(false);
  });
});

describe('isSuspiciousSender and classifyTrust matrices', () => {
  it('evaluates full trust x alignment matrix for isSuspiciousSender', () => {
    const trusts: TrustLevel[] = ['verified', 'dkim_only', 'unverified', 'untrusted'];
    const alignments: SenderAlignment[] = ['aligned', 'subdomain', 'mismatch', 'unknown'];

    for (const trust of trusts) {
      for (const alignment of alignments) {
        const expected =
          trust !== 'verified' || alignment === 'mismatch' || alignment === 'unknown';
        expect(isSuspiciousSender(trust, alignment)).toBe(expected);
      }
    }
  });

  it('classifies trust levels consistently', () => {
    expect(classifyTrust({ present: false, trusted: true, dmarc: 'pass', dkim: 'pass' })).toBe('untrusted');
    expect(classifyTrust({ present: true, trusted: false, dmarc: 'pass', dkim: 'pass' })).toBe('untrusted');
    expect(classifyTrust({ present: true, trusted: true, dmarc: 'pass', dkim: 'fail' })).toBe('verified');
    expect(classifyTrust({ present: true, trusted: true, dmarc: 'fail', dkim: 'pass' })).toBe('dkim_only');
    expect(classifyTrust({ present: true, trusted: true, dmarc: 'fail', dkim: 'fail' })).toBe('unverified');
  });
});
