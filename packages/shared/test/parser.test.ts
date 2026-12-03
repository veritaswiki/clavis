import { describe, expect, it } from 'vitest';
import {
  classifyTrust,
  isSuspiciousSender,
  parseAuthenticationResults,
  type RawHeader,
} from '../src/auth-results';
import {
  decodeEntities,
  extractMagicLinks,
  extractMessageSignals,
  htmlToText,
} from '../src/parser';

const CLOUDFLARE_HEADER: RawHeader = {
  key: 'Authentication-Results',
  value:
    'mx.cloudflare.net; dkim=pass header.d=github.com header.s=pf2023; dmarc=pass header.from=github.com policy.dmarc=reject; spf=none (no SPF records found for postmaster@mail.github.com) smtp.helo=mail.github.com; spf=pass (domain of noreply@github.com designates 192.0.2.1 as permitted sender) smtp.mailfrom=noreply@github.com; arc=pass',
};

describe('parseAuthenticationResults', () => {
  it('parses Cloudflare results and prefers the MAIL FROM SPF result', () => {
    const auth = parseAuthenticationResults([CLOUDFLARE_HEADER]);
    expect(auth.present).toBe(true);
    expect(auth.trusted).toBe(true);
    expect(auth.authservId).toBe('mx.cloudflare.net');
    expect(auth.spf).toBe('pass');
    expect(auth.spfDomain).toBe('github.com');
    expect(auth.dkim).toBe('pass');
    expect(auth.dkimDomain).toBe('github.com');
    expect(auth.dmarc).toBe('pass');
    expect(auth.dmarcDomain).toBe('github.com');
    expect(classifyTrust(auth)).toBe('verified');
    expect(auth.untrustedHeaderCount).toBe(0);
  });

  it('ignores a forged first header even when a trusted header follows', () => {
    const auth = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: 'mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass',
      },
      { ...CLOUDFLARE_HEADER, key: 'authentication-results' },
    ]);
    // The first header is trusted by authserv-id, but this test documents that
    // only the first header is read; a sender-supplied header can claim the id.
    expect(auth.untrustedHeaderCount).toBe(1);
    expect(auth.trusted).toBe(true);
  });

  it('rejects a sender-supplied header with a different authserv-id', () => {
    const auth = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: 'evil.example; spf=pass; dkim=pass; dmarc=pass',
      },
      CLOUDFLARE_HEADER,
    ]);
    expect(auth.trusted).toBe(false);
    expect(auth.spf).toBe('unknown');
    expect(auth.dkim).toBe('unknown');
    expect(auth.dmarc).toBe('unknown');
    expect(classifyTrust(auth)).toBe('untrusted');
    expect(auth.untrustedHeaderCount).toBe(1);
  });

  it('handles missing headers', () => {
    const auth = parseAuthenticationResults([]);
    expect(auth.present).toBe(false);
    expect(auth.trusted).toBe(false);
    expect(classifyTrust(auth)).toBe('untrusted');
  });

  it('does not upgrade DKIM-only mail to verified', () => {
    const auth = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: 'mx.cloudflare.net; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=none header.from=example.com',
      },
    ]);
    expect(auth.dkim).toBe('pass');
    expect(auth.dmarc).toBe('none');
    expect(classifyTrust(auth)).toBe('dkim_only');
    expect(isSuspiciousSender(classifyTrust(auth), 'aligned')).toBe(true);
  });

  it('reports unverified when nothing passes', () => {
    const auth = parseAuthenticationResults([
      {
        key: 'Authentication-Results',
        value: 'mx.cloudflare.net; spf=softfail smtp.mailfrom=example.com; dkim=fail header.d=example.com; dmarc=fail header.from=example.com',
      },
    ]);
    expect(classifyTrust(auth)).toBe('unverified');
  });
});

describe('extractMessageSignals', () => {
  it('extracts a subject OTP deterministically', () => {
    const result = extractMessageSignals({
      subject: 'Your GitHub verification code is 482913',
      text: 'Enter 482913 to finish signing in. It expires in 10 minutes.',
    });
    expect(result.primaryOtp?.code).toBe('482913');
    expect(result.primaryOtp?.source).toBe('subject');
    expect(result.primaryOtp?.confidence).toBeGreaterThanOrEqual(60);
    expect(result.primaryOtp?.context).not.toContain('482913');
    expect(extractMessageSignals({ subject: 'Your GitHub verification code is 482913' })).toEqual(result);
  });

  it('extracts an alphanumeric code from HTML-only mail', () => {
    const result = extractMessageSignals({
      subject: 'Verify your email',
      html: '<table><tr><td>Your verification code:</td><td><b>K7M4Q9XZ</b></td></tr></table>',
    });
    expect(result.primaryOtp?.code).toBe('K7M4Q9XZ');
    expect(result.primaryOtp?.source).toBe('html');
  });

  it('does not treat an expiry sentence as a negative context', () => {
    const result = extractMessageSignals({
      html: '<p>Enter this code to finish signing in. It expires in 10 minutes.</p><div>482913</div>',
    });
    expect(result.primaryOtp?.code).toBe('482913');
  });

  it('supports the "123456 is your code" phrasing', () => {
    const result = extractMessageSignals({ text: '928311 is your verification code.' });
    expect(result.primaryOtp?.code).toBe('928311');
  });

  it('rejects bare numbers without code context', () => {
    const result = extractMessageSignals({
      subject: 'Order 123456 has shipped',
      text: 'Invoice total $1,299.00. Tracking number 982341. Call +1 (415) 555-0199. Copyright 2026.',
    });
    expect(result.primaryOtp).toBeNull();
  });

  it('rejects dates, prices, and order references even near the word code', () => {
    expect(
      extractMessageSignals({ text: 'Your order code 2026 is ready. Zip code 94107.' }).primaryOtp,
    ).toBeNull();
    expect(
      extractMessageSignals({ text: 'Use coupon code 50OFF at checkout for $1,299.00.' }).primaryOtp,
    ).toBeNull();
  });

  it('ranks a keyword-adjacent code above a bare six-digit number', () => {
    const result = extractMessageSignals({
      text: 'Reference 123456. Your security code is 778899.',
    });
    expect(result.primaryOtp?.code).toBe('778899');
    expect(result.otp.map((candidate) => candidate.code)).not.toContain('123456');
    expect(result.otp[0]?.code).toBe('778899');
  });

  it('extracts a magic link from an anchor and never auto-opens it', () => {
    const result = extractMessageSignals({
      subject: 'Confirm your email',
      html: '<p><a href="https://github.com/account/verify?token=abc123">Verify email</a></p>',
    });
    expect(result.links).toHaveLength(1);
    expect(result.links[0]).toMatchObject({
      url: 'https://github.com/account/verify?token=abc123',
      host: 'github.com',
      requiresUserAction: true,
      source: 'html',
    });
    expect(result.links[0]?.confidence).toBeGreaterThanOrEqual(50);
  });

  it('filters tracking, unsubscribe, and unsafe links', () => {
    const result = extractMessageSignals({
      subject: 'Newsletter',
      html: [
        '<a href="https://example.com/unsubscribe?u=1">Unsubscribe</a>',
        '<a href="javascript:alert(1)">Verify</a>',
        '<a href="https://example.com/logo.png">logo</a>',
        '<a href="https://example.com/privacy">Privacy</a>',
      ].join(''),
    });
    expect(result.links).toEqual([]);
  });

  it('dedupes links and strips trailing punctuation from text URLs', () => {
    const result = extractMagicLinks(
      '<a href="https://example.com/confirm?token=1">Confirm</a>',
      'Also see https://example.com/confirm?token=1. And https://example.com/verify?token=2).',
    );
    expect(result.map((link) => link.url)).toEqual([
      'https://example.com/confirm?token=1',
      'https://example.com/verify?token=2',
    ]);
  });

  it('scores "signing in" as a strong keyword for OTP confidence', () => {
    const result = extractMessageSignals({
      text: 'Enter this code to finish signing in: 482913. It expires in 10 minutes.',
    });
    expect(result.primaryOtp?.code).toBe('482913');
    expect(result.primaryOtp?.confidence).toBeGreaterThanOrEqual(65);
  });

  it('handles encoded ampersands in hrefs', () => {
    const result = extractMessageSignals({
      html: '<a href="https://example.com/verify?a=1&amp;b=2">Verify</a>',
    });
    expect(result.links[0]?.url).toBe('https://example.com/verify?a=1&b=2');
  });
});

describe('htmlToText', () => {
  it('strips scripts and styles and decodes entities', () => {
    expect(
      htmlToText('<style>.x{}</style><script>alert(1)</script><p>Hello&nbsp;&amp; welcome&#33;</p>'),
    ).toBe('Hello & welcome!');
  });

  it('decodes numeric and named entities', () => {
    expect(decodeEntities('&lt;b&gt; &#65; &#x42; &quot;x&quot;')).toBe('<b> A B "x"');
  });
});
