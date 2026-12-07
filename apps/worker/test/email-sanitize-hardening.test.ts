import { describe, expect, it } from 'vitest';
import { sanitizeEmailHtml } from '../src/email/sanitize';

function extractBody(doc: string): string {
  const match = /<body>([\s\S]*)<\/body>/i.exec(doc);
  return match ? match[1] : doc;
}

describe('sanitizeEmailHtml security hardening', () => {
  it('strips forged data-clavis-* attributes while preserving sanitized links', async () => {
    const html = [
      '<a data-clavis-href="javascript:alert(1)">forged-link</a>',
      '<a DATA-CLAVIS-HREF="javascript:alert(2)">forged-upper</a>',
      '<img data-clavis-blocked-src="javascript:alert(3)" alt="forged-img">',
      '<div data-clavis-internal="spoof">box</div>',
      '<a href="https://example.com/ok" data-clavis-href="javascript:alert(4)">safe-after</a>',
      '<a data-clavis-href="javascript:alert(5)" href="https://example.com/ok2">safe-before</a>',
    ].join('');

    const body = extractBody(await sanitizeEmailHtml(html));

    expect(body).not.toContain('javascript:');
    expect(body).not.toContain('data-clavis-blocked-src');
    expect(body).not.toContain('data-clavis-internal');
    expect(body).toContain('data-clavis-href="https://example.com/ok"');
    expect(body).toContain('data-clavis-href="https://example.com/ok2"');
  });

  it('rejects private, loopback, metadata, bare-IP, credentialed, and malformed image URLs', async () => {
    const blockedUrls = [
      'https://127.0.0.1/px.png',
      'https://169.254.169.254/a',
      'https://[::1]/x',
      'https://localhost/px.png',
      'https://metadata.google.internal/px.png',
      'https://8.8.8.8/px.png',
      'https://user:pass@cdn.example.com/a.png',
      'https://:pass@cdn.example.com/b.png',
      'https://[invalid/c.png',
      'https://cdn.example.com/a\nb.png',
    ];

    for (const allowRemoteImages of [false, true]) {
      for (const url of blockedUrls) {
        const body = extractBody(
          await sanitizeEmailHtml(`<img src="${url}" alt="t">`, { allowRemoteImages }),
        );
        expect(body).not.toContain('src=');
        expect(body).not.toContain('data-clavis-blocked-src');
      }
    }
  });

  it('handles safe remote image URLs according to allowRemoteImages', async () => {
    const html = '<img src="https://cdn.example.com/logo.png" alt="logo">';

    const blockedBody = extractBody(await sanitizeEmailHtml(html, { allowRemoteImages: false }));
    expect(blockedBody).not.toContain(' src=');
    expect(blockedBody).toContain('data-clavis-blocked-src="https://cdn.example.com/logo.png"');

    const allowedBody = extractBody(await sanitizeEmailHtml(html, { allowRemoteImages: true }));
    expect(allowedBody).toContain('src="https://cdn.example.com/logo.png"');
    expect(allowedBody).not.toContain('data-clavis-blocked-src');
  });

  it('rejects password-only credentials and control characters in href', async () => {
    const html = [
      '<a href="https://:pass@evil.example/">pw-only</a>',
      '<a href="https://user:pass@evil.example/">user-pw</a>',
      '<a href="https://evil.example/a\nb">ctrl</a>',
    ].join('');

    const body = extractBody(await sanitizeEmailHtml(html));
    expect(body).not.toContain('data-clavis-href');
    expect(body).not.toContain('evil.example');
  });

  it('clears CSS comment-obfuscated and fixed/sticky styles while preserving safe inline styles', async () => {
    const html = [
      '<div id="c1" style="background: u/**/rl(https://evil.example/px)">a</div>',
      '<div id="c2" style="background: url/*x*/(https://evil.example/px)">b</div>',
      '<div id="c3" style="position: fixed; inset: 0">c</div>',
      '<div id="c4" style="position: sticky; top: 0">d</div>',
      '<div id="c5" style="@im/**/port \'https://evil.example/x.css\'">e</div>',
      '<div id="c6" style="color: #333;\nmargin: 8px">f</div>',
      '<p id="ok" style="color: #333; margin: 8px">safe</p>',
    ].join('');

    const body = extractBody(await sanitizeEmailHtml(html));

    expect(body).not.toContain('evil.example');
    expect(body).not.toContain('position: fixed');
    expect(body).not.toContain('position: sticky');
    expect(body).toContain('<div id="c1">a</div>');
    expect(body).toContain('<div id="c2">b</div>');
    expect(body).toContain('<div id="c3">c</div>');
    expect(body).toContain('<div id="c4">d</div>');
    expect(body).toContain('<div id="c5">e</div>');
    expect(body).toContain('<div id="c6">f</div>');
    expect(body).toContain('<p id="ok" style="color: #333; margin: 8px">safe</p>');
  });

  it('removes noscript elements and drops dangerous form/popover/autofocus attributes', async () => {
    const html = [
      '<p>before</p>',
      '<noscript><img src="x" onerror="alert(1)"></noscript>',
      '<div form="f1" popover="auto" popovertarget="p1" autofocus>text</div>',
    ].join('');

    const body = extractBody(await sanitizeEmailHtml(html));

    expect(body).toContain('<p>before</p>');
    expect(body).not.toContain('noscript');
    expect(body).not.toContain('onerror');
    expect(body).not.toContain('alert(1)');
    expect(body).toContain('<div>text</div>');
  });
});
