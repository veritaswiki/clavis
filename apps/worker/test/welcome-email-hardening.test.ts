import { describe, expect, it, vi } from 'vitest';
import { base64ToBytes } from '@clavis/shared';
import type { Env } from '../src/env';
import {
  buildWelcomeHandoverEmail,
  sendWelcomeHandoverEmail,
  type WelcomeHandoverInput,
} from '../src/email/welcome';

const BASE_INPUT: WelcomeHandoverInput = {
  to: 'owner@example.com',
  fromDomain: 'clavis.example.com',
  consoleUrl: 'https://console.clavis.example.com',
  adminEmail: 'admin@clavis.example.com',
  initialPassword: 'Init#Pass!2026',
  mailDomain: 'mail.clavis.example.com',
  vaultInitialized: false,
};

function decodeBase64Utf8(b64: string): string {
  return new TextDecoder().decode(base64ToBytes(b64.replace(/\r\n/g, '')));
}

function parseMimeEmail(raw: string): {
  headerBlock: string;
  headerLines: string[];
  textBase64: string;
  htmlBase64: string;
  textBody: string;
  htmlBody: string;
} {
  const separatorIndex = raw.indexOf('\r\n\r\n');
  expect(separatorIndex).toBeGreaterThan(0);

  const headerBlock = raw.slice(0, separatorIndex);
  const headerLines = headerBlock.split('\r\n');
  const boundaryMatch = headerBlock.match(/boundary="(clavis-handover-[^"]+)"/);
  expect(boundaryMatch).not.toBeNull();

  const boundary = boundaryMatch![1]!;
  const body = raw.slice(separatorIndex + 4);
  const parts = body.split(`--${boundary}`).slice(1, 3);
  expect(parts).toHaveLength(2);

  const extractBase64 = (part: string, expectedType: string): string => {
    const partSep = part.indexOf('\r\n\r\n');
    expect(partSep).toBeGreaterThan(0);
    const partHeaders = part.slice(0, partSep);
    expect(partHeaders).toContain(`Content-Type: ${expectedType}; charset="utf-8"`);
    expect(partHeaders).toContain('Content-Transfer-Encoding: base64');
    return part.slice(partSep + 4).trim();
  };

  const textBase64 = extractBase64(parts[0]!, 'text/plain');
  const htmlBase64 = extractBase64(parts[1]!, 'text/html');

  return {
    headerBlock,
    headerLines,
    textBase64,
    htmlBase64,
    textBody: decodeBase64Utf8(textBase64),
    htmlBody: decodeBase64Utf8(htmlBase64),
  };
}

function extractHrefs(html: string): string[] {
  return Array.from(html.matchAll(/href="([^"]*)"/g), (m) => m[1]!);
}

describe('buildWelcomeHandoverEmail hardening', () => {
  it('strips CRLF and addr-spec breakout chars across header-adjacent fields', () => {
    const built = buildWelcomeHandoverEmail({
      ...BASE_INPUT,
      to: 'owner@example.com>\r\nBcc: evil@example.org',
      fromDomain: 'Clavis.Example.COM>\r\nX-Injected: 1',
      mailDomain: 'mail.example.com\nCc: spy@example.org',
      adminEmail: 'admin@example.com\r\nReply-To: phish@example.org',
      consoleUrl: 'https://console.example.com\r\nX-Url-Header: injected',
    });

    expect(built.from).not.toMatch(/[\r\n<>\s]/);
    expect(built.to).not.toMatch(/[\r\n<>\s]/);
    expect(built.subject).not.toMatch(/[\r\n]/);

    const { headerBlock, headerLines } = parseMimeEmail(built.raw);
    expect(headerLines).toHaveLength(7);
    expect(headerLines.map((line) => line.split(':')[0])).toEqual([
      'From',
      'To',
      'Subject',
      'Date',
      'Message-ID',
      'MIME-Version',
      'Content-Type',
    ]);
    expect(headerBlock).not.toMatch(/^(Bcc|Cc|Reply-To|X-Injected|X-Url-Header):/im);
  });

  it('escapes HTML/XSS payloads and neutralizes non-http(s) href protocols', () => {
    const built = buildWelcomeHandoverEmail({
      ...BASE_INPUT,
      initialPassword: '"><script>alert(1)</script>',
      adminEmail: 'admin+<img src=x onerror=alert(2)>@example.com',
      mailDomain: '<b>mail.example.com</b>',
      consoleUrl: 'javascript:alert("xss")',
    });

    const { htmlBody } = parseMimeEmail(built.raw);
    expect(htmlBody).toContain('<html lang="en">');
    expect(htmlBody).toContain('Admin Credentials');
    expect(htmlBody).not.toContain('<script>');
    expect(htmlBody).not.toContain('<img src=x');
    expect(htmlBody).not.toContain('<b>mail.example.com</b>');
    expect(htmlBody).toContain('&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(htmlBody).toContain('&lt;img src=x onerror=alert(2)&gt;');
    expect(htmlBody).toContain('&lt;b&gt;mail.example.com&lt;/b&gt;');

    expect(extractHrefs(htmlBody)).toEqual(['#', '#']);
  });

  it('neutralizes data: URLs in href while preserving valid https: links', () => {
    const dataBuilt = buildWelcomeHandoverEmail({
      ...BASE_INPUT,
      consoleUrl: 'data:text/html,<script>alert(1)</script>',
    });
    const dataParsed = parseMimeEmail(dataBuilt.raw);
    expect(extractHrefs(dataParsed.htmlBody)).toEqual(['#', '#']);
    expect(dataParsed.htmlBody).not.toContain('<script>');

    const httpsBuilt = buildWelcomeHandoverEmail(BASE_INPUT);
    const httpsParsed = parseMimeEmail(httpsBuilt.raw);
    expect(extractHrefs(httpsParsed.htmlBody)).toEqual([
      'https://console.clavis.example.com',
      'https://console.clavis.example.com/login',
    ]);
  });

  it('renders vaultInitialized true/false copy, falls back mailDomain, and wraps base64 <= 76 chars', () => {
    const initTrue = buildWelcomeHandoverEmail({
      ...BASE_INPUT,
      fromDomain: 'UPPER.Example.COM',
      mailDomain: null,
      vaultInitialized: true,
    });
    expect(initTrue.from).toBe('noreply@upper.example.com');
    expect(initTrue.subject).toContain('(upper.example.com)');

    const parsedTrue = parseMimeEmail(initTrue.raw);
    expect(parsedTrue.textBody).toContain('Vault is already initialized');
    expect(parsedTrue.htmlBody).toContain('Vault is already initialized');
    for (const line of [...parsedTrue.textBase64.split('\r\n'), ...parsedTrue.htmlBase64.split('\r\n')]) {
      expect(line.length).toBeLessThanOrEqual(76);
    }

    const parsedFalse = parseMimeEmail(buildWelcomeHandoverEmail(BASE_INPUT).raw);
    expect(parsedFalse.textBody).toContain('passphrase is never transmitted by email');
    expect(parsedFalse.htmlBody).toContain('passphrase is never transmitted by email');
  });
});

describe('sendWelcomeHandoverEmail hardening', () => {
  it('returns error result without throwing when SEND_EMAIL binding is missing', async () => {
    const res = await sendWelcomeHandoverEmail({} as Pick<Env, 'SEND_EMAIL'>, BASE_INPUT);
    expect(res).toMatchObject({
      attempted: true,
      sent: false,
      to: 'owner@example.com',
      from: 'noreply@clavis.example.com',
    });
    expect(res.error).toContain('SEND_EMAIL');
  });

  it('returns sent: true when SEND_EMAIL.send resolves', async () => {
    const send = vi.fn(async () => undefined);
    const res = await sendWelcomeHandoverEmail(
      { SEND_EMAIL: { send } } as unknown as Pick<Env, 'SEND_EMAIL'>,
      BASE_INPUT,
    );
    expect(send).toHaveBeenCalledTimes(1);
    expect(res).toEqual({
      attempted: true,
      sent: true,
      to: 'owner@example.com',
      from: 'noreply@clavis.example.com',
    });
  });

  it('never throws when SEND_EMAIL.send rejects with Error or non-Error values', async () => {
    const errRes = await sendWelcomeHandoverEmail(
      { SEND_EMAIL: { send: vi.fn(async () => { throw new Error('quota exceeded'); }) } } as unknown as Pick<Env, 'SEND_EMAIL'>,
      BASE_INPUT,
    );
    expect(errRes.sent).toBe(false);
    expect(errRes.error).toBe('quota exceeded');

    const strRes = await sendWelcomeHandoverEmail(
      { SEND_EMAIL: { send: vi.fn(async () => { throw 'raw-string-failure'; }) } } as unknown as Pick<Env, 'SEND_EMAIL'>,
      BASE_INPUT,
    );
    expect(strRes.sent).toBe(false);
    expect(strRes.error).toBe('raw-string-failure');
  });
});
