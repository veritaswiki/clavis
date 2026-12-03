import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  API_PATHS,
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_POLL_INTERVAL_MS,
  ICON_VIEWBOX,
  OUTBOUND_MAIL_PROVIDERS,
  SHARED_ICON_PATHS,
  copyToClipboard,
  createKeyedAsyncQueue,
  detectOutboundMailProvider,
  getBrowserLocales,
  isOutboundMailCredential,
  prefersReducedMotion,
  renderSharedIconSvg,
  resolveSafeNextPath,
  stripUrlSchemeAndWww,
  translateCatalog,
  type Locale,
  type SharedIconName,
} from '../src/index';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('outbound mail provider detection', () => {
  it('detects Resend, Postmark, and SendGrid via exact hosts, wildcard domains, and service names', () => {
    expect(OUTBOUND_MAIL_PROVIDERS.map((p) => p.name)).toEqual(['Resend', 'Postmark', 'SendGrid']);

    expect(
      detectOutboundMailProvider({
        service: 'Mail Relay',
        allowedDomains: ['api.resend.com'],
        status: 'active',
      }),
    ).toMatchObject({ name: 'Resend', host: 'api.resend.com' });

    // Wildcard domain parity with worker mail-send
    expect(
      detectOutboundMailProvider({
        service: 'Custom Mailer',
        allowedDomains: ['*.resend.com'],
        status: 'active',
      }),
    ).toMatchObject({ name: 'Resend', url: 'https://api.resend.com/emails' });

    expect(
      isOutboundMailCredential({
        service: 'Custom Mailer',
        allowedDomains: ['*.postmarkapp.com'],
        status: 'active',
      }),
    ).toBe(true);

    expect(
      detectOutboundMailProvider({
        service: 'SendGrid Production',
        allowedDomains: ['mail.example.com'],
        status: 'active',
      }),
    ).toMatchObject({ name: 'SendGrid', host: 'api.sendgrid.com' });

    // Inactive credentials and non-mail providers are rejected
    expect(
      detectOutboundMailProvider({
        service: 'Resend',
        allowedDomains: ['api.resend.com'],
        status: 'paused',
      }),
    ).toBeNull();
    expect(
      isOutboundMailCredential({
        service: 'Resend',
        allowedDomains: ['api.resend.com'],
        status: 'revoked',
      }),
    ).toBe(false);
    expect(
      isOutboundMailCredential({
        service: 'OpenAI',
        allowedDomains: ['api.openai.com', '*.'],
        status: 'active',
      }),
    ).toBe(false);
  });
});

describe('resolveSafeNextPath', () => {
  it('accepts same-origin relative paths and rejects open-redirect or control-char payloads', () => {
    expect(resolveSafeNextPath('/mail?identity=abc#top')).toBe('/mail?identity=abc#top');
    expect(resolveSafeNextPath('/gateway')).toBe('/gateway');
    expect(resolveSafeNextPath(null)).toBe('/');
    expect(resolveSafeNextPath(undefined)).toBe('/');
    expect(resolveSafeNextPath('')).toBe('/');
    expect(resolveSafeNextPath('https://evil.example')).toBe('/');
    expect(resolveSafeNextPath('//evil.example/path')).toBe('/');
    expect(resolveSafeNextPath('/\\evil.example/path')).toBe('/');
    expect(resolveSafeNextPath('/mail\u0000evil')).toBe('/');
    expect(resolveSafeNextPath('/mail\r\nSet-Cookie: a=1')).toBe('/');
    expect(resolveSafeNextPath('/mail\n/evil')).toBe('/');
    expect(resolveSafeNextPath('/mail\tfoo')).toBe('/');
    expect(resolveSafeNextPath('/mail\u001fbar')).toBe('/');
    expect(resolveSafeNextPath('/mail\u007fbaz')).toBe('/');
  });
});

describe('createKeyedAsyncQueue', () => {
  it('serializes overlapping tasks per key, runs distinct keys concurrently, and isolates failures', async () => {
    const enqueue = createKeyedAsyncQueue();
    const events: string[] = [];

    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const p1 = enqueue('k1', async () => {
      events.push('k1:1:start');
      await firstGate;
      events.push('k1:1:end');
      return 'one';
    });

    const p2 = enqueue('k1', async () => {
      events.push('k1:2:fail');
      throw new Error('boom');
    });

    const p3 = enqueue('k1', async () => {
      events.push('k1:3:run');
      return 'three';
    });

    const otherKey = enqueue('k2', async () => {
      events.push('k2:1:run');
      return 'other';
    });

    // k2 finishes even while k1's first task is still blocked
    await expect(otherKey).resolves.toBe('other');
    expect(events).toEqual(['k1:1:start', 'k2:1:run']);

    releaseFirst();
    await expect(p1).resolves.toBe('one');
    await expect(p2).rejects.toThrow('boom');
    await expect(p3).resolves.toBe('three');
    expect(events).toEqual(['k1:1:start', 'k2:1:run', 'k1:1:end', 'k1:2:fail', 'k1:3:run']);
  });
});

describe('browser utilities & stateless i18n helpers', () => {
  it('handles prefersReducedMotion and stripUrlSchemeAndWww safely across runtimes', () => {
    expect(prefersReducedMotion()).toBe(false);
    vi.stubGlobal('window', {
      matchMedia: (q: string) => ({ matches: q === '(prefers-reduced-motion: reduce)' }),
    });
    expect(prefersReducedMotion()).toBe(true);

    expect(stripUrlSchemeAndWww('https://www.github.com/login')).toBe('github.com/login');
    expect(stripUrlSchemeAndWww('http://api.example.com')).toBe('api.example.com');
    expect(stripUrlSchemeAndWww('WWW.Example.org')).toBe('Example.org');
  });

  it('copies via navigator.clipboard and falls back to textarea execCommand when clipboard rejects', async () => {
    const writes: string[] = [];
    vi.stubGlobal('navigator', {
      clipboard: {
        writeText: async (text: string) => {
          writes.push(text);
        },
      },
    });
    await copyToClipboard('hello');
    expect(writes).toEqual(['hello']);

    // Simulate clipboard failure + textarea fallback
    let copiedValue = '';
    let removed = false;
    let selected = false;
    let execCmd = '';
    vi.stubGlobal('navigator', {
      clipboard: {
        writeText: async () => {
          throw new Error('NotAllowedError');
        },
      },
    });
    vi.stubGlobal('document', {
      body: {
        appendChild: (node: { value: string }) => {
          copiedValue = node.value;
        },
      },
      createElement: () => ({
        value: '',
        style: { position: '', opacity: '' },
        select: () => {
          selected = true;
        },
        remove: () => {
          removed = true;
        },
      }),
      execCommand: (cmd: string) => {
        execCmd = cmd;
        return true;
      },
    });
    await copyToClipboard('fallback-text');
    expect(copiedValue).toBe('fallback-text');
    expect(selected).toBe(true);
    expect(execCmd).toBe('copy');
    expect(removed).toBe(true);

    // Non-DOM runtime without clipboard throws clearly
    vi.stubGlobal('navigator', {});
    vi.stubGlobal('document', undefined);
    await expect(copyToClipboard('nope')).rejects.toThrow(/unavailable/i);
  });

  it('translates catalogs statelessly and collects browser locales with extra hints first', () => {
    const catalogs: Record<Locale, Record<'hello' | 'onlyEn', string>> = {
      en: { hello: 'Hello {{name}}', onlyEn: 'English only' },
      'zh-CN': { hello: '你好 {{name}}', onlyEn: '仅英文' },
      ja: { hello: 'こんにちは {{name}}', onlyEn: '英語のみ' },
      ko: { hello: '안녕 {{name}}', onlyEn: '영어만' },
      es: { hello: 'Hola {{name}}', onlyEn: 'Solo inglés' },
    };
    expect(translateCatalog(catalogs, 'zh-CN', 'hello', { name: 'Clavis' })).toBe('你好 Clavis');
    expect(translateCatalog(catalogs, 'en', 'onlyEn')).toBe('English only');

    vi.stubGlobal('navigator', { languages: ['ja-JP', 'en-US'], language: 'en-US' });
    expect(getBrowserLocales(['zh-CN', null, '  '])).toEqual(['zh-CN', 'ja-JP', 'en-US', 'en-US']);
    expect(getBrowserLocales()).toEqual(['ja-JP', 'en-US', 'en-US']);
  });
});

describe('shared icon definitions & API path/polling constants', () => {
  it('defines all canonical extension/web icons and renders exact overlay SVG strings', () => {
    const expectedIcons: SharedIconName[] = [
      'key',
      'lock',
      'unlock',
      'shield',
      'shieldOutline',
      'chrome',
      'copy',
      'check',
      'arrowUpRight',
      'refresh',
      'settings',
      'globe',
      'vault',
    ];
    expect(ICON_VIEWBOX).toBe('0 0 24 24');
    for (const name of expectedIcons) {
      expect(SHARED_ICON_PATHS[name].length).toBeGreaterThan(0);
    }

    expect(
      renderSharedIconSvg('shieldOutline', { size: 9, strokeWidth: 2.4, roundCaps: false }),
    ).toBe(
      '<svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><path d="M12 3 5 6v5.5c0 4.3 2.9 7.8 7 9.5 4.1-1.7 7-5.2 7-9.5V6l-7-3Z"/></svg>',
    );
    expect(renderSharedIconSvg('key', { size: 13, strokeWidth: 1.8 })).toBe(
      '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4"/><path d="M10.5 12.5 20 3m-4 0h4v4M15 8l2 2"/></svg>',
    );
  });

  it('exposes canonical gateway health/approval paths and polling defaults', () => {
    expect(API_PATHS.health).toBe('/api/v1/health');
    expect(API_PATHS.gatewayApprovalStatus('app/123')).toBe(
      '/api/v1/gateway/approvals/app%2F123/status',
    );
    expect(DEFAULT_APPROVAL_TIMEOUT_MS).toBe(120_000);
    expect(DEFAULT_POLL_INTERVAL_MS).toBe(1_500);
  });
});
