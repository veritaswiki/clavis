import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_LOCALE,
  SUPPORTED_LOCALES,
  extractPlaceholderNames,
  type IdentityDTO,
  type Locale,
  type MailSummaryDTO,
} from '@clavis/shared';
import {
  CONTENT_FALLBACK_EN,
  CONTENT_TRANSLATION_KEYS,
  EXT_CATALOGS,
  buildContentStrings,
  resolveExtensionLocale,
  statusLabelExt,
  translateExt,
  trustLabelExt,
  type ExtensionTranslationKey,
} from '../src/i18n/index';
import { createContentTranslator } from '../src/i18n/content';
import {
  INITIAL_OVERLAY_STATE,
  renderOverlayBody,
  renderOverlayHeaderMarkup,
} from '../src/overlay/templates';

describe('extension i18n catalogs and overlay rendering', () => {
  const originalChrome = (globalThis as { chrome?: unknown }).chrome;

  afterEach(() => {
    vi.unstubAllGlobals();
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: unknown }).chrome = originalChrome;
    }
  });

  it('maintains strict key, placeholder, and non-empty parity across all 5 locales', () => {
    const enCatalog = EXT_CATALOGS[DEFAULT_LOCALE];
    const enKeys = Object.keys(enCatalog).sort() as ExtensionTranslationKey[];
    expect(enKeys.length).toBeGreaterThan(80);

    for (const locale of SUPPORTED_LOCALES) {
      const catalog = EXT_CATALOGS[locale];
      expect(Object.keys(catalog).sort()).toEqual(enKeys);

      for (const key of enKeys) {
        const value = catalog[key];
        expect(value.trim().length, `${locale}:${key} must not be empty`).toBeGreaterThan(0);
        expect(
          extractPlaceholderNames(value),
          `${locale}:${key} placeholder mismatch`,
        ).toEqual(extractPlaceholderNames(enCatalog[key]));
      }
    }
  });

  it('resolves browser/extension locale automatically and respects explicit overrides', () => {
    (globalThis as { chrome?: unknown }).chrome = {
      i18n: { getUILanguage: () => 'ja-JP' },
    };
    expect(resolveExtensionLocale('auto')).toBe('ja');
    expect(resolveExtensionLocale('ko')).toBe('ko');
    expect(resolveExtensionLocale('zh-CN')).toBe('zh-CN');

    (globalThis as { chrome?: unknown }).chrome = {
      i18n: { getUILanguage: () => 'zh_CN' },
    };
    expect(resolveExtensionLocale('auto')).toBe('zh-CN');

    // Falls back to navigator.languages via @clavis/shared getBrowserLocales when chrome.i18n is absent or unsupported
    (globalThis as { chrome?: unknown }).chrome = {
      i18n: { getUILanguage: () => 'fr-FR' },
    };
    vi.stubGlobal('navigator', { languages: ['de-DE', 'es-419'], language: 'de-DE' });
    expect(resolveExtensionLocale('auto')).toBe('es');

    delete (globalThis as { chrome?: unknown }).chrome;
    vi.stubGlobal('navigator', { languages: ['ko-KR', 'en-US'], language: 'ko-KR' });
    expect(resolveExtensionLocale('auto')).toBe('ko');
  });

  it('has zero orphan keys in apps/extension/src/i18n/en.ts (every key is referenced in src/**)', () => {
    const srcRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../src');
    const catalogFileRe = /[\\/]i18n[\\/](?:en|es|ja|ko|zh-CN)\.ts$/;
    const sourceFiles: string[] = [];

    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry);
        if (statSync(full).isDirectory()) {
          walk(full);
        } else if (/\.(ts|tsx)$/.test(full) && !catalogFileRe.test(full)) {
          sourceFiles.push(full);
        }
      }
    };

    walk(srcRoot);
    expect(sourceFiles.length).toBeGreaterThan(15);

    const corpus = sourceFiles.map((file) => readFileSync(file, 'utf8')).join('\n');
    const enKeys = Object.keys(EXT_CATALOGS[DEFAULT_LOCALE]) as ExtensionTranslationKey[];
    const orphanKeys = enKeys.filter(
      (key) =>
        !corpus.includes(`'${key}'`) &&
        !corpus.includes(`"${key}"`) &&
        !corpus.includes(`\`${key}\``),
    );
    expect(orphanKeys).toEqual([]);
  });

  it('renders localized overlay markup cleanly across zh-CN, ja, ko, and es', () => {
    const identity: IdentityDTO = {
      id: 'id-1',
      label: 'Example',
      site: 'example.com',
      origin: 'https://example.com',
      registrableDomain: 'example.com',
      alias: 'ex.abc@clavis.test',
      status: 'active',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      messageCount: 1,
      lastReceivedAt: null,
      vaultItemCount: 0,
    };
    const mail: MailSummaryDTO = {
      id: 'm-1',
      identityId: 'id-1',
      receivedAt: '2026-01-01T00:00:00.000Z',
      from: { name: 'Acme', address: 'noreply@acme.test' },
      to: identity.alias,
      subject: 'Your code',
      snippet: 'Code 654321',
      trust: 'verified',
      senderAlignment: 'aligned',
      auth: {
        present: true,
        trusted: true,
        authservId: 'mx.cloudflare.net',
        spf: 'pass',
        spfDomain: 'acme.test',
        dkim: 'pass',
        dkimDomain: 'acme.test',
        dmarc: 'pass',
        dmarcDomain: 'acme.test',
        untrustedHeaderCount: 0,
        raw: null,
      },
      otp: { code: '654321', confidence: 95 },
      linkCount: 0,
      links: [],
      readAt: null,
      archivedAt: null,
      hasHtml: false,
      attachmentCount: 0,
    };
    const fakeInput = {} as HTMLInputElement;

    const expectations: Array<{ locale: Locale; idleTitle: string; otpTitle: string; trust: string }> = [
      { locale: 'en', idleTitle: 'Continue with Clavis', otpTitle: 'Verification code received', trust: 'Sender verified' },
      { locale: 'zh-CN', idleTitle: '使用 Clavis 继续', otpTitle: '已收到验证码', trust: '发件人已验证' },
      { locale: 'ja', idleTitle: 'Clavis で続行', otpTitle: '認証コードを受信しました', trust: '送信元を確認済み' },
      { locale: 'ko', idleTitle: 'Clavis로 계속하기', otpTitle: '인증 코드 수신됨', trust: '발신자 확인됨' },
      { locale: 'es', idleTitle: 'Continuar con Clavis', otpTitle: 'Código de verificación recibido', trust: 'Remitente verificado' },
    ];

    for (const item of expectations) {
      const contentStrings = buildContentStrings(item.locale);
      const t = createContentTranslator(contentStrings);
      const header = renderOverlayHeaderMarkup(t);
      expect(header).toContain(translateExt(item.locale, 'overlay.minimizeAria'));

      const idle = renderOverlayBody({
        state: { ...INITIAL_OVERLAY_STATE, phase: 'idle' },
        fields: { email: fakeInput, secret: null, otp: null },
        hostname: 'example.com',
        copilotMode: false,
        copiedAction: null,
        t,
      });
      expect(idle).toContain(item.idleTitle);
      expect(idle).toContain('<span class="mono">example.com</span>');

      const otp = renderOverlayBody({
        state: { ...INITIAL_OVERLAY_STATE, phase: 'otp', identity, message: mail },
        fields: { email: null, secret: null, otp: fakeInput },
        hostname: 'example.com',
        copilotMode: false,
        copiedAction: null,
        t,
      });
      expect(otp).toContain(item.otpTitle);
      expect(otp).toContain(item.trust);
      expect(trustLabelExt(item.locale, 'verified')).toBe(item.trust);
      expect(statusLabelExt(item.locale, 'active')).toBe(
        translateExt(item.locale, 'common.statusActive'),
      );
    }
  });

  it('keeps CONTENT_FALLBACK_EN and buildContentStrings strictly in sync with EXT_CATALOGS', () => {
    expect(new Set(CONTENT_TRANSLATION_KEYS).size).toBe(CONTENT_TRANSLATION_KEYS.length);
    for (const [key, fallbackVal] of Object.entries(CONTENT_FALLBACK_EN)) {
      expect(CONTENT_TRANSLATION_KEYS).toContain(key);
      expect(fallbackVal).toBe(EXT_CATALOGS[DEFAULT_LOCALE][key as ExtensionTranslationKey]);
    }
    for (const locale of SUPPORTED_LOCALES) {
      const subset = buildContentStrings(locale);
      expect(Object.keys(subset).sort()).toEqual([...CONTENT_TRANSLATION_KEYS].sort());
      for (const key of CONTENT_TRANSLATION_KEYS) {
        expect(subset[key]).toBe(EXT_CATALOGS[locale][key]);
      }
    }
  });
});
