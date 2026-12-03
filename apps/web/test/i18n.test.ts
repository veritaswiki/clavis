import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  SUPPORTED_LOCALES,
  extractPlaceholderNames,
  type Locale,
} from '@clavis/shared';
import {
  WEB_EN_CATALOG,
  getLoadedWebCatalog,
  isWebLocaleLoaded,
  loadWebLocale,
  preloadAllWebLocales,
  resetLoadedWebCatalogsForTest,
  setLoadedWebCatalog,
  translateWeb,
  type WebCatalog,
  type WebTranslationKey,
} from '../src/i18n';
import { WEB_COMMON_EN } from '../src/i18n/locales/en/common';
import { WEB_GATEWAY_EN } from '../src/i18n/locales/en/gateway';
import { WEB_VAULT_EN } from '../src/i18n/locales/en/vault';
import { WEB_WORKSPACE_EN } from '../src/i18n/locales/en/workspace';
import {
  I18nProvider,
  LOCALE_STORAGE_KEY,
  applyLocaleToDom,
  resolveInitialWebLocale,
  useI18n,
} from '../src/lib/i18n';
import {
  formatCount,
  formatDate,
  formatDateTime,
  formatRelative,
  formatTime,
  statusLabel,
  trustLabel,
} from '../src/lib/format';
import { LanguageControl } from '../src/components/language-control';

function stubBrowserEnv(opts: {
  stored?: string | null;
  languages?: readonly string[];
  language?: string;
}) {
  const store = new Map<string, string>();
  if (opts.stored !== undefined && opts.stored !== null) {
    store.set(LOCALE_STORAGE_KEY, opts.stored);
  }
  const storage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
  const docEl = { lang: 'en' };
  vi.stubGlobal('window', { localStorage: storage });
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('navigator', {
    languages: opts.languages ?? (opts.language ? [opts.language] : []),
    language: opts.language ?? opts.languages?.[0] ?? 'en-US',
  });
  vi.stubGlobal('document', { documentElement: docEl });
  return { store, docEl };
}

afterEach(() => {
  vi.unstubAllGlobals();
  applyLocaleToDom('en');
});

describe('async web locale lazy-loading', () => {
  it('keeps en loaded synchronously, falls back to en before dynamic load, and loads target locales on demand', async () => {
    resetLoadedWebCatalogsForTest();
    expect(isWebLocaleLoaded('en')).toBe(true);
    expect(isWebLocaleLoaded('zh-CN')).toBe(false);
    expect(isWebLocaleLoaded('ja')).toBe(false);

    // Unloaded non-English locale cleanly falls back to synchronous English strings (never raw keys)
    expect(translateWeb('zh-CN', 'gw.title')).toBe(WEB_EN_CATALOG['gw.title']);

    // Concurrent calls to loadWebLocale deduplicate and populate the cache
    const [first, second] = await Promise.all([loadWebLocale('zh-CN'), loadWebLocale('zh-CN')]);
    expect(first).toBe(second);
    expect(isWebLocaleLoaded('zh-CN')).toBe(true);
    expect(isWebLocaleLoaded('ja')).toBe(false);
    expect(getLoadedWebCatalog('zh-CN')).toBe(first);
    expect(translateWeb('zh-CN', 'gw.title')).toBe('AI 托管网关');

    // Manual catalog injection works deterministically for SSR/test harnesses
    const customCatalog: WebCatalog = { ...WEB_EN_CATALOG, 'gw.title': 'Injected Gateway' };
    setLoadedWebCatalog('es', customCatalog);
    expect(isWebLocaleLoaded('es')).toBe(true);
    expect(translateWeb('es', 'gw.title')).toBe('Injected Gateway');

    // Restore clean dynamic catalogs
    resetLoadedWebCatalogsForTest();
    await preloadAllWebLocales();
    expect(translateWeb('es', 'gw.title')).toBe('Pasarela de custodia IA');
  });
});

describe('web i18n catalog parity', () => {
  let catalogs: Readonly<Record<Locale, WebCatalog>>;
  const enKeys = Object.keys(WEB_EN_CATALOG).sort() as WebTranslationKey[];

  beforeAll(async () => {
    catalogs = await preloadAllWebLocales();
  });

  it('has identical key sets across all 5 locales', () => {
    expect(enKeys.length).toBeGreaterThan(250);
    for (const locale of SUPPORTED_LOCALES) {
      const keys = Object.keys(catalogs[locale]).sort();
      expect(keys, `key mismatch for locale ${locale}`).toEqual(enKeys);
    }
  });

  it('has non-empty strings and matching {{placeholders}} for every key in every locale', () => {
    for (const key of enKeys) {
      const expectedPlaceholders = extractPlaceholderNames(catalogs.en[key]);
      for (const locale of SUPPORTED_LOCALES) {
        const value = catalogs[locale][key];
        expect(value.trim().length, `empty value for ${locale}:${key}`).toBeGreaterThan(0);
        expect(
          extractPlaceholderNames(value),
          `placeholder mismatch for ${locale}:${key}`,
        ).toEqual(expectedPlaceholders);
      }
    }
  });

  it('translates core UI strings distinctly in non-English locales', () => {
    const sampleKeys: WebTranslationKey[] = [
      'nav.overview',
      'nav.vault',
      'nav.settings',
      'login.submit',
      'mx.step3',
      'gw.title',
      'gwSvc.exportVarlock',
      'gwCred.pathPolicyHeading',
      'gwCred.authAwsSigV4',
      'gwVarlock.title',
      'customDomain.title',
      'audit.settings.custom_domain_updated',
    ];
    for (const locale of SUPPORTED_LOCALES.filter((l) => l !== 'en')) {
      for (const key of sampleKeys) {
        expect(
          catalogs[locale][key],
          `${locale}:${key} should be translated`,
        ).not.toBe(catalogs.en[key]);
      }
    }
  });

  it('keeps all 4 web locale namespaces (common, workspace, vault, gateway) free of dead/orphan keys', () => {
    const srcRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../src');
    const sourceFiles: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        const full = join(dir, entry);
        if (statSync(full).isDirectory()) {
          if (full.endsWith('i18n/locales')) continue;
          walk(full);
        } else if (/\.(ts|tsx)$/.test(full)) {
          sourceFiles.push(full);
        }
      }
    };
    walk(srcRoot);
    const corpus = sourceFiles.map((f) => readFileSync(f, 'utf8')).join('\n');
    const namespaces = {
      common: WEB_COMMON_EN,
      workspace: WEB_WORKSPACE_EN,
      vault: WEB_VAULT_EN,
      gateway: WEB_GATEWAY_EN,
    } as const;
    for (const [ns, catalog] of Object.entries(namespaces)) {
      const orphanKeys = Object.keys(catalog).filter((key) => !corpus.includes(key));
      expect(orphanKeys, `orphan keys in ${ns}.ts`).toEqual([]);
    }
  });
});

describe('web locale resolution, persistence, and provider rendering', () => {
  beforeAll(async () => {
    await preloadAllWebLocales();
  });

  it('resolves stored preference before browser languages and falls back to en', () => {
    stubBrowserEnv({ stored: 'ja', languages: ['es-ES', 'en-US'] });
    expect(resolveInitialWebLocale()).toBe('ja');

    stubBrowserEnv({ stored: null, languages: ['fr-FR', 'zh-Hans-SG', 'en-US'] });
    expect(resolveInitialWebLocale()).toBe('zh-CN');

    stubBrowserEnv({ stored: null, languages: ['ko-KR'] });
    expect(resolveInitialWebLocale()).toBe('ko');

    stubBrowserEnv({ stored: null, languages: ['es-419'] });
    expect(resolveInitialWebLocale()).toBe('es');

    stubBrowserEnv({ stored: null, languages: ['de-DE', 'zh-TW'] });
    expect(resolveInitialWebLocale()).toBe('en');

    stubBrowserEnv({ stored: 'invalid-locale', languages: ['ja-JP'] });
    expect(resolveInitialWebLocale()).toBe('ja');
  });

  it('applies active locale to documentElement.lang', () => {
    const { docEl } = stubBrowserEnv({ stored: null, languages: ['en-US'] });
    applyLocaleToDom('zh-CN');
    expect(docEl.lang).toBe('zh-CN');
  });

  it('renders I18nProvider + LanguageControl in every supported locale', () => {
    function Probe() {
      const { locale, t } = useI18n();
      return createElement(
        'div',
        { 'data-locale': locale },
        createElement('h1', null, t('gw.title')),
        createElement(LanguageControl),
      );
    }

    const expectedHeadings: Record<Locale, string> = {
      en: 'AI Custody Gateway',
      'zh-CN': 'AI 托管网关',
      ja: 'AI カストディゲートウェイ',
      ko: 'AI 커스터디 게이트웨이',
      es: 'Pasarela de custodia IA',
    };

    for (const locale of SUPPORTED_LOCALES) {
      stubBrowserEnv({ stored: locale });
      const html = renderToStaticMarkup(createElement(I18nProvider, null, createElement(Probe)));
      expect(html).toContain(`data-locale="${locale}"`);
      expect(html).toContain(expectedHeadings[locale]);
    }
  });
});

describe('locale-aware formatting helpers', () => {
  beforeAll(async () => {
    await preloadAllWebLocales();
  });

  it('formats dates, times, relative labels, status, trust, and counts per locale', () => {
    const sampleIso = '2026-06-15T14:30:00.000Z';
    const fiveMinAgo = new Date(Date.now() - 5 * 60_000).toISOString();

    for (const locale of SUPPORTED_LOCALES) {
      expect(formatDate(sampleIso, locale)).not.toBe('—');
      expect(formatDateTime(sampleIso, locale)).not.toBe('—');
      expect(formatTime(sampleIso, locale)).not.toBe('—');
      expect(formatCount(12_345, locale).length).toBeGreaterThan(0);
      expect(formatRelative(null, locale)).toBe(translateWeb(locale, 'time.never'));
      expect(formatRelative(fiveMinAgo, locale)).toBe(
        translateWeb(locale, 'time.minutesAgo', { n: 5 }),
      );
      expect(statusLabel('active', locale)).toBe(translateWeb(locale, 'common.active'));
      expect(statusLabel('paused', locale)).toBe(translateWeb(locale, 'common.paused'));
      expect(trustLabel('verified', locale)).toBe(translateWeb(locale, 'trust.verified'));
      expect(trustLabel('untrusted', locale)).toBe(translateWeb(locale, 'trust.untrusted'));
    }
  });
});
