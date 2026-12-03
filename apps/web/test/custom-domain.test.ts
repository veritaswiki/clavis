import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { SUPPORTED_LOCALES, type CustomDomainSettingsDTO, type Locale } from '@clavis/shared';
import {
  CUSTOM_DOMAIN_COPY,
  CustomDomainCard,
  deriveCustomDomainViewState,
  getCustomDomainCopy,
} from '../src/components/custom-domain-card';
import { preloadAllWebLocales, translateWeb } from '../src/i18n';
import { api } from '../src/lib/api';
import { I18nProvider, LOCALE_STORAGE_KEY } from '../src/lib/i18n';
import { SessionProvider } from '../src/lib/session';
import { ToastProvider } from '../src/lib/toast';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function makeSettings(overrides: Partial<CustomDomainSettingsDTO> = {}): CustomDomainSettingsDTO {
  return {
    customDomain: null,
    customOrigin: null,
    source: null,
    envDomain: null,
    currentHost: 'clavis.demo.workers.dev',
    currentOrigin: 'https://clavis.demo.workers.dev',
    onWorkersDev: true,
    activeOnCurrentHost: false,
    status: 'unconfigured',
    mailDomain: 'example.com',
    mailDomainMxOk: true,
    deployCommand: 'pnpm run deploy -- --mail-domain example.com',
    verification: null,
    ...overrides,
  };
}

describe('CustomDomainCard view state & validation', () => {
  it('shows workers.dev badge and enables save/verify when a valid draft is entered', () => {
    const base = makeSettings();
    const emptyView = deriveCustomDomainViewState(base, '');
    expect(emptyView.statusBadge).toEqual({
      tone: 'neutral',
      label: CUSTOM_DOMAIN_COPY.badgeWorkersDev,
      active: false,
      pending: false,
    });
    expect(emptyView.canSave).toBe(false);
    expect(emptyView.canVerify).toBe(false);
    expect(emptyView.deployCommand).toBe(
      'pnpm run deploy -- --domain clavis.example.com --mail-domain example.com',
    );

    const typed = deriveCustomDomainViewState(base, '  Vault.Example.COM ');
    expect(typed.validationError).toBeNull();
    expect(typed.canSave).toBe(true);
    expect(typed.canVerify).toBe(true);
    expect(typed.deployCommand).toBe(
      'pnpm run deploy -- --domain vault.example.com --mail-domain example.com',
    );
  });

  it('flags invalid domain drafts and blocks save/verify', () => {
    const base = makeSettings();
    for (const bad of [
      'https://clavis.example.com',
      '*.example.com',
      '127.0.0.1',
      'clavis.demo.workers.dev',
      'clavis.example.com:8443',
    ]) {
      const view = deriveCustomDomainViewState(base, bad);
      expect(view.validationError, `expected validation error for "${bad}"`).toBeTruthy();
      expect(view.canSave).toBe(false);
      expect(view.canVerify).toBe(false);
    }
  });

  it('distinguishes Bound & Active vs Pending DNS / Binding states', () => {
    const pending = makeSettings({
      customDomain: 'clavis.example.com',
      customOrigin: 'https://clavis.example.com',
      source: 'settings',
      status: 'pending',
    });
    const pendingView = deriveCustomDomainViewState(pending, 'clavis.example.com');
    expect(pendingView.statusBadge.tone).toBe('amber');
    expect(pendingView.statusBadge.label).toBe(CUSTOM_DOMAIN_COPY.badgePending);
    expect(pendingView.canSave).toBe(false);
    expect(pendingView.canVerify).toBe(true);

    const active = makeSettings({
      customDomain: 'clavis.example.com',
      customOrigin: 'https://clavis.example.com',
      source: 'env',
      currentHost: 'clavis.example.com',
      currentOrigin: 'https://clavis.example.com',
      onWorkersDev: false,
      activeOnCurrentHost: true,
      status: 'active',
    });
    const activeView = deriveCustomDomainViewState(active, 'clavis.example.com');
    expect(activeView.statusBadge.tone).toBe('green');
    expect(activeView.statusBadge.label).toBe(CUSTOM_DOMAIN_COPY.badgeActive);
  });
});

describe('web api custom domain endpoints', () => {
  it('calls GET, PUT, and POST verify on /api/v1/settings/domain', async () => {
    const calls: Array<{ url: string; method: string; body?: string }> = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        calls.push({
          url: String(url),
          method: init?.method ?? 'GET',
          body: typeof init?.body === 'string' ? init.body : undefined,
        });
        return new Response(JSON.stringify(makeSettings()), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }),
    );

    await api.getDomainSettings();
    await api.updateCustomDomain('clavis.example.com');
    await api.verifyCustomDomain('clavis.example.com');

    expect(calls).toEqual([
      { url: '/api/v1/settings/domain', method: 'GET', body: undefined },
      {
        url: '/api/v1/settings/domain',
        method: 'PUT',
        body: JSON.stringify({ customDomain: 'clavis.example.com' }),
      },
      {
        url: '/api/v1/settings/domain/verify',
        method: 'POST',
        body: JSON.stringify({ customDomain: 'clavis.example.com' }),
      },
    ]);
  });
});

describe('CustomDomainCard i18n across all 5 locales', () => {
  beforeAll(async () => {
    await preloadAllWebLocales();
  });

  it('derives localized badge labels and renders translated CustomDomainCard headings', () => {
    const expectedTitles: Record<Locale, string> = {
      en: 'Custom app domain',
      'zh-CN': '自定义应用域名',
      ja: 'カスタムアプリドメイン',
      ko: '사용자 지정 앱 도메인',
      es: 'Dominio de aplicación personalizado',
    };

    const pending = makeSettings({
      customDomain: 'clavis.example.com',
      customOrigin: 'https://clavis.example.com',
      source: 'settings',
      status: 'pending',
    });

    for (const locale of SUPPORTED_LOCALES) {
      const copy = getCustomDomainCopy((key) => translateWeb(locale, key));
      const view = deriveCustomDomainViewState(pending, 'clavis.example.com', copy);
      expect(view.statusBadge.label).toBe(copy.badgePending);
      if (locale !== 'en') {
        expect(translateWeb(locale, 'customDomain.title')).not.toBe(
          translateWeb('en', 'customDomain.title'),
        );
        expect(copy.badgePending).not.toBe(CUSTOM_DOMAIN_COPY.badgePending);
      }

      const store = new Map<string, string>([[LOCALE_STORAGE_KEY, locale]]);
      const storage = {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => {
          store.set(k, v);
        },
        removeItem: (k: string) => {
          store.delete(k);
        },
      };
      vi.stubGlobal('window', { localStorage: storage, location: { origin: 'https://clavis.example.com' } });
      vi.stubGlobal('localStorage', storage);
      vi.stubGlobal('navigator', { languages: [locale], language: locale });
      vi.stubGlobal('document', { documentElement: { lang: 'en' } });

      const html = renderToStaticMarkup(
        createElement(
          I18nProvider,
          null,
          createElement(
            ToastProvider,
            null,
            createElement(
              SessionProvider,
              null,
              createElement(CustomDomainCard, { onAuditChange: () => undefined }),
            ),
          ),
        ),
      );
      expect(html).toContain(expectedTitles[locale]);
      expect(html).toContain(translateWeb(locale, 'customDomain.description'));
    }
  });
});
