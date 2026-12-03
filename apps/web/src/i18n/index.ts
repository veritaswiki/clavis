import {
  DEFAULT_LOCALE,
  SUPPORTED_LOCALES,
  interpolate,
  type Locale,
  type TranslationParams,
} from '@clavis/shared/i18n';
import { WEB_COMMON_EN, type WebCommonKey } from './locales/en/common';
import { WEB_GATEWAY_EN, type WebGatewayKey } from './locales/en/gateway';
import { WEB_VAULT_EN, type WebVaultKey } from './locales/en/vault';
import { WEB_WORKSPACE_EN, type WebWorkspaceKey } from './locales/en/workspace';

export type WebTranslationKey = WebCommonKey | WebWorkspaceKey | WebVaultKey | WebGatewayKey;
export type WebCatalog = Readonly<Record<WebTranslationKey, string>>;

/**
 * Canonical English catalog bundled synchronously as the guaranteed fallback.
 * All non-English locales (`zh-CN`, `ja`, `ko`, `es`) are dynamically imported
 * on demand so initial page loads only download the active language.
 */
export const WEB_EN_CATALOG: WebCatalog = {
  ...WEB_COMMON_EN,
  ...WEB_WORKSPACE_EN,
  ...WEB_VAULT_EN,
  ...WEB_GATEWAY_EN,
};

type LazyLocale = Exclude<Locale, 'en'>;

const LOCALE_LOADERS: Record<LazyLocale, () => Promise<WebCatalog>> = {
  'zh-CN': async () => {
    const [common, workspace, vault, gateway] = await Promise.all([
      import('./locales/zh-CN/common'),
      import('./locales/zh-CN/workspace'),
      import('./locales/zh-CN/vault'),
      import('./locales/zh-CN/gateway'),
    ]);
    return {
      ...common.WEB_COMMON_ZH_CN,
      ...workspace.WEB_WORKSPACE_ZH_CN,
      ...vault.WEB_VAULT_ZH_CN,
      ...gateway.WEB_GATEWAY_ZH_CN,
    };
  },
  ja: async () => {
    const [common, workspace, vault, gateway] = await Promise.all([
      import('./locales/ja/common'),
      import('./locales/ja/workspace'),
      import('./locales/ja/vault'),
      import('./locales/ja/gateway'),
    ]);
    return {
      ...common.WEB_COMMON_JA,
      ...workspace.WEB_WORKSPACE_JA,
      ...vault.WEB_VAULT_JA,
      ...gateway.WEB_GATEWAY_JA,
    };
  },
  ko: async () => {
    const [common, workspace, vault, gateway] = await Promise.all([
      import('./locales/ko/common'),
      import('./locales/ko/workspace'),
      import('./locales/ko/vault'),
      import('./locales/ko/gateway'),
    ]);
    return {
      ...common.WEB_COMMON_KO,
      ...workspace.WEB_WORKSPACE_KO,
      ...vault.WEB_VAULT_KO,
      ...gateway.WEB_GATEWAY_KO,
    };
  },
  es: async () => {
    const [common, workspace, vault, gateway] = await Promise.all([
      import('./locales/es/common'),
      import('./locales/es/workspace'),
      import('./locales/es/vault'),
      import('./locales/es/gateway'),
    ]);
    return {
      ...common.WEB_COMMON_ES,
      ...workspace.WEB_WORKSPACE_ES,
      ...vault.WEB_VAULT_ES,
      ...gateway.WEB_GATEWAY_ES,
    };
  },
};

const loadedCatalogs: Partial<Record<Locale, WebCatalog>> = {
  [DEFAULT_LOCALE]: WEB_EN_CATALOG,
};

const inFlightLoads: Partial<Record<Locale, Promise<WebCatalog>>> = {};

export function isWebLocaleLoaded(locale: Locale): boolean {
  return loadedCatalogs[locale] !== undefined;
}

export function getLoadedWebCatalog(locale: Locale): WebCatalog | undefined {
  return loadedCatalogs[locale];
}

export function setLoadedWebCatalog(locale: Locale, catalog: WebCatalog): void {
  loadedCatalogs[locale] = catalog;
}

export function resetLoadedWebCatalogsForTest(): void {
  for (const locale of SUPPORTED_LOCALES) {
    if (locale === DEFAULT_LOCALE) continue;
    delete loadedCatalogs[locale];
    delete inFlightLoads[locale];
  }
}

export async function loadWebLocale(locale: Locale): Promise<WebCatalog> {
  const existing = loadedCatalogs[locale];
  if (existing) return existing;

  const pending = inFlightLoads[locale];
  if (pending) return pending;

  if (locale === 'en') {
    loadedCatalogs.en = WEB_EN_CATALOG;
    return WEB_EN_CATALOG;
  }

  const promise = LOCALE_LOADERS[locale]()
    .then((catalog) => {
      loadedCatalogs[locale] = catalog;
      delete inFlightLoads[locale];
      return catalog;
    })
    .catch((err) => {
      delete inFlightLoads[locale];
      throw err;
    });

  inFlightLoads[locale] = promise;
  return promise;
}

export async function preloadAllWebLocales(): Promise<Readonly<Record<Locale, WebCatalog>>> {
  const entries = await Promise.all(
    SUPPORTED_LOCALES.map(async (locale) => [locale, await loadWebLocale(locale)] as const),
  );
  return Object.fromEntries(entries) as Readonly<Record<Locale, WebCatalog>>;
}

export function translateWeb(
  locale: Locale,
  key: WebTranslationKey,
  params?: TranslationParams,
): string {
  const active = loadedCatalogs[locale] ?? WEB_EN_CATALOG;
  const template = active[key] ?? WEB_EN_CATALOG[key] ?? key;
  return interpolate(template, params);
}
