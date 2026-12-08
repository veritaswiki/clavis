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
export type PartialWebCatalog = Readonly<Partial<Record<WebTranslationKey, string>>>;
export type WebNamespace = 'common' | 'workspace' | 'vault' | 'gateway';
export type LazyWebNamespace = Exclude<WebNamespace, 'common'>;

export const LAZY_WEB_NAMESPACES: readonly LazyWebNamespace[] = ['workspace', 'vault', 'gateway'];

export const WEB_EN_COMMON_CATALOG: Readonly<Record<WebCommonKey, string>> = WEB_COMMON_EN;

const enCatalogState: Partial<Record<WebTranslationKey, string>> =
  import.meta.env.MODE === 'test'
    ? {
        ...WEB_COMMON_EN,
        ...WEB_WORKSPACE_EN,
        ...WEB_VAULT_EN,
        ...WEB_GATEWAY_EN,
      }
    : {
        ...WEB_COMMON_EN,
      };

export const WEB_EN_CATALOG: WebCatalog = enCatalogState as WebCatalog;

type LazyLocale = Exclude<Locale, 'en'>;

const EN_NAMESPACE_LOADERS: Record<LazyWebNamespace, () => Promise<PartialWebCatalog>> = {
  workspace: async () => (await import('./locales/en/workspace')).WEB_WORKSPACE_EN,
  vault: async () => (await import('./locales/en/vault')).WEB_VAULT_EN,
  gateway: async () => (await import('./locales/en/gateway')).WEB_GATEWAY_EN,
};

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

const loadedCatalogs: Partial<Record<Locale, PartialWebCatalog>> = {
  [DEFAULT_LOCALE]: enCatalogState,
};

const loadedEnNamespaces = new Set<WebNamespace>(
  import.meta.env.MODE === 'test'
    ? ['common', 'workspace', 'vault', 'gateway']
    : ['common'],
);
const inFlightEnNamespaces: Partial<Record<LazyWebNamespace, Promise<PartialWebCatalog>>> = {};
const inFlightLoads: Partial<Record<Locale, Promise<WebCatalog>>> = {};
const catalogListeners = new Set<() => void>();

function notifyCatalogListeners(): void {
  for (const listener of catalogListeners) {
    listener();
  }
}

export function subscribeWebCatalogUpdates(listener: () => void): () => void {
  catalogListeners.add(listener);
  return () => {
    catalogListeners.delete(listener);
  };
}

export function isWebLocaleLoaded(locale: Locale): boolean {
  return loadedCatalogs[locale] !== undefined;
}

export function isWebEnglishNamespaceLoaded(namespace: WebNamespace): boolean {
  return loadedEnNamespaces.has(namespace);
}

export function getLoadedWebCatalog(locale: Locale): PartialWebCatalog | undefined {
  return loadedCatalogs[locale];
}

export function setLoadedWebCatalog(locale: Locale, catalog: PartialWebCatalog): void {
  loadedCatalogs[locale] = catalog;
  notifyCatalogListeners();
}

export function resetLoadedWebCatalogsForTest(): void {
  for (const locale of SUPPORTED_LOCALES) {
    if (locale === DEFAULT_LOCALE) continue;
    delete loadedCatalogs[locale];
    delete inFlightLoads[locale];
  }
}

export function resetLoadedWebEnglishNamespacesForTest(): void {
  resetLoadedWebCatalogsForTest();
  for (const key of Object.keys(enCatalogState) as WebTranslationKey[]) {
    if (!(key in WEB_COMMON_EN)) {
      delete enCatalogState[key];
    }
  }
  Object.assign(enCatalogState, WEB_COMMON_EN);
  loadedCatalogs[DEFAULT_LOCALE] = enCatalogState;
  loadedEnNamespaces.clear();
  loadedEnNamespaces.add('common');
  for (const ns of LAZY_WEB_NAMESPACES) {
    delete inFlightEnNamespaces[ns];
  }
}

export async function loadWebEnglishNamespace(
  namespace: LazyWebNamespace,
): Promise<PartialWebCatalog> {
  if (loadedEnNamespaces.has(namespace)) {
    return loadedCatalogs[DEFAULT_LOCALE] ?? enCatalogState;
  }

  const pending = inFlightEnNamespaces[namespace];
  if (pending) return pending;

  const promise = EN_NAMESPACE_LOADERS[namespace]()
    .then((chunk) => {
      Object.assign(enCatalogState, chunk);
      loadedCatalogs[DEFAULT_LOCALE] = enCatalogState;
      loadedEnNamespaces.add(namespace);
      delete inFlightEnNamespaces[namespace];
      notifyCatalogListeners();
      return enCatalogState;
    })
    .catch((err) => {
      delete inFlightEnNamespaces[namespace];
      throw err;
    });

  inFlightEnNamespaces[namespace] = promise;
  return promise;
}

export async function loadWebEnglishNamespaces(
  namespaces: readonly LazyWebNamespace[],
): Promise<PartialWebCatalog> {
  await Promise.all(namespaces.map((ns) => loadWebEnglishNamespace(ns)));
  return loadedCatalogs[DEFAULT_LOCALE] ?? enCatalogState;
}

export async function loadWebLocale(locale: Locale): Promise<WebCatalog> {
  if (locale === 'en') {
    await loadWebEnglishNamespaces(LAZY_WEB_NAMESPACES);
    return enCatalogState as WebCatalog;
  }

  const existing = loadedCatalogs[locale];
  if (existing) return existing as WebCatalog;

  const pending = inFlightLoads[locale];
  if (pending) return pending;

  const promise = LOCALE_LOADERS[locale]()
    .then((catalog) => {
      loadedCatalogs[locale] = catalog;
      delete inFlightLoads[locale];
      notifyCatalogListeners();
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
  const enCatalog: PartialWebCatalog = loadedCatalogs[DEFAULT_LOCALE] ?? enCatalogState;
  const active: PartialWebCatalog = loadedCatalogs[locale] ?? enCatalog;
  const template = active[key] ?? enCatalog[key] ?? key;
  return interpolate(template, params);
}
