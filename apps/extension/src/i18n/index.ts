import {
  getBrowserLocales,
  resolveLocale,
  translateCatalog,
  type Locale,
  type LocalePreference,
  type TranslationParams,
  type TrustLevel,
} from '@clavis/shared';
import { EXT_EN, type ExtensionTranslationKey } from './en';
import { EXT_ES } from './es';
import { EXT_JA } from './ja';
import { EXT_KO } from './ko';
import { EXT_ZH_CN } from './zh-CN';

export type { ExtensionTranslationKey };

export const EXT_CATALOGS: Readonly<Record<Locale, Readonly<Record<ExtensionTranslationKey, string>>>> = {
  en: EXT_EN,
  'zh-CN': EXT_ZH_CN,
  ja: EXT_JA,
  ko: EXT_KO,
  es: EXT_ES,
};

export function resolveExtensionLocale(preference: LocalePreference = 'auto'): Locale {
  const uiLanguage =
    typeof chrome !== 'undefined' && typeof chrome.i18n?.getUILanguage === 'function'
      ? chrome.i18n.getUILanguage()
      : undefined;
  return resolveLocale(preference, getBrowserLocales([uiLanguage]));
}

export function translateExt(
  locale: Locale,
  key: ExtensionTranslationKey,
  params?: TranslationParams,
): string {
  return translateCatalog(EXT_CATALOGS, locale, key, params);
}

export function trustLabelExt(locale: Locale, trust: TrustLevel): string {
  switch (trust) {
    case 'verified':
      return translateExt(locale, 'common.trustVerified');
    case 'dkim_only':
      return translateExt(locale, 'common.trustDkimOnly');
    case 'unverified':
      return translateExt(locale, 'common.trustUnverified');
    case 'untrusted':
      return translateExt(locale, 'common.trustUntrusted');
  }
}

export function statusLabelExt(locale: Locale, status: string): string {
  if (status === 'active') return translateExt(locale, 'common.statusActive');
  if (status === 'paused') return translateExt(locale, 'common.statusPaused');
  if (status === 'revoked') return translateExt(locale, 'common.statusRevoked');
  return status;
}
