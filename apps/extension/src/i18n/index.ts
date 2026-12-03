import {
  createTranslator,
  resolveLocale,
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

export function detectExtensionBrowserLocales(): string[] {
  const candidates: string[] = [];
  if (typeof chrome !== 'undefined' && typeof chrome.i18n?.getUILanguage === 'function') {
    const uiLang = chrome.i18n.getUILanguage();
    if (uiLang) candidates.push(uiLang);
  }
  if (typeof navigator !== 'undefined') {
    if (Array.isArray(navigator.languages)) {
      candidates.push(...navigator.languages);
    }
    if (navigator.language) {
      candidates.push(navigator.language);
    }
  }
  return candidates;
}

export function resolveExtensionLocale(preference: LocalePreference = 'auto'): Locale {
  return resolveLocale(preference, detectExtensionBrowserLocales());
}

export function translateExt(
  locale: Locale,
  key: ExtensionTranslationKey,
  params?: TranslationParams,
): string {
  return createTranslator(EXT_CATALOGS, locale)(key, params);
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
