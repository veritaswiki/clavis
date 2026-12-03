import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  DEFAULT_LOCALE,
  detectLocale,
  isSupportedLocale,
  type Locale,
  type TranslationParams,
} from '@clavis/shared';
import { translateWeb, type WebTranslationKey } from '../i18n/index';

export const LOCALE_STORAGE_KEY = 'clavis-locale';

let activeWebLocale: Locale = DEFAULT_LOCALE;

export function getActiveWebLocale(): Locale {
  return activeWebLocale;
}

export function setActiveWebLocale(locale: Locale): void {
  activeWebLocale = locale;
}

export function getBrowserLocales(): string[] {
  if (typeof navigator === 'undefined') return [];
  const candidates: string[] = [];
  if (Array.isArray(navigator.languages)) {
    candidates.push(...navigator.languages);
  }
  if (navigator.language) {
    candidates.push(navigator.language);
  }
  return candidates;
}

export function readStoredLocale(): Locale | null {
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    return isSupportedLocale(saved) ? saved : null;
  } catch {
    return null;
  }
}

export function resolveInitialWebLocale(): Locale {
  const stored = readStoredLocale();
  if (stored) return stored;
  return detectLocale(getBrowserLocales());
}

export function applyLocaleToDom(locale: Locale): void {
  activeWebLocale = locale;
  if (typeof document !== 'undefined') {
    document.documentElement.lang = locale;
  }
}

export interface I18nValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (key: WebTranslationKey, params?: TranslationParams) => string;
}

const defaultI18nValue: I18nValue = {
  locale: DEFAULT_LOCALE,
  setLocale: () => undefined,
  t: (key, params) => translateWeb(DEFAULT_LOCALE, key, params),
};

const I18nContext = createContext<I18nValue>(defaultI18nValue);

export function I18nProvider({
  initialLocale,
  children,
}: {
  initialLocale?: Locale;
  children: ReactNode;
}) {
  const [locale, setLocaleState] = useState<Locale>(() => {
    const resolved = initialLocale ?? resolveInitialWebLocale();
    activeWebLocale = resolved;
    return resolved;
  });

  useEffect(() => {
    applyLocaleToDom(locale);
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    if (!isSupportedLocale(next)) return;
    activeWebLocale = next;
    setLocaleState(next);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage restrictions.
    }
  }, []);

  const t = useCallback(
    (key: WebTranslationKey, params?: TranslationParams) => translateWeb(locale, key, params),
    [locale],
  );

  const value = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
