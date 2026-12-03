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
  getBrowserLocales,
  isSupportedLocale,
  type Locale,
  type TranslationParams,
} from '@clavis/shared';
import { translateWeb, type WebTranslationKey } from '../i18n/index';

export const LOCALE_STORAGE_KEY = 'clavis-locale';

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
  const [locale, setLocaleState] = useState<Locale>(
    () => initialLocale ?? resolveInitialWebLocale(),
  );

  useEffect(() => {
    applyLocaleToDom(locale);
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    if (!isSupportedLocale(next)) return;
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
