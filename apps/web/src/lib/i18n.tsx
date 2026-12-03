import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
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
} from '@clavis/shared/i18n';
import {
  isWebLocaleLoaded,
  loadWebLocale,
  translateWeb,
  type WebTranslationKey,
} from '../i18n/index';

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
  setLocale: (next: Locale) => Promise<void>;
  t: (key: WebTranslationKey, params?: TranslationParams) => string;
}

const defaultI18nValue: I18nValue = {
  locale: DEFAULT_LOCALE,
  setLocale: async () => undefined,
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
  const [catalogRevision, setCatalogRevision] = useState(0);
  const switchSeqRef = useRef(0);

  useEffect(() => {
    applyLocaleToDom(locale);
    if (isWebLocaleLoaded(locale)) return;
    let cancelled = false;
    void loadWebLocale(locale)
      .then(() => {
        if (!cancelled) setCatalogRevision((n) => n + 1);
      })
      .catch(() => {
        // Keep English fallback catalog if the chunk fails to load.
      });
    return () => {
      cancelled = true;
    };
  }, [locale]);

  const setLocale = useCallback(async (next: Locale) => {
    if (!isSupportedLocale(next)) return;
    const seq = ++switchSeqRef.current;
    try {
      await loadWebLocale(next);
    } catch {
      // Fall back to English catalog while still honoring the user's locale choice.
    }
    if (switchSeqRef.current !== seq) return;
    setLocaleState(next);
    setCatalogRevision((n) => n + 1);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage restrictions.
    }
  }, []);

  const t = useCallback(
    (key: WebTranslationKey, params?: TranslationParams) => translateWeb(locale, key, params),
    [locale, catalogRevision],
  );

  const value = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  return useContext(I18nContext);
}
