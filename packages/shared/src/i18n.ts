/**
 * Canonical internationalization (i18n) primitives shared across Web Console and
 * Chrome Extension. Zero runtime dependencies so `packages/shared` remains pure.
 */

export const SUPPORTED_LOCALES = ['en', 'zh-CN', 'ja', 'ko', 'es'] as const;

export type Locale = (typeof SUPPORTED_LOCALES)[number];

export type LocalePreference = 'auto' | Locale;

export const DEFAULT_LOCALE: Locale = 'en';

export const LOCALE_LABELS: Readonly<Record<Locale, string>> = {
  en: 'English',
  'zh-CN': '简体中文',
  ja: '日本語',
  ko: '한국어',
  es: 'Español',
};

export const LOCALE_SHORT_LABELS: Readonly<Record<Locale, string>> = {
  en: 'EN',
  'zh-CN': '中文',
  ja: '日本語',
  ko: '한국어',
  es: 'ES',
};

export type TranslationParams = Readonly<Record<string, string | number>>;

export type Translator<K extends string> = (key: K, params?: TranslationParams) => string;

export function isSupportedLocale(value: unknown): value is Locale {
  return typeof value === 'string' && (SUPPORTED_LOCALES as readonly string[]).includes(value);
}

export function parseLocalePreference(value: unknown): LocalePreference {
  if (value === 'auto') return 'auto';
  if (isSupportedLocale(value)) return value;
  return 'auto';
}

/**
 * Match a BCP-47 language tag (or underscore variant like `zh_CN`) to a
 * supported Clavis locale, or `null` if no supported locale matches.
 *
 * Mapping rules:
 * - `zh`, `zh-CN`, `zh-Hans`, `zh-Hans-*`, `zh-SG` -> `zh-CN`
 * - `ja`, `ja-*` -> `ja`
 * - `ko`, `ko-*` -> `ko`
 * - `es`, `es-*` -> `es`
 * - `en`, `en-*` -> `en`
 * - Everything else -> `null` (caller falls back to `DEFAULT_LOCALE`)
 */
export function matchLocale(input: string | null | undefined): Locale | null {
  if (typeof input !== 'string') return null;
  const cleaned = input.trim().toLowerCase().replace(/_/g, '-');
  if (!cleaned) return null;

  const parts = cleaned.split('-').filter(Boolean);
  const base = parts[0];
  if (!base) return null;

  if (base === 'en') return 'en';
  if (base === 'ja') return 'ja';
  if (base === 'ko') return 'ko';
  if (base === 'es') return 'es';
  if (base === 'zh') {
    const subtag = parts[1];
    if (!subtag || subtag === 'cn' || subtag === 'sg' || subtag === 'hans') {
      return 'zh-CN';
    }
    return null;
  }

  return null;
}

/** Normalize a single locale tag to a supported Clavis locale, falling back to `en`. */
export function normalizeLocale(input: string | null | undefined): Locale {
  return matchLocale(input) ?? DEFAULT_LOCALE;
}

/**
 * Pick the first matching supported locale from an ordered list of preferred
 * browser/platform language tags, falling back to `en`.
 */
export function detectLocale(candidates: ReadonlyArray<string | null | undefined>): Locale {
  for (const candidate of candidates) {
    const matched = matchLocale(candidate);
    if (matched) return matched;
  }
  return DEFAULT_LOCALE;
}

/** Resolve an explicit locale preference or `'auto'` against browser languages. */
export function resolveLocale(
  preference: LocalePreference,
  browserLocales: ReadonlyArray<string | null | undefined>,
): Locale {
  if (preference !== 'auto' && isSupportedLocale(preference)) {
    return preference;
  }
  return detectLocale(browserLocales);
}

const PLACEHOLDER_RE = /\{\{([a-zA-Z0-9_]+)\}\}/g;

/**
 * Replace `{{name}}` placeholders in a translation template with stringified
 * parameter values. Uses a function replacer so `$` sequences in values are
 * inserted literally.
 */
export function interpolate(template: string, params?: TranslationParams): string {
  if (!params) return template;
  return template.replace(PLACEHOLDER_RE, (match, name: string) => {
    if (Object.prototype.hasOwnProperty.call(params, name)) {
      return String(params[name]);
    }
    return match;
  });
}

/** Extract sorted unique `{{name}}` placeholder identifiers from a template. */
export function extractPlaceholderNames(template: string): string[] {
  const names = new Set<string>();
  for (const match of template.matchAll(PLACEHOLDER_RE)) {
    if (match[1]) names.add(match[1]);
  }
  return [...names].sort();
}

/**
 * Collect ordered preferred language tags from optional platform-specific hints
 * (e.g. `chrome.i18n.getUILanguage()`) followed by `navigator.languages` and
 * `navigator.language`. Safe in non-browser runtimes.
 */
export function getBrowserLocales(
  extraLocales?: ReadonlyArray<string | null | undefined>,
): string[] {
  const candidates: string[] = [];
  if (extraLocales) {
    for (const loc of extraLocales) {
      if (typeof loc === 'string' && loc.trim()) {
        candidates.push(loc);
      }
    }
  }
  const nav = (
    globalThis as { navigator?: { languages?: readonly string[]; language?: string } }
  ).navigator;
  if (nav) {
    if (Array.isArray(nav.languages)) {
      for (const lang of nav.languages) {
        if (typeof lang === 'string' && lang) candidates.push(lang);
      }
    }
    if (typeof nav.language === 'string' && nav.language) {
      candidates.push(nav.language);
    }
  }
  return candidates;
}

/**
 * Stateless translation lookup against a multi-locale catalog with fallback to
 * the canonical English catalog and finally the key itself.
 */
export function translateCatalog<K extends string>(
  catalogs: Readonly<Record<Locale, Readonly<Record<K, string>>>>,
  locale: Locale,
  key: K,
  params?: TranslationParams,
): string {
  const active = catalogs[locale] ?? catalogs[DEFAULT_LOCALE];
  const fallback = catalogs[DEFAULT_LOCALE];
  const template = active[key] ?? fallback[key] ?? key;
  return interpolate(template, params);
}

/**
 * Create a type-safe translator bound to a specific locale with fallback to the
 * canonical English catalog.
 */
export function createTranslator<K extends string>(
  catalogs: Readonly<Record<Locale, Readonly<Record<K, string>>>>,
  locale: Locale,
): Translator<K> {
  return (key, params) => translateCatalog(catalogs, locale, key, params);
}
