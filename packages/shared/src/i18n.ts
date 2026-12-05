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

// ------------------------------------------------------------ Proactive Pluralization (#21)

export type PluralCategory = 'zero' | 'one' | 'two' | 'few' | 'many' | 'other';

export interface PluralForms {
  readonly zero?: string;
  readonly one?: string;
  readonly two?: string;
  readonly few?: string;
  readonly many?: string;
  readonly other: string;
}

export type SharedPluralKey =
  | 'items'
  | 'sessions'
  | 'credentials'
  | 'approvals'
  | 'entries'
  | 'attempts'
  | 'seconds'
  | 'minutes'
  | 'hours'
  | 'days'
  | 'errors'
  | 'flags';

export const SHARED_PLURAL_CATALOGS: Readonly<
  Record<Locale, Readonly<Record<SharedPluralKey, PluralForms>>>
> = Object.freeze({
  en: {
    items: { zero: 'No items', one: '{{count}} item', other: '{{count}} items' },
    sessions: { zero: 'No active sessions', one: '{{count}} active session', other: '{{count}} active sessions' },
    credentials: { zero: 'No credentials', one: '{{count}} credential', other: '{{count}} credentials' },
    approvals: { zero: 'No pending approvals', one: '{{count}} pending approval', other: '{{count}} pending approvals' },
    entries: { zero: 'No audit entries', one: '{{count}} audit entry', other: '{{count}} audit entries' },
    attempts: { zero: 'No attempts', one: '{{count}} attempt', other: '{{count}} attempts' },
    seconds: { one: '{{count}} second', other: '{{count}} seconds' },
    minutes: { one: '{{count}} minute', other: '{{count}} minutes' },
    hours: { one: '{{count}} hour', other: '{{count}} hours' },
    days: { one: '{{count}} day', other: '{{count}} days' },
    errors: { zero: 'No errors', one: '{{count}} error', other: '{{count}} errors' },
    flags: { zero: 'No feature flags', one: '{{count}} feature flag', other: '{{count}} feature flags' },
  },
  'zh-CN': {
    items: { zero: '无项目', other: '{{count}} 个项目' },
    sessions: { zero: '无活跃会话', other: '{{count}} 个活跃会话' },
    credentials: { zero: '无凭据', other: '{{count}} 个凭据' },
    approvals: { zero: '无待审批请求', other: '{{count}} 个待审批请求' },
    entries: { zero: '无审计记录', other: '{{count}} 条审计记录' },
    attempts: { zero: '无尝试记录', other: '{{count}} 次尝试' },
    seconds: { other: '{{count}} 秒' },
    minutes: { other: '{{count}} 分钟' },
    hours: { other: '{{count}} 小时' },
    days: { other: '{{count}} 天' },
    errors: { zero: '无错误', other: '{{count}} 个错误' },
    flags: { zero: '无功能开关', other: '{{count}} 个功能开关' },
  },
  ja: {
    items: { zero: '項目なし', other: '{{count}} 件の項目' },
    sessions: { zero: 'アクティブなセッションなし', other: '{{count}} 件のアクティブなセッション' },
    credentials: { zero: '認証情報なし', other: '{{count}} 件の認証情報' },
    approvals: { zero: '承認待ちなし', other: '{{count}} 件の承認待ち' },
    entries: { zero: '監査ログなし', other: '{{count}} 件の監査ログ' },
    attempts: { zero: '試行なし', other: '{{count}} 回の試行' },
    seconds: { other: '{{count}} 秒' },
    minutes: { other: '{{count}} 分' },
    hours: { other: '{{count}} 時間' },
    days: { other: '{{count}} 日' },
    errors: { zero: 'エラーなし', other: '{{count}} 件のエラー' },
    flags: { zero: '機能フラグなし', other: '{{count}} 件の機能フラグ' },
  },
  ko: {
    items: { zero: '항목 없음', other: '{{count}}개 항목' },
    sessions: { zero: '활성 세션 없음', other: '{{count}}개 활성 세션' },
    credentials: { zero: '자격 증명 없음', other: '{{count}}개 자격 증명' },
    approvals: { zero: '대기 중인 승인 없음', other: '{{count}}개 대기 중인 승인' },
    entries: { zero: '감사 기록 없음', other: '{{count}}개 감사 기록' },
    attempts: { zero: '시도 없음', other: '{{count}}회 시도' },
    seconds: { other: '{{count}}초' },
    minutes: { other: '{{count}}분' },
    hours: { other: '{{count}}시간' },
    days: { other: '{{count}}일' },
    errors: { zero: '오류 없음', other: '{{count}}개 오류' },
    flags: { zero: '기능 플래그 없음', other: '{{count}}개 기능 플래그' },
  },
  es: {
    items: { zero: 'Sin elementos', one: '{{count}} elemento', other: '{{count}} elementos' },
    sessions: { zero: 'Sin sesiones activas', one: '{{count}} sesión activa', other: '{{count}} sesiones activas' },
    credentials: { zero: 'Sin credenciales', one: '{{count}} credencial', other: '{{count}} credenciales' },
    approvals: { zero: 'Sin aprobaciones pendientes', one: '{{count}} aprobación pendiente', other: '{{count}} aprobaciones pendientes' },
    entries: { zero: 'Sin registros de auditoría', one: '{{count}} registro de auditoría', other: '{{count}} registros de auditoría' },
    attempts: { zero: 'Sin intentos', one: '{{count}} intento', other: '{{count}} intentos' },
    seconds: { one: '{{count}} segundo', other: '{{count}} segundos' },
    minutes: { one: '{{count}} minuto', other: '{{count}} minutos' },
    hours: { one: '{{count}} hora', other: '{{count}} horas' },
    days: { one: '{{count}} día', other: '{{count}} días' },
    errors: { zero: 'Sin errores', one: '{{count}} error', other: '{{count}} errores' },
    flags: { zero: 'Sin banderas de función', one: '{{count}} bandera de función', other: '{{count}} banderas de función' },
  },
});

const pluralRulesCache = new Map<string, Intl.PluralRules>();

function getPluralRules(locale: Locale): Intl.PluralRules | null {
  if (typeof Intl === 'undefined' || typeof Intl.PluralRules !== 'function') {
    return null;
  }
  let rules = pluralRulesCache.get(locale);
  if (!rules) {
    rules = new Intl.PluralRules(locale);
    pluralRulesCache.set(locale, rules);
  }
  return rules;
}

/** Resolve the CLDR plural category for `(locale, count)` via `Intl.PluralRules`. */
export function resolvePluralCategory(locale: Locale, count: number): PluralCategory {
  const rules = getPluralRules(locale);
  if (rules) {
    return rules.select(count) as PluralCategory;
  }
  return count === 1 ? 'one' : 'other';
}

/**
 * Format a pluralized translation entry from a custom multi-locale plural catalog,
 * honoring explicit `zero` forms when `count === 0`, CLDR `Intl.PluralRules`
 * categories (`one`/`two`/`few`/`many`/`other`), and English fallback.
 */
export function translatePluralCatalog<K extends string>(
  catalogs: Readonly<Record<Locale, Readonly<Record<K, PluralForms>>>>,
  locale: Locale,
  key: K,
  count: number,
  vars?: TranslationParams,
): string {
  const active = catalogs[locale] ?? catalogs[DEFAULT_LOCALE];
  const fallback = catalogs[DEFAULT_LOCALE];
  const forms = active[key] ?? fallback[key];
  if (!forms) return key;

  const category = resolvePluralCategory(locale, count);
  const template =
    (count === 0 && forms.zero !== undefined ? forms.zero : undefined) ??
    forms[category] ??
    forms.other;

  return interpolate(template, { ...vars, count });
}

/**
 * Proactive plural formatter over `SHARED_PLURAL_CATALOGS` across all 5 locales.
 */
export function tPlural(
  locale: Locale,
  key: SharedPluralKey,
  count: number,
  vars?: TranslationParams,
): string {
  return translatePluralCatalog(SHARED_PLURAL_CATALOGS, locale, key, count, vars);
}

/** Create a locale-bound plural translator for any custom plural catalog. */
export function createPluralTranslator<K extends string>(
  catalogs: Readonly<Record<Locale, Readonly<Record<K, PluralForms>>>>,
  locale: Locale,
): (key: K, count: number, vars?: TranslationParams) => string {
  return (key, count, vars) => translatePluralCatalog(catalogs, locale, key, count, vars);
}

