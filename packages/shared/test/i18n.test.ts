import { describe, expect, it } from 'vitest';
import {
  DEFAULT_LOCALE,
  LOCALE_LABELS,
  LOCALE_SHORT_LABELS,
  SUPPORTED_LOCALES,
  createTranslator,
  detectLocale,
  extractPlaceholderNames,
  interpolate,
  isSupportedLocale,
  matchLocale,
  normalizeLocale,
  parseLocalePreference,
  resolveLocale,
  type Locale,
} from '../src/index';

describe('shared i18n primitives', () => {
  it('defines the canonical 5 locales with native display labels', () => {
    expect(SUPPORTED_LOCALES).toEqual(['en', 'zh-CN', 'ja', 'ko', 'es']);
    expect(DEFAULT_LOCALE).toBe('en');
    expect(LOCALE_LABELS).toEqual({
      en: 'English',
      'zh-CN': '简体中文',
      ja: '日本語',
      ko: '한국어',
      es: 'Español',
    });
    for (const locale of SUPPORTED_LOCALES) {
      expect(LOCALE_SHORT_LABELS[locale].length).toBeGreaterThan(0);
      expect(isSupportedLocale(locale)).toBe(true);
    }
    expect(isSupportedLocale('fr')).toBe(false);
    expect(isSupportedLocale(null)).toBe(false);
  });

  it('normalizes regional and script language tags cleanly', () => {
    expect(normalizeLocale('zh')).toBe('zh-CN');
    expect(normalizeLocale('zh-CN')).toBe('zh-CN');
    expect(normalizeLocale('zh_CN')).toBe('zh-CN');
    expect(normalizeLocale('zh-Hans')).toBe('zh-CN');
    expect(normalizeLocale('zh-Hans-CN')).toBe('zh-CN');
    expect(normalizeLocale('zh-SG')).toBe('zh-CN');
    expect(normalizeLocale('zh-hans-sg')).toBe('zh-CN');

    expect(normalizeLocale('ja')).toBe('ja');
    expect(normalizeLocale('ja-JP')).toBe('ja');
    expect(normalizeLocale('JA_jp')).toBe('ja');

    expect(normalizeLocale('ko')).toBe('ko');
    expect(normalizeLocale('ko-KR')).toBe('ko');

    expect(normalizeLocale('es')).toBe('es');
    expect(normalizeLocale('es-ES')).toBe('es');
    expect(normalizeLocale('es-MX')).toBe('es');
    expect(normalizeLocale('es-419')).toBe('es');

    expect(normalizeLocale('en')).toBe('en');
    expect(normalizeLocale('en-US')).toBe('en');
    expect(normalizeLocale('en-GB')).toBe('en');

    // Unsupported locales fall back to English
    expect(normalizeLocale('fr')).toBe('en');
    expect(normalizeLocale('de-DE')).toBe('en');
    expect(normalizeLocale('zh-TW')).toBe('en');
    expect(normalizeLocale('zh-Hant')).toBe('en');
    expect(normalizeLocale('')).toBe('en');
    expect(normalizeLocale(null)).toBe('en');
    expect(normalizeLocale(undefined)).toBe('en');
  });

  it('detects the first supported locale across candidate preference lists', () => {
    expect(matchLocale('fr-FR')).toBeNull();
    expect(detectLocale(['fr-FR', 'de-DE', 'ja-JP', 'en-US'])).toBe('ja');
    expect(detectLocale(['pt-BR', 'zh-Hans', 'en'])).toBe('zh-CN');
    expect(detectLocale(['fr-FR', 'de-DE'])).toBe('en');
    expect(detectLocale([])).toBe('en');
    expect(detectLocale([undefined, null, 'es-AR'])).toBe('es');
  });

  it('parses and resolves locale preferences', () => {
    expect(parseLocalePreference('auto')).toBe('auto');
    expect(parseLocalePreference('ko')).toBe('ko');
    expect(parseLocalePreference('zh-CN')).toBe('zh-CN');
    expect(parseLocalePreference('invalid')).toBe('auto');
    expect(parseLocalePreference(undefined)).toBe('auto');

    expect(resolveLocale('auto', ['ko-KR', 'en-US'])).toBe('ko');
    expect(resolveLocale('ja', ['zh-CN'])).toBe('ja');
    expect(resolveLocale('auto', ['fr-FR'])).toBe('en');
  });

  it('interpolates placeholders safely and extracts parameter names', () => {
    expect(interpolate('Hello {{name}}, {{count}} left', { name: 'Clavis', count: 3 })).toBe(
      'Hello Clavis, 3 left',
    );
    // `$&` in param values must remain literal rather than invoking String.replace special patterns
    expect(interpolate('Price: {{value}}', { value: '$& $1' })).toBe('Price: $& $1');
    // Unsupplied placeholder stays intact rather than silently rendering "undefined"
    expect(interpolate('Hello {{name}}', {})).toBe('Hello {{name}}');
    expect(extractPlaceholderNames('{{b}} and {{a}} and {{b}}')).toEqual(['a', 'b']);
  });

  it('creates type-safe translators with fallback to English', () => {
    const catalogs: Record<Locale, Record<'greet' | 'onlyEn', string>> = {
      en: { greet: 'Hi {{name}}', onlyEn: 'Fallback value' },
      'zh-CN': { greet: '你好 {{name}}', onlyEn: '回退值' },
      ja: { greet: 'こんにちは {{name}}', onlyEn: 'フォールバック' },
      ko: { greet: '안녕하세요 {{name}}', onlyEn: '대체 값' },
      es: { greet: 'Hola {{name}}', onlyEn: 'Valor alternativo' },
    };

    const tJa = createTranslator(catalogs, 'ja');
    expect(tJa('greet', { name: 'Clavis' })).toBe('こんにちは Clavis');
    const tEs = createTranslator(catalogs, 'es');
    expect(tEs('onlyEn')).toBe('Valor alternativo');
  });
});
