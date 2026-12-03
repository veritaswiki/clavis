import { formatBytes, type Locale, type TrustLevel } from '@clavis/shared';
import { translateWeb } from '../i18n/index';
import { getActiveWebLocale } from './i18n';

export { formatBytes };

function effectiveLocale(locale?: Locale): Locale {
  return locale ?? getActiveWebLocale();
}

export function formatDate(value: string | null | undefined, locale?: Locale): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat(effectiveLocale(locale), {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(date);
}

export function formatDateTime(value: string | null | undefined, locale?: Locale): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat(effectiveLocale(locale), {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(date);
}

export function formatTime(value: string | null | undefined, locale?: Locale): string {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat(effectiveLocale(locale), {
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
}

export function formatRelative(value: string | null | undefined, locale?: Locale): string {
  const loc = effectiveLocale(locale);
  if (!value) return translateWeb(loc, 'time.never');
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return translateWeb(loc, 'time.never');
  const diff = Date.now() - date.getTime();
  if (diff < 0) {
    const ahead = -diff;
    if (ahead < 45_000) return translateWeb(loc, 'time.inUnderMin');
    const minutes = Math.round(ahead / 60_000);
    if (minutes < 60) return translateWeb(loc, 'time.inMinutes', { n: minutes });
    const hours = Math.round(minutes / 60);
    if (hours < 24) return translateWeb(loc, 'time.inHours', { n: hours });
    const days = Math.round(hours / 24);
    if (days < 30) return translateWeb(loc, 'time.inDays', { n: days });
    return formatDate(value, loc);
  }
  if (diff < 45_000) return translateWeb(loc, 'time.justNow');
  const minutes = Math.round(diff / 60_000);
  if (minutes < 60) return translateWeb(loc, 'time.minutesAgo', { n: minutes });
  const hours = Math.round(minutes / 60);
  if (hours < 24) return translateWeb(loc, 'time.hoursAgo', { n: hours });
  const days = Math.round(hours / 24);
  if (days < 30) return translateWeb(loc, 'time.daysAgo', { n: days });
  return formatDate(value, loc);
}

export function formatCount(value: number, locale?: Locale): string {
  return new Intl.NumberFormat(effectiveLocale(locale), {
    notation: value >= 10_000 ? 'compact' : 'standard',
  }).format(value);
}

export function monogram(value: string): string {
  const clean = value.replace(/^https?:\/\//, '').replace(/^www\./, '');
  const parts = clean.split(/[.\s-]+/).filter(Boolean);
  const first = parts[0] ?? '';
  return first.slice(0, 2).toUpperCase() || clean.slice(0, 2).toUpperCase() || 'CL';
}

export function truncate(value: string, max = 80): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

export function statusLabel(status: string, locale?: Locale): string {
  const loc = effectiveLocale(locale);
  if (status === 'active') return translateWeb(loc, 'common.active');
  if (status === 'paused') return translateWeb(loc, 'common.paused');
  if (status === 'revoked') return translateWeb(loc, 'common.revoked');
  return status;
}

export function trustLabel(trust: TrustLevel, locale?: Locale): string {
  const loc = effectiveLocale(locale);
  switch (trust) {
    case 'verified':
      return translateWeb(loc, 'trust.verified');
    case 'dkim_only':
      return translateWeb(loc, 'trust.dkim_only');
    case 'unverified':
      return translateWeb(loc, 'trust.unverified');
    case 'untrusted':
      return translateWeb(loc, 'trust.untrusted');
  }
}

export async function copyText(value: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = value;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand('copy');
  textarea.remove();
}

export function scheduleClipboardClear(delayMs = 30_000): void {
  if (!navigator.clipboard?.writeText) return;
  window.setTimeout(() => {
    navigator.clipboard.writeText('').catch(() => undefined);
  }, delayMs);
}
