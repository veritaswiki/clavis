import type { MagicLinkDTO, OtpCandidateDTO } from './types';

/**
 * Deterministic OTP and magic-link extraction.
 *
 * Rules:
 *  - Subject is the strongest source, then plain text, then HTML-derived text.
 *  - A bare number is not an OTP unless a code keyword (or an explicit
 *    "123456 is your code" pattern) is nearby.
 *  - Years, prices, phone numbers, order references, and similar values are
 *    penalized, not guessed at.
 *  - Magic links are returned with `requiresUserAction: true`; nothing in
 *    Clavis ever opens one automatically.
 */

const KEYWORD = /\b(?:code|otp|passcode|pin|token)\b/i;
const STRONG_KEYWORD =
  /\b(?:verification|verify|security|one[\s-]?time|confirmation|confirm|login|sign(?:ing)?[\s-]?in|authentication|access|reset)\b/i;
const NEGATIVE_CONTEXT =
  /\b(?:order|invoice|tracking|reference|phone|tel|call|price|total|amount|cost|zip|postal|date|offer|coupon|discount|account number|card|routing|isbn|serial)\b/i;
const YEAR = /^(?:19|20)\d{2}$/;
const CODE_TOKEN = /(^|[^A-Za-z0-9])([A-Za-z0-9]{4,10})(?=[^A-Za-z0-9]|$)/g;
const EXPLICIT_CODE =
  /\b(?:code|otp|passcode|pin|token)\b[^A-Za-z0-9]{0,16}([A-Za-z0-9]{4,10})\b/gi;
const EXPLICIT_TRAILING =
  /\b([A-Z0-9]{4,10})\b\s+(?:is|as)\s+your\s+(?:one[\s-]?time|verification|security|login|confirmation)?\s*(?:code|otp|pin|password)\b/gi;
const NOISE_LINK =
  /\b(?:unsubscribe|preferences|privacy|terms|support|help|contact|twitter|facebook|linkedin|instagram|youtube|tiktok|app store|google play)\b/i;
const VERIFY_LINK =
  /\b(?:verify|verification|confirm|confirmation|activate|activation|magic|token|auth|validate|reset|signin|sign-in|login|email|account)\b/i;

const ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
  copy: '©',
  reg: '®',
  trade: '™',
  zwnj: '',
  zwj: '',
};

export interface MessageSignals {
  otp: OtpCandidateDTO[];
  primaryOtp: OtpCandidateDTO | null;
  links: MagicLinkDTO[];
}

export interface MessageSignalInput {
  subject?: string | null;
  text?: string | null;
  html?: string | null;
}

export function extractMessageSignals(input: MessageSignalInput): MessageSignals {
  const htmlText = input.html ? htmlToText(input.html.slice(0, 500_000)) : '';
  const sources: Array<{ source: OtpCandidateDTO['source']; value: string }> = [
    { source: 'subject', value: (input.subject ?? '').slice(0, 998) },
    { source: 'text', value: (input.text ?? '').slice(0, 200_000) },
    { source: 'html', value: htmlText.slice(0, 200_000) },
  ];

  const byCode = new Map<string, OtpCandidateDTO>();
  for (const source of sources) {
    if (!source.value.trim()) continue;
    for (const candidate of scanOtpSource(source.value, source.source)) {
      const key = candidate.code.toUpperCase();
      const existing = byCode.get(key);
      if (!existing || candidate.confidence > existing.confidence) {
        byCode.set(key, candidate);
      }
    }
  }

  const otp = [...byCode.values()].sort(
    (a, b) =>
      b.confidence - a.confidence ||
      sourceRank(a.source) - sourceRank(b.source) ||
      a.code.localeCompare(b.code),
  );

  const links = extractMagicLinks(input.html ?? '', input.text ?? '');
  return {
    otp,
    primaryOtp: otp[0] && otp[0].confidence >= 40 ? otp[0] : null,
    links,
  };
}

function scanOtpSource(value: string, source: OtpCandidateDTO['source']): OtpCandidateDTO[] {
  const found = new Map<string, OtpCandidateDTO>();

  const consider = (rawCode: string, index: number, explicit: boolean) => {
    const candidate = scoreCandidate(value, rawCode, index, source, explicit);
    if (!candidate) return;
    const key = candidate.code.toUpperCase();
    const existing = found.get(key);
    if (!existing || candidate.confidence > existing.confidence) found.set(key, candidate);
  };

  for (const match of value.matchAll(EXPLICIT_CODE)) {
    const code = match[1];
    if (!code) continue;
    consider(code, match.index ?? 0, true);
  }
  for (const match of value.matchAll(EXPLICIT_TRAILING)) {
    const code = match[1];
    if (!code) continue;
    consider(code, match.index ?? 0, true);
  }

  for (const match of value.matchAll(CODE_TOKEN)) {
    const code = match[2];
    if (!code) continue;
    consider(code, match.index ?? 0, false);
  }

  return [...found.values()];
}

function scoreCandidate(
  value: string,
  rawCode: string,
  index: number,
  source: OtpCandidateDTO['source'],
  explicit: boolean,
): OtpCandidateDTO | null {
  const code = rawCode.trim();
  if (code.length < 4 || code.length > 10) return null;

  const numeric = /^\d+$/.test(code);
  const alnum = /^[A-Za-z0-9]+$/.test(code);
  if (!alnum) return null;
  if (!numeric && !/\d/.test(code)) {
    // All-letter codes are too ambiguous unless explicitly introduced.
    if (!explicit || !/^[A-Z0-9]+$/.test(code)) return null;
  }
  if (numeric && (code.length < 4 || code.length > 8)) return null;
  if (!numeric && code.length < 5) return null;
  if (numeric && YEAR.test(code)) return null;

  const before = value.slice(Math.max(0, index - 70), index);
  const after = value.slice(index + code.length, index + code.length + 50);
  const context = value.slice(Math.max(0, index - 70), index + code.length + 70);
  const keyword = KEYWORD.test(before);
  const strong = STRONG_KEYWORD.test(before);
  const negative = NEGATIVE_CONTEXT.test(before) && !strong;

  let score = numeric ? (code.length === 6 ? 20 : 12) : 16;
  if (keyword) score += 30;
  if (strong) score += 12;
  if (explicit) score += 25;
  if (source === 'subject') score += 10;
  if (code.length === 6) score += 5;
  if (negative) score -= 40;
  if (numeric && code.length >= 8) score -= 10;

  if (!explicit && !keyword) return null;
  if (score < 40) return null;

  return {
    code,
    context: maskCode(collapse(context), code),
    confidence: Math.max(0, Math.min(100, score)),
    source,
  };
}

export function extractMagicLinks(html: string, text: string): MagicLinkDTO[] {
  const byUrl = new Map<string, MagicLinkDTO>();

  const add = (rawUrl: string, anchorText: string | null, source: MagicLinkDTO['source']) => {
    const url = cleanUrl(rawUrl);
    if (!url) return;
    const parsed = safeUrl(url);
    if (!parsed) return;

    const anchor = anchorText ? collapse(htmlToText(anchorText)).slice(0, 200) : null;
    const haystack = `${parsed.pathname} ${parsed.search} ${anchor ?? ''}`;
    if (NOISE_LINK.test(haystack) && !/verify|confirm|activate|magic|reset/i.test(haystack)) return;

    const verify = VERIFY_LINK.test(haystack);
    const isAsset = /\.(?:png|jpe?g|gif|svg|webp|css|js|ico|woff2?)$/i.test(parsed.pathname);
    if (isAsset && !verify) return;

    let score = 20;
    if (verify) score += 35;
    if (anchor && VERIFY_LINK.test(anchor)) score += 15;
    if (source === 'html') score += 5;
    if (NOISE_LINK.test(haystack)) score -= 60;
    if (isAsset) score -= 30;
    if (score < 40) return;

    const link: MagicLinkDTO = {
      url,
      host: parsed.hostname.toLowerCase(),
      anchorText: anchor || null,
      confidence: Math.max(0, Math.min(100, score)),
      source,
      requiresUserAction: true,
    };
    const existing = byUrl.get(url);
    if (!existing || link.confidence > existing.confidence) byUrl.set(url, link);
  };

  const anchorPattern = /<a\b[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
  for (const match of html.matchAll(anchorPattern)) {
    const href = match[1] ?? match[2] ?? match[3] ?? '';
    add(decodeEntities(href), match[4] ?? '', 'html');
  }

  const urlPattern = /\bhttps?:\/\/[^\s<>"']+/gi;
  for (const match of text.matchAll(urlPattern)) {
    add(match[0], null, 'text');
  }

  return [...byUrl.values()].sort(
    (a, b) => b.confidence - a.confidence || a.url.localeCompare(b.url),
  );
}

export function htmlToText(html: string): string {
  const withoutCode = html
    .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');
  const withBreaks = withoutCode
    .replace(/<(?:br|\/p|\/div|\/tr|\/li|\/h[1-6]|\/table)\b[^>]*>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  return decodeEntities(withBreaks)
    .replace(/\r/g, '')
    .replace(/[ \t\f\v]+/g, ' ')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function decodeEntities(value: string): string {
  return value.replace(/&(#x?[0-9a-f]+|[a-z][a-z0-9]+);/gi, (whole, entity: string) => {
    if (entity.startsWith('#')) {
      const hex = entity[1]?.toLowerCase() === 'x';
      const codePoint = Number.parseInt(entity.slice(hex ? 2 : 1), hex ? 16 : 10);
      if (Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10ffff) {
        try {
          return String.fromCodePoint(codePoint);
        } catch {
          return whole;
        }
      }
      return whole;
    }
    return ENTITIES[entity.toLowerCase()] ?? whole;
  });
}

function cleanUrl(raw: string): string | null {
  let url = decodeEntities(raw).trim();
  if (!url || url.length > 4096) return null;
  url = url.replace(/[),.;:!?'"\]]+$/g, '');
  if (!/^https?:\/\//i.test(url)) return null;
  return url;
}

function safeUrl(value: string): URL | null {
  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    if (!url.hostname) return null;
    return url;
  } catch {
    return null;
  }
}

function collapse(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

function maskCode(context: string, code: string): string {
  if (!code) return context;
  return context.replace(code, '•'.repeat(Math.min(code.length, 10))).slice(0, 180);
}

function sourceRank(source: OtpCandidateDTO['source']): number {
  return source === 'subject' ? 0 : source === 'text' ? 1 : 2;
}
