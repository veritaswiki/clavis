import {
  bytesToHex,
  isLocalhost,
  utf8,
  type AuthInjectionConfig,
} from '@clavis/shared';
import { bodyToBytes, hmacBytes, sha256HexBytes } from './crypto';

/**
 * Pure WebCrypto AWS Signature Version 4 (`AWS4-HMAC-SHA256`) edge signer
 * and shared transport/header-protection primitives for `request-signing.ts`.
 */

export const ALWAYS_STRIPPED_HEADERS = [
  'host',
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
] as const;

export const AWS_SIGV4_STRIPPED_HEADERS = [
  'date',
  'x-amz-date',
  'x-amz-content-sha256',
  'x-amz-security-token',
  'x-amz-credential',
  'x-amz-signature',
  'x-amz-signedheaders',
  'x-amz-algorithm',
] as const;

export const CALLER_FORBIDDEN_HEADERS = new Set([
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'forwarded',
  'cf-connecting-ip',
  'true-client-ip',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'te',
]);

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const UNSAFE_HEADER_VALUE_RE = /[\r\n\u0000]/;
const AWS_ACCESS_KEY_ID_RE = /^[^\s,/\u0000-\u001f\u007f]+$/;
const AWS_SCOPE_TOKEN_RE = /^[A-Za-z0-9-]+$/;

export function isValidHttpHeaderName(name: string): boolean {
  return HTTP_HEADER_NAME_RE.test(name);
}

export function hasUnsafeHeaderValue(value: string): boolean {
  return UNSAFE_HEADER_VALUE_RE.test(value);
}

/** Hop-by-hop or Cloudflare proxy headers that may be mutated during fetch() and must not be signed. */
const UNSIGNED_HOP_BY_HOP_HEADERS = new Set([
  ...CALLER_FORBIDDEN_HEADERS,
  'accept-encoding',
  'user-agent',
  'cf-ray',
]);

export interface SigningContext {
  method: string;
  url: URL;
  headers: Headers;
  body?: string | Uint8Array | null;
  config: AuthInjectionConfig;
  secretValue: string;
  allowLocalhostHttp?: boolean;
  /** Optional deterministic clock for RFC / AWS SigV4 vector verification. */
  now?: Date;
}

export interface SignedRequestMetadata {
  mode: 'hmac-sha256' | 'hmac-sha512' | 'aws-sigv4';
  signatureHeader: string;
  signature: string;
  timestamp?: string;
  signedHeaders?: string;
  payloadHash?: string;
}

export function assertSecureSigningTransport(url: URL, allowLocalhostHttp?: boolean): void {
  if (url.username || url.password) {
    throw new Error('Edge request signing refuses URLs with embedded credentials');
  }
  const rawHostname = url.hostname.toLowerCase();
  if (!rawHostname || rawHostname.endsWith('..')) {
    throw new Error('Edge request signing refuses invalid target hostname');
  }
  const hostname = rawHostname.endsWith('.') ? rawHostname.slice(0, -1) : rawHostname;
  if (!hostname) {
    throw new Error('Edge request signing refuses invalid target hostname');
  }
  const localAllowed = Boolean(allowLocalhostHttp && isLocalhost(hostname));
  if (url.protocol !== 'https:' && !(localAllowed && url.protocol === 'http:')) {
    throw new Error('Edge request signing refuses cleartext http:// targets (HTTPS required)');
  }
}

/**
 * RFC 3986 percent-encoding required by AWS Signature Version 4.
 */
function awsUriEncode(value: string, encodeSlash = true): string {
  const bytes = utf8(value);
  let out = '';
  for (const b of bytes) {
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x5f || // _
      b === 0x2e || // .
      b === 0x7e; // ~
    if (isUnreserved || (!encodeSlash && b === 0x2f)) {
      out += String.fromCharCode(b);
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return out;
}

function safeDecodePercent(value: string): string {
  return value.replace(/(?:%[0-9A-Fa-f]{2})+/g, (match) => {
    try {
      return decodeURIComponent(match);
    } catch {
      return match.replace(/%[0-7][0-9A-Fa-f]/g, (asciiPct) => decodeURIComponent(asciiPct));
    }
  });
}

function normalizeNonS3PathSegments(pathname: string): {
  segments: string[];
  trailingSlash: boolean;
} {
  const rawSegments = pathname.split('/');
  const resolved: string[] = [];
  let lastDecoded = '';
  for (const raw of rawSegments) {
    if (raw === '') {
      lastDecoded = '';
      continue;
    }
    const decoded = safeDecodePercent(raw);
    lastDecoded = decoded;
    if (decoded === '.') {
      continue;
    }
    if (decoded === '..') {
      resolved.pop();
      continue;
    }
    resolved.push(decoded);
  }
  const trailingSlash =
    resolved.length > 0 &&
    (pathname.endsWith('/') || lastDecoded === '.' || lastDecoded === '..');
  return { segments: resolved, trailingSlash };
}

function buildAwsCanonicalUri(pathname: string, service: string): string {
  if (!pathname || pathname === '/') return '/';
  if (service.toLowerCase() === 's3') {
    return pathname
      .split('/')
      .map((segment) => {
        if (segment === '') return '';
        return awsUriEncode(safeDecodePercent(segment), true);
      })
      .join('/');
  }
  const { segments, trailingSlash } = normalizeNonS3PathSegments(pathname);
  if (segments.length === 0) return '/';
  const encoded = segments
    .map((segment) => awsUriEncode(awsUriEncode(segment, true), true))
    .join('/');
  return trailingSlash ? `/${encoded}/` : `/${encoded}`;
}

function buildAwsCanonicalQueryString(search: string): string {
  const raw = search.startsWith('?') ? search.slice(1) : search;
  if (!raw) return '';
  const pairs: Array<[string, string]> = [];
  for (const part of raw.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawVal = eq === -1 ? '' : part.slice(eq + 1);
    pairs.push([
      awsUriEncode(safeDecodePercent(rawKey), true),
      awsUriEncode(safeDecodePercent(rawVal), true),
    ]);
  }
  pairs.sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString();
  const amzDate = iso.replace(/[:-]|\.\d{3}/g, '');
  return { amzDate, dateStamp: amzDate.slice(0, 8) };
}

/**
 * Sign an outbound request using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
 * Compatible with AWS APIs, Cloudflare R2 S3, MinIO, and Backblaze B2.
 */
export async function signAwsSigV4Request(ctx: SigningContext): Promise<SignedRequestMetadata> {
  const { config, url, headers, secretValue } = ctx;
  if (config.mode !== 'aws-sigv4') {
    throw new Error(`Expected aws-sigv4 auth mode, got "${config.mode}"`);
  }
  assertSecureSigningTransport(url, ctx.allowLocalhostHttp);

  const accessKeyId = config.accessKeyId;
  const region = config.awsRegion;
  const service = config.awsService;
  if (!accessKeyId || !region || !service) {
    throw new Error('AWS SigV4 requires accessKeyId, awsRegion, and awsService');
  }
  if (!AWS_ACCESS_KEY_ID_RE.test(accessKeyId)) {
    throw new Error('Invalid AWS SigV4 accessKeyId');
  }
  if (!AWS_SCOPE_TOKEN_RE.test(region)) {
    throw new Error('Invalid AWS SigV4 awsRegion');
  }
  if (!AWS_SCOPE_TOKEN_RE.test(service)) {
    throw new Error('Invalid AWS SigV4 awsService');
  }

  for (const key of ALWAYS_STRIPPED_HEADERS) headers.delete(key);
  for (const key of AWS_SIGV4_STRIPPED_HEADERS) headers.delete(key);

  const method = ctx.method.toUpperCase();
  const now = ctx.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(now);
  const payloadHash = await sha256HexBytes(bodyToBytes(ctx.body));

  headers.set('X-Amz-Date', amzDate);
  const lowerService = service.toLowerCase();
  if (lowerService === 's3' || lowerService === 'aoss') {
    headers.set('X-Amz-Content-Sha256', payloadHash);
  }

  const headerMap = new Map<string, string>();
  headerMap.set('host', url.host.toLowerCase());
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (lower === 'host' || lower === 'authorization' || UNSIGNED_HOP_BY_HOP_HEADERS.has(lower)) {
      return;
    }
    if (hasUnsafeHeaderValue(value)) {
      throw new Error(`Invalid header value for "${key}"`);
    }
    headerMap.set(lower, value.trim().replace(/[ \t]+/g, ' '));
  });

  const sortedHeaderKeys = [...headerMap.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = sortedHeaderKeys.map((k) => `${k}:${headerMap.get(k)}\n`).join('');
  const signedHeaders = sortedHeaderKeys.join(';');

  const canonicalUri = buildAwsCanonicalUri(url.pathname || '/', service);
  const canonicalQueryString = buildAwsCanonicalQueryString(url.search);
  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const canonicalRequestHash = await sha256HexBytes(utf8(canonicalRequest));
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join('\n');

  const kDate = await hmacBytes('SHA-256', utf8(`AWS4${secretValue}`), utf8(dateStamp));
  const kRegion = await hmacBytes('SHA-256', kDate, utf8(region));
  const kService = await hmacBytes('SHA-256', kRegion, utf8(service));
  const kSigning = await hmacBytes('SHA-256', kService, utf8('aws4_request'));
  const signature = bytesToHex(await hmacBytes('SHA-256', kSigning, utf8(stringToSign)));

  headers.set(
    'Authorization',
    `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  );

  return {
    mode: 'aws-sigv4',
    signatureHeader: 'Authorization',
    signature,
    timestamp: amzDate,
    signedHeaders,
    payloadHash,
  };
}
