import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  isLocalhost,
  utf8,
  type AuthInjectionConfig,
  type AuthInjectionMode,
  type HmacKeyEncoding,
  type HmacTimestampFormat,
} from '@clavis/shared';

/**
 * Pure WebCrypto Edge Request Signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`).
 *
 * Security invariants:
 * - Refuses signing over cleartext `http://` (except localhost in dev/test).
 * - Strips caller-supplied auth / signature / timestamp headers before signing.
 * - Computes signatures strictly over the final canonical outbound request.
 * - Never exposes raw secret or derived signing key material in return values or errors.
 */

export const DEFAULT_HMAC_STRING_TO_SIGN = '{timestamp}\n{method}\n{pathWithQuery}\n{body}';
export const DEFAULT_HMAC_SIGNATURE_HEADER = 'X-Signature';
export const DEFAULT_HMAC_TIMESTAMP_HEADER = 'X-Timestamp';
export const DEFAULT_HMAC_KEY_HEADER = 'X-API-Key';

const ALWAYS_STRIPPED_HEADERS = [
  'host',
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
] as const;

const AWS_SIGV4_STRIPPED_HEADERS = [
  'date',
  'x-amz-date',
  'x-amz-content-sha256',
  'x-amz-security-token',
  'x-amz-credential',
  'x-amz-signature',
  'x-amz-signedheaders',
  'x-amz-algorithm',
] as const;

/** Hop-by-hop or Cloudflare proxy headers that may be mutated during fetch() and must not be signed. */
const UNSIGNED_HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'accept-encoding',
  'user-agent',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-forwarded-host',
  'cf-connecting-ip',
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

export function isSigningAuthMode(
  mode: AuthInjectionMode,
): mode is 'hmac-sha256' | 'hmac-sha512' | 'aws-sigv4' {
  return mode === 'hmac-sha256' || mode === 'hmac-sha512' || mode === 'aws-sigv4';
}

/**
 * Returns the lowercase set of headers that callers are NEVER allowed to spoof
 * for the given `AuthInjectionConfig`.
 */
export function getProtectedAuthHeaders(config: AuthInjectionConfig): Set<string> {
  const blocked = new Set<string>(ALWAYS_STRIPPED_HEADERS);
  if (config.mode === 'header') {
    blocked.add((config.headerName?.trim() || 'x-api-key').toLowerCase());
  } else if (config.mode === 'hmac-sha256' || config.mode === 'hmac-sha512') {
    blocked.add(DEFAULT_HMAC_SIGNATURE_HEADER.toLowerCase());
    blocked.add(DEFAULT_HMAC_TIMESTAMP_HEADER.toLowerCase());
    if (config.signatureHeader?.trim()) {
      blocked.add(config.signatureHeader.trim().toLowerCase());
    }
    if (config.timestampHeader?.trim()) {
      blocked.add(config.timestampHeader.trim().toLowerCase());
    }
    if (config.keyHeader?.trim()) {
      blocked.add(config.keyHeader.trim().toLowerCase());
    } else if (config.keyId?.trim()) {
      blocked.add(DEFAULT_HMAC_KEY_HEADER.toLowerCase());
    }
  } else if (config.mode === 'aws-sigv4') {
    for (const h of AWS_SIGV4_STRIPPED_HEADERS) {
      blocked.add(h);
    }
  }
  return blocked;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const clean = hex.trim();
  if (clean.length < 2 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hex-encoded signing key');
  }
  const out = new Uint8Array(new ArrayBuffer(clean.length / 2));
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function decodeHmacKey(secretValue: string, encoding: HmacKeyEncoding = 'raw'): Uint8Array<ArrayBuffer> {
  if (encoding === 'raw') {
    return utf8(secretValue);
  }
  if (encoding === 'hex') {
    return hexToBytes(secretValue);
  }
  if (encoding === 'base64') {
    const trimmed = secretValue.trim();
    if (!trimmed) throw new Error('Signing key cannot be empty');
    try {
      const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const bytes = base64ToBytes(padded);
      if (bytes.byteLength === 0) throw new Error('Empty signing key');
      return bytes;
    } catch {
      throw new Error('Invalid base64-encoded signing key');
    }
  }
  throw new Error(`Unsupported HMAC keyEncoding: ${String(encoding)}`);
}

/**
 * Collect derived secret representations (such as `Basic <base64>` for Basic Auth,
 * re-encoded HMAC signing keys, or `AWS4<secret>`) so upstream echoes are always scrubbed.
 */
export function collectDerivedSecretsToScrub(
  config: AuthInjectionConfig,
  secretValue: string,
): string[] {
  const extras = new Set<string>();
  if (!secretValue) return [];

  if (config.mode === 'basic') {
    const b64 = bytesToBase64(utf8(secretValue));
    extras.add(`Basic ${b64}`);
    extras.add(b64);
  } else if (config.mode === 'hmac-sha256' || config.mode === 'hmac-sha512') {
    try {
      const keyBytes = decodeHmacKey(secretValue, config.keyEncoding ?? 'raw');
      const hex = bytesToHex(keyBytes);
      const b64 = bytesToBase64(keyBytes);
      if (hex.length >= 6) {
        extras.add(hex);
        extras.add(hex.toUpperCase());
      }
      if (b64.length >= 6) {
        extras.add(b64);
      }
      if (config.keyEncoding === 'base64' || config.keyEncoding === 'hex') {
        const decodedText = new TextDecoder().decode(keyBytes);
        if (decodedText.length >= 6 && /^[\x20-\x7e]+$/.test(decodedText)) {
          extras.add(decodedText);
        }
      }
    } catch {
      // Malformed key will be rejected during signing; never throw during scrubbing setup
    }
  } else if (config.mode === 'aws-sigv4') {
    extras.add(`AWS4${secretValue}`);
  }

  return [...extras];
}

function assertSecureSigningTransport(url: URL, allowLocalhostHttp?: boolean): void {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const localAllowed = Boolean(allowLocalhostHttp && isLocalhost(hostname));
  if (url.protocol !== 'https:' && !(localAllowed && url.protocol === 'http:')) {
    throw new Error('Edge request signing refuses cleartext http:// targets (HTTPS required)');
  }
}

function formatHmacTimestamp(date: Date, format: HmacTimestampFormat = 'unix-seconds'): string {
  if (format === 'unix-millis') {
    return String(date.getTime());
  }
  if (format === 'rfc3339') {
    return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return String(Math.floor(date.getTime() / 1000));
}

function bodyToBytes(body: string | Uint8Array | null | undefined): Uint8Array<ArrayBuffer> {
  if (body === null || body === undefined) return new Uint8Array(new ArrayBuffer(0));
  if (typeof body === 'string') return utf8(body);
  const copy = new Uint8Array(new ArrayBuffer(body.byteLength));
  copy.set(body);
  return copy;
}

function bodyToUtf8String(body: string | Uint8Array | null | undefined): string {
  if (body === null || body === undefined) return '';
  if (typeof body === 'string') return body;
  return new TextDecoder().decode(body);
}

async function hmacBytes(
  algorithm: 'SHA-256' | 'SHA-512',
  keyBytes: Uint8Array<ArrayBuffer>,
  message: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(sig);
}

async function sha256HexBytes(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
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
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function buildAwsCanonicalUri(pathname: string, service: string): string {
  if (!pathname || pathname === '/') return '/';
  const isS3 = service.toLowerCase() === 's3';
  return pathname
    .split('/')
    .map((segment) => {
      if (segment === '') return '';
      const decoded = safeDecodePercent(segment);
      const once = awsUriEncode(decoded, true);
      return isS3 ? once : awsUriEncode(once, true);
    })
    .join('/');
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

function stripProtectedHeadersFrom(headers: Headers, config: AuthInjectionConfig): void {
  const blocked = getProtectedAuthHeaders(config);
  for (const key of blocked) {
    headers.delete(key);
  }
}

/**
 * Sign an outbound request using `hmac-sha256` or `hmac-sha512`.
 */
export async function signHmacRequest(ctx: SigningContext): Promise<SignedRequestMetadata> {
  const { config, url, headers, secretValue } = ctx;
  if (config.mode !== 'hmac-sha256' && config.mode !== 'hmac-sha512') {
    throw new Error(`Expected HMAC auth mode, got "${config.mode}"`);
  }
  assertSecureSigningTransport(url, ctx.allowLocalhostHttp);
  stripProtectedHeadersFrom(headers, config);

  const method = ctx.method.toUpperCase();
  const now = ctx.now ?? new Date();
  const timestamp = formatHmacTimestamp(now, config.timestampFormat ?? 'unix-seconds');
  const query = url.search.startsWith('?') ? url.search.slice(1) : '';
  const path = url.pathname || '/';
  const pathWithQuery = `${path}${url.search}`;
  const body = bodyToUtf8String(ctx.body);

  const tokens = {
    timestamp,
    method,
    path,
    pathWithQuery,
    query,
    host: url.host,
    body,
  };

  const template = config.stringToSign ?? DEFAULT_HMAC_STRING_TO_SIGN;
  const message = template.replace(
    /\{(timestamp|method|path|pathWithQuery|query|host|body)\}/g,
    (_, key: keyof typeof tokens) => tokens[key],
  );

  const keyBytes = decodeHmacKey(secretValue, config.keyEncoding ?? 'raw');
  const hashAlg = config.mode === 'hmac-sha512' ? 'SHA-512' : 'SHA-256';
  const sigBytes = await hmacBytes(hashAlg, keyBytes, utf8(message));
  const encodedSig = (config.encoding ?? 'hex') === 'base64' ? bytesToBase64(sigBytes) : bytesToHex(sigBytes);

  const signatureHeader = config.signatureHeader?.trim() || DEFAULT_HMAC_SIGNATURE_HEADER;
  const rawPrefix = config.prefix ?? '';
  const headerValue = rawPrefix
    ? /[=:\s]$/.test(rawPrefix)
      ? `${rawPrefix}${encodedSig}`
      : `${rawPrefix} ${encodedSig}`
    : encodedSig;
  headers.set(signatureHeader, headerValue);

  const explicitTsHeader = config.timestampHeader?.trim();
  if (explicitTsHeader) {
    headers.set(explicitTsHeader, timestamp);
  } else if (!config.stringToSign || config.stringToSign.includes('{timestamp}')) {
    headers.set(DEFAULT_HMAC_TIMESTAMP_HEADER, timestamp);
  }

  const keyId = config.keyId?.trim();
  if (keyId) {
    headers.set(config.keyHeader?.trim() || DEFAULT_HMAC_KEY_HEADER, keyId);
  }

  return {
    mode: config.mode,
    signatureHeader,
    signature: encodedSig,
    timestamp,
  };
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

  const accessKeyId = config.accessKeyId?.trim();
  const region = config.awsRegion?.trim();
  const service = config.awsService?.trim();
  if (!accessKeyId || !region || !service) {
    throw new Error('AWS SigV4 requires accessKeyId, awsRegion, and awsService');
  }

  stripProtectedHeadersFrom(headers, config);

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

/**
 * Dispatch edge request signing for `hmac-sha256`, `hmac-sha512`, or `aws-sigv4`.
 */
export async function signOutboundRequest(ctx: SigningContext): Promise<SignedRequestMetadata> {
  if (ctx.config.mode === 'aws-sigv4') {
    return signAwsSigV4Request(ctx);
  }
  return signHmacRequest(ctx);
}

/**
 * Apply edge-side credential authentication to an upstream request URL & headers,
 * stripping caller-supplied auth/signature/timestamp headers so agents can never spoof auth.
 */
export function applyAuthInjection(
  url: URL,
  headers: Headers,
  config: AuthInjectionConfig,
  secretValue: string,
  callerHeaders?: Record<string, string>,
): void {
  const protectedHeaders = getProtectedAuthHeaders(config);
  if (callerHeaders) {
    for (const [k, v] of Object.entries(callerHeaders)) {
      if (protectedHeaders.has(k.toLowerCase())) continue;
      headers.set(k, v);
    }
  }
  if (config.mode === 'bearer') {
    headers.set('Authorization', `Bearer ${secretValue}`);
  } else if (config.mode === 'header') {
    const headerName = config.headerName?.trim() || 'X-API-Key';
    const prefix = config.prefix ? `${config.prefix} ` : '';
    headers.set(headerName, `${prefix}${secretValue}`);
  } else if (config.mode === 'query') {
    const param = config.queryParam?.trim() || 'api_key';
    url.searchParams.set(param, secretValue);
  } else if (config.mode === 'basic') {
    headers.set('Authorization', `Basic ${bytesToBase64(utf8(secretValue))}`);
  }
}

/**
 * Apply edge auth injection + optional WebCrypto request signing, and return
 * derived secret representations to scrub from upstream responses and errors.
 */
export async function prepareOutboundRequestAuth(input: {
  method: string;
  url: URL;
  headers: Headers;
  body?: string;
  config: AuthInjectionConfig;
  secretValue: string;
  callerHeaders?: Record<string, string>;
  allowLocalhostHttp: boolean;
}): Promise<string[]> {
  applyAuthInjection(
    input.url,
    input.headers,
    input.config,
    input.secretValue,
    input.callerHeaders,
  );
  if (isSigningAuthMode(input.config.mode)) {
    await signOutboundRequest({
      method: input.method,
      url: input.url,
      headers: input.headers,
      body: input.body,
      config: input.config,
      secretValue: input.secretValue,
      allowLocalhostHttp: input.allowLocalhostHttp,
    });
  }
  return collectDerivedSecretsToScrub(input.config, input.secretValue);
}
