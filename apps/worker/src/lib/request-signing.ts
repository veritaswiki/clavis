import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  utf8,
  type AuthInjectionConfig,
  type AuthInjectionMode,
  type HmacKeyEncoding,
  type HmacTimestampFormat,
} from '@clavis/shared';
import {
  ALWAYS_STRIPPED_HEADERS,
  AWS_SIGV4_STRIPPED_HEADERS,
  CALLER_FORBIDDEN_HEADERS,
  assertSecureSigningTransport,
  hasUnsafeHeaderValue,
  isValidHttpHeaderName,
  signAwsSigV4Request,
  type SignedRequestMetadata,
  type SigningContext,
} from './aws-sigv4';
import { hmacBytes } from './crypto';

export { assertSecureSigningTransport, signAwsSigV4Request };
export type { SignedRequestMetadata, SigningContext };

/**
 * Pure WebCrypto Edge Request Signing (`hmac-sha256`, `hmac-sha512`, `aws-sigv4`)
 * and credential auth injection.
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

export function isSigningAuthMode(
  mode: AuthInjectionMode,
): mode is 'hmac-sha256' | 'hmac-sha512' | 'aws-sigv4' {
  return mode === 'hmac-sha256' || mode === 'hmac-sha512' || mode === 'aws-sigv4';
}

function formatHeaderPrefix(prefix: string | undefined, value: string): string {
  const rawPrefix = prefix ?? '';
  if (!rawPrefix) return value;
  return /[=:\s]$/.test(rawPrefix) ? `${rawPrefix}${value}` : `${rawPrefix} ${value}`;
}

function resolveValidatedHeaderName(
  rawHeaderName: string | undefined,
  fallback: string,
  fieldName: string,
): string {
  if (rawHeaderName === undefined || rawHeaderName === '') {
    return fallback;
  }
  if (!isValidHttpHeaderName(rawHeaderName)) {
    throw new Error(`Invalid HTTP header name for ${fieldName}`);
  }
  return rawHeaderName;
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

function formatHmacTimestamp(date: Date, format: HmacTimestampFormat = 'unix-seconds'): string {
  if (format === 'unix-millis') {
    return String(date.getTime());
  }
  if (format === 'rfc3339') {
    return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return String(Math.floor(date.getTime() / 1000));
}

function bodyToUtf8String(body: string | Uint8Array | null | undefined): string {
  if (body === null || body === undefined) return '';
  if (typeof body === 'string') return body;
  return new TextDecoder().decode(body);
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

  const signatureHeader = resolveValidatedHeaderName(
    config.signatureHeader,
    DEFAULT_HMAC_SIGNATURE_HEADER,
    'signatureHeader',
  );
  let explicitTsHeader: string | undefined;
  if (config.timestampHeader !== undefined && config.timestampHeader !== '') {
    if (!isValidHttpHeaderName(config.timestampHeader)) {
      throw new Error('Invalid HTTP header name for timestampHeader');
    }
    explicitTsHeader = config.timestampHeader;
  }
  const resolvedKeyHeader = resolveValidatedHeaderName(
    config.keyHeader,
    DEFAULT_HMAC_KEY_HEADER,
    'keyHeader',
  );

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

  headers.set(signatureHeader, formatHeaderPrefix(config.prefix, encodedSig));

  if (explicitTsHeader) {
    headers.set(explicitTsHeader, timestamp);
  } else if (!config.stringToSign || config.stringToSign.includes('{timestamp}')) {
    headers.set(DEFAULT_HMAC_TIMESTAMP_HEADER, timestamp);
  }

  const keyId = config.keyId?.trim();
  if (keyId) {
    headers.set(resolvedKeyHeader, keyId);
  }

  return {
    mode: config.mode,
    signatureHeader,
    signature: encodedSig,
    timestamp,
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
    for (const [rawKey, value] of Object.entries(callerHeaders)) {
      const key = rawKey.trim();
      if (!key || !isValidHttpHeaderName(key)) continue;
      if (typeof value !== 'string' || hasUnsafeHeaderValue(value)) continue;
      const lower = key.toLowerCase();
      if (protectedHeaders.has(lower) || CALLER_FORBIDDEN_HEADERS.has(lower)) continue;
      headers.set(key, value);
    }
  }
  if (config.mode === 'bearer') {
    headers.set('Authorization', `Bearer ${secretValue}`);
  } else if (config.mode === 'header') {
    const headerName = resolveValidatedHeaderName(config.headerName, 'X-API-Key', 'headerName');
    headers.set(headerName, formatHeaderPrefix(config.prefix, secretValue));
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
