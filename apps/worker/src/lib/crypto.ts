import { bytesToBase64Url, bytesToHex, timingSafeEqualAsync, utf8 } from '@clavis/shared';

export function toByteView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

export function bodyToBytes(body: string | Uint8Array | null | undefined): Uint8Array<ArrayBuffer> {
  if (body === null || body === undefined) return new Uint8Array(new ArrayBuffer(0));
  if (typeof body === 'string') return utf8(body);
  return toByteView(body);
}

export async function hmacBytes(
  algorithm: 'SHA-256' | 'SHA-512',
  keyBytes: Uint8Array,
  message: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toByteView(keyBytes),
    { name: 'HMAC', hash: { name: algorithm } },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, toByteView(message));
  return new Uint8Array(sig);
}

export async function hmacSha256(
  keyBytes: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return hmacBytes('SHA-256', keyBytes, data);
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  return bytesToHex(await hmacSha256(utf8(secret), utf8(message)));
}

export async function hmacSha256Base64Url(secret: string, message: string): Promise<string> {
  return bytesToBase64Url(await hmacSha256(utf8(secret), utf8(message)));
}

export async function verifyHmacSha256Hex(
  secret: string,
  message: string,
  providedHex: string,
): Promise<boolean> {
  const expected = await hmacSha256Hex(secret, message);
  return timingSafeEqualAsync(providedHex, expected);
}

export async function verifyHmacSha256Base64Url(
  secret: string,
  message: string,
  providedBase64Url: string,
): Promise<boolean> {
  const expected = await hmacSha256Base64Url(secret, message);
  return timingSafeEqualAsync(providedBase64Url, expected);
}

export async function sha256HexBytes(value: ArrayBuffer | Uint8Array): Promise<string> {
  const input = value instanceof ArrayBuffer ? value : toByteView(value);
  const digest = await crypto.subtle.digest('SHA-256', input);
  return bytesToHex(new Uint8Array(digest));
}
