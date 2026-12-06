/** Small, dependency-free encoding and binary helpers shared across all workspaces. */

export function bytesToBase64(bytes: Uint8Array<ArrayBufferLike>): string {
  let binary = '';
  const chunkSize = 0x2000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array<ArrayBufferLike>): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> {
  const unpadded = value.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/g, '');
  return base64ToBytes(unpadded + '='.repeat((4 - (unpadded.length % 4)) % 4));
}

export function bytesToHex(bytes: Uint8Array<ArrayBufferLike>): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

export function concatBytes(...chunks: readonly Uint8Array<ArrayBufferLike>[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function utf8(value: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(value);
  const out = new Uint8Array(new ArrayBuffer(encoded.length));
  out.set(encoded);
  return out;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

/** Constant-time string comparison without early length short-circuit. */
export function timingSafeEqual(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

/** Constant-time byte array equality check without early length short-circuit. */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function toDigestBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === 'string') return utf8(input);
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

/**
 * Constant-time equality check that hashes both inputs with SHA-256 into fixed
 * 32-byte digests before comparing, eliminating input-length timing leakage.
 */
export async function timingSafeEqualAsync(
  a: string | Uint8Array,
  b: string | Uint8Array,
): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', toDigestBytes(a)),
    crypto.subtle.digest('SHA-256', toDigestBytes(b)),
  ]);
  if (typeof (crypto.subtle as { timingSafeEqual?: unknown }).timingSafeEqual === 'function') {
    return (
      crypto.subtle as unknown as { timingSafeEqual(a: BufferSource, b: BufferSource): boolean }
    ).timingSafeEqual(hashA, hashB);
  }
  return timingSafeEqualBytes(new Uint8Array(hashA), new Uint8Array(hashB));
}

/** Overwrite sensitive raw key, seed, or plaintext byte buffers with zeros. */
export function zeroize(...buffers: Array<Uint8Array | ArrayBuffer | null | undefined>): void {
  for (const buf of buffers) {
    if (!buf) continue;
    if (buf instanceof Uint8Array) {
      buf.fill(0);
    } else if (buf instanceof ArrayBuffer) {
      new Uint8Array(buf).fill(0);
    }
  }
}
