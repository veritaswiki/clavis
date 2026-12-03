import { bytesToBase64Url, bytesToHex, randomBytes, siteLabel, utf8 } from '@clavis/shared';

const BASE32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function randomToken(bytes = 32): string {
  return bytesToBase64Url(randomBytes(bytes));
}

export async function sha256Hex(value: string): Promise<string> {
  return sha256HexBytes(utf8(value));
}

export async function sha256HexBytes(value: ArrayBuffer | Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', value);
  return bytesToHex(new Uint8Array(digest));
}

/** 32-character alphabet => one random byte maps to one character without bias. */
export function randomBase32(length: number): string {
  const bytes = randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i += 1) out += BASE32[bytes[i] & 31];
  return out;
}

export function generateAliasLocalPart(site: string): string {
  return `${siteLabel(site)}.${randomBase32(10).toLowerCase()}`;
}

export function generatePairingCode(): string {
  const raw = randomBase32(8);
  return `${raw.slice(0, 4)}-${raw.slice(4)}`;
}

export function normalizePairingCode(code: string): string {
  return code.replace(/[^A-Z0-9]/gi, '').toUpperCase();
}

export function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function futureIso(seconds: number): string {
  return new Date(Date.now() + seconds * 1000).toISOString();
}

export function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}
