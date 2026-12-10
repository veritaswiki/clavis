import { base64UrlToBytes, zeroize } from './encoding';
import type { PqShareCryptoVersion } from './pq-types';
import type { HybridKemAlgorithm, HybridSigAlgorithm } from './security-types';

export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const EC_SPKI_MIN_BYTES = 64;
const EC_SPKI_MAX_BYTES = 200;

export interface MlKemPrimitive {
  readonly lengths: { readonly publicKey?: number; readonly secretKey?: number; readonly cipherText?: number };
  keygen(): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
  getPublicKey(secretKey: Uint8Array): Uint8Array;
}

export interface MlDsaPrimitive {
  readonly lengths: { readonly publicKey?: number; readonly secretKey?: number; readonly signature?: number };
  keygen(): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean;
}

export interface KemProfile {
  readonly algorithm: HybridKemAlgorithm;
  readonly version: PqShareCryptoVersion;
  readonly curve: 'P-256' | 'P-384';
  readonly ecdhBits: 256 | 384;
  readonly mlKem: MlKemPrimitive;
  readonly label: string;
}

export interface SigProfile {
  readonly algorithm: HybridSigAlgorithm;
  readonly curve: 'P-256' | 'P-384';
  readonly ecdsaHash: 'SHA-256' | 'SHA-384';
  readonly ecdsaSigBytes: 64 | 96;
  readonly domainPrefix: string;
  readonly keyIdPrefix: 'pqsig_' | 'cnsa2sig_';
  readonly mlDsa: MlDsaPrimitive;
  readonly label: string;
}

export function resolveProfile<K extends string, V>(
  table: Readonly<Record<K, V>>,
  algorithm: unknown,
  errorMessage: string,
): V {
  if (typeof algorithm === 'string' && Object.prototype.hasOwnProperty.call(table, algorithm)) {
    return table[algorithm as K];
  }
  throw new Error(errorMessage);
}

export function decodeStrictBase64Url(value: unknown, label: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 === 1 || !BASE64URL_RE.test(value)) {
    throw new Error(`Invalid base64url encoding for ${label}`);
  }
  return base64UrlToBytes(value);
}

export function decodeFixedLength(
  value: unknown,
  expected: number,
  decodeLabel: string,
  lengthLabel: string = decodeLabel,
): Uint8Array<ArrayBuffer> {
  const bytes = decodeStrictBase64Url(value, decodeLabel);
  if (bytes.length !== expected) {
    const actual = bytes.length;
    zeroize(bytes);
    throw new Error(`Invalid ${lengthLabel} length: expected ${expected} bytes, got ${actual}`);
  }
  return bytes;
}

export function decodeEcSpki(value: unknown, label: string): Uint8Array<ArrayBuffer> {
  const bytes = decodeStrictBase64Url(value, `${label} SPKI`);
  if (bytes.length < EC_SPKI_MIN_BYTES || bytes.length > EC_SPKI_MAX_BYTES) {
    throw new Error(`Invalid ${label} SPKI length: ${bytes.length}`);
  }
  return bytes;
}

export async function generateExportedEcKeypair(
  name: 'ECDH' | 'ECDSA',
  curve: 'P-256' | 'P-384',
  usages: ('deriveBits' | 'sign' | 'verify')[],
): Promise<{ spki: Uint8Array<ArrayBuffer>; pkcs8: Uint8Array<ArrayBuffer> }> {
  const pair = (await crypto.subtle.generateKey({ name, namedCurve: curve }, true, usages)) as CryptoKeyPair;
  const spki = new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer);
  const pkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
  return { spki, pkcs8 };
}

export const importEcKey = (
  format: 'spki' | 'pkcs8',
  keyData: Uint8Array<ArrayBuffer>,
  name: 'ECDH' | 'ECDSA',
  curve: 'P-256' | 'P-384',
  usages: ('deriveBits' | 'sign' | 'verify')[],
): Promise<CryptoKey> => crypto.subtle.importKey(format, keyData, { name, namedCurve: curve }, false, usages);
