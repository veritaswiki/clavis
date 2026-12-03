import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  timingSafeEqual,
  utf8,
} from './encoding';
import {
  MAX_VAULT_BLOB_BYTES,
  type CryptoVersion,
  type VaultBlobDTO,
  type VaultItemPlaintext,
  type VaultKdf,
} from './types';

/**
 * Client-side zero-knowledge vault primitives.
 *
 * The master password is never sent anywhere. New vaults use Argon2id by
 * default (with legacy PBKDF2-SHA256 600k fallback and client-side migration)
 * to derive an AES-256-GCM key. Every item uses a random 96-bit IV, a
 * versioned crypto-agile envelope (`clv1:aes256gcm:aad2:...`), and
 * authenticated additional data binding it to the owner account, identity,
 * normalized origin, item ID, and crypto version.
 */

export const VAULT_CHECK_PLAINTEXT = 'clavis:vault-check:v1';
export const VAULT_CHECK_AAD = 'clavis:vault-check:v1';
export const VAULT_BRIDGE_AAD_PREFIX = 'clavis:vault-bridge:v1';
export const VAULT_AAD_PREFIX = 'clavis:vault-item:v1';
export const VAULT_AAD_V2_PREFIX = 'clavis:vault-item:v2';
export const DEFAULT_VAULT_KDF_ITERATIONS = 600_000;
export const MIN_VAULT_KDF_ITERATIONS = 100_000;
export const MAX_VAULT_KDF_ITERATIONS = 2_000_000;
export const DEFAULT_ARGON2_ITERATIONS = 3;
export const MIN_ARGON2_ITERATIONS = 1;
export const MAX_ARGON2_ITERATIONS = 10;
export const DEFAULT_ARGON2_MEMORY_MIB = 64;
export const MIN_ARGON2_MEMORY_MIB = 16;
export const MAX_ARGON2_MEMORY_MIB = 1024;
export const DEFAULT_ARGON2_PARALLELISM = 4;
export const MIN_ARGON2_PARALLELISM = 1;
export const MAX_ARGON2_PARALLELISM = 16;

export class VaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

export function vaultItemAad(identityId: string, itemId: string): string {
  if (!identityId || !itemId) throw new VaultError('invalid_binding', 'Vault item binding is incomplete');
  return `${VAULT_AAD_PREFIX}:${identityId}:${itemId}`;
}

export function vaultBridgeAad(accountId: string): string {
  if (!accountId) throw new VaultError('invalid_binding', 'Vault bridge binding requires accountId');
  return `${VAULT_BRIDGE_AAD_PREFIX}:${accountId}`;
}

export interface VaultItemAadV2Input {
  accountId: string;
  identityId?: string;
  itemId: string;
  origin: string;
  cryptoVersion?: CryptoVersion;
}

function canonicalAadOrigin(origin: string): string {
  const trimmed = origin.trim();
  if (!trimmed) return '';
  try {
    return new URL(trimmed).origin.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

/**
 * Strengthened v2 AAD binding that binds ciphertext to account, optional
 * identity, canonical origin, item ID, and crypto version to defeat
 * cross-account, cross-identity, and cross-origin ciphertext swaps.
 */
export function vaultItemAadV2(input: VaultItemAadV2Input): string {
  const version = input.cryptoVersion ?? 'clv1:aes256gcm';
  const normalizedOrigin = canonicalAadOrigin(input.origin);
  if (!input.accountId || !input.itemId || !normalizedOrigin) {
    throw new VaultError('invalid_binding', 'Vault v2 AAD binding requires accountId, itemId, and origin');
  }
  if (input.identityId) {
    return `${VAULT_AAD_V2_PREFIX}:${version}:${input.accountId}:${input.identityId}:${normalizedOrigin}:${input.itemId}`;
  }
  return `${VAULT_AAD_V2_PREFIX}:${version}:${input.accountId}:${normalizedOrigin}:${input.itemId}`;
}

/**
 * Serialize a v1 AES-256-GCM VaultBlobDTO into a versioned crypto-agile
 * envelope string while preserving `aadVersion`.
 */
export function encodeCipherEnvelope(blob: VaultBlobDTO): string {
  assertBlob(blob);
  const aadTag = blob.aadVersion === 2 ? 'aad2' : 'aad1';
  return `clv1:aes256gcm:${aadTag}:${blob.iv}.${blob.ciphertext}`;
}

/** Parse a versioned ciphertext envelope string; fails closed on reserved/unknown algorithms. */
export function parseCipherEnvelope(encoded: string): VaultBlobDTO {
  if (typeof encoded !== 'string') {
    throw new VaultError('invalid_envelope', 'Ciphertext envelope must be a string');
  }
  if (encoded.startsWith('clv2:pq-hybrid:')) {
    throw new VaultError(
      'unsupported_crypto_version',
      'This item uses a post-quantum hybrid envelope (clv2:pq-hybrid) that requires a newer Clavis client.',
    );
  }
  const prefix = 'clv1:aes256gcm:';
  if (!encoded.startsWith(prefix)) {
    throw new VaultError('invalid_envelope', 'Unrecognized ciphertext envelope prefix');
  }
  let rest = encoded.slice(prefix.length);
  let aadVersion: 1 | 2 | undefined;
  if (rest.startsWith('aad2:')) {
    aadVersion = 2;
    rest = rest.slice('aad2:'.length);
  } else if (rest.startsWith('aad1:')) {
    aadVersion = 1;
    rest = rest.slice('aad1:'.length);
  }
  const dot = rest.indexOf('.');
  if (dot <= 0 || dot === rest.length - 1 || rest.indexOf('.', dot + 1) !== -1) {
    throw new VaultError('invalid_envelope', 'Malformed ciphertext envelope payload');
  }
  const blob: VaultBlobDTO = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: rest.slice(0, dot),
    ciphertext: rest.slice(dot + 1),
    ...(aadVersion ? { aadVersion } : {}),
    envelope: encoded,
  };
  assertBlob(blob);
  return blob;
}

export function createVaultKdf(iterations = DEFAULT_VAULT_KDF_ITERATIONS): VaultKdf {
  assertIterations(iterations);
  return {
    name: 'PBKDF2-SHA256',
    iterations,
    salt: bytesToBase64(randomBytes(16)),
  };
}

export function createArgon2idVaultKdf(options: {
  iterations?: number;
  memory?: number;
  parallelism?: number;
} = {}): VaultKdf {
  const iterations = options.iterations ?? DEFAULT_ARGON2_ITERATIONS;
  const memory = options.memory ?? DEFAULT_ARGON2_MEMORY_MIB;
  const parallelism = options.parallelism ?? DEFAULT_ARGON2_PARALLELISM;
  assertArgon2Params(iterations, memory, parallelism);
  return {
    name: 'Argon2id',
    iterations,
    memory,
    parallelism,
    salt: bytesToBase64(randomBytes(16)),
  };
}

export async function deriveVaultKey(
  password: string,
  kdf: VaultKdf,
  options: { extractable?: boolean } = {},
): Promise<CryptoKey> {
  if (typeof password !== 'string' || password.length < 8 || password.length > 1024) {
    throw new VaultError('invalid_password', 'Master password must be between 8 and 1024 characters');
  }
  const salt = base64ToBytes(kdf.salt);
  if (salt.length < 16 || salt.length > 64) {
    throw new VaultError('invalid_kdf', 'Vault salt has an invalid length');
  }

  if (kdf.name === 'Argon2id') {
    const memory = kdf.memory ?? DEFAULT_ARGON2_MEMORY_MIB;
    const parallelism = kdf.parallelism ?? DEFAULT_ARGON2_PARALLELISM;
    assertArgon2Params(kdf.iterations, memory, parallelism);
    const derived = await argon2idAsync(utf8(password), salt, {
      t: kdf.iterations,
      m: memory * 1024,
      p: parallelism,
      dkLen: 32,
    });
    const rawCopy = new Uint8Array(derived);
    derived.fill(0);
    try {
      return await crypto.subtle.importKey(
        'raw',
        rawCopy,
        { name: 'AES-GCM', length: 256 },
        options.extractable ?? false,
        ['encrypt', 'decrypt'],
      );
    } finally {
      rawCopy.fill(0);
    }
  }

  if (kdf.name !== 'PBKDF2-SHA256') {
    throw new VaultError('unsupported_kdf', `Unsupported key derivation function: ${String(kdf.name)}`);
  }
  assertIterations(kdf.iterations);

  const material = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt,
      iterations: kdf.iterations,
    },
    material,
    { name: 'AES-GCM', length: 256 },
    options.extractable ?? false,
    ['encrypt', 'decrypt'],
  );
}

export async function exportVaultKey(key: CryptoKey): Promise<string> {
  const raw = (await crypto.subtle.exportKey('raw', key)) as ArrayBuffer;
  return bytesToBase64(new Uint8Array(raw));
}

export async function importVaultKey(rawBase64: string): Promise<CryptoKey> {
  const raw = base64ToBytes(rawBase64);
  if (raw.length !== 32) throw new VaultError('invalid_key', 'Vault key must be 32 bytes');
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export async function encryptVaultItem(
  key: CryptoKey,
  plaintext: VaultItemPlaintext,
  aad: string,
  options: { aadVersion?: 1 | 2 } = {},
): Promise<VaultBlobDTO> {
  const validated = validatePlaintext(plaintext);
  const iv = randomBytes(12);
  const encoded = utf8(JSON.stringify(validated));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
    key,
    encoded,
  );
  const blob: VaultBlobDTO = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    ...(options.aadVersion ? { aadVersion: options.aadVersion } : {}),
  };
  blob.envelope = encodeCipherEnvelope(blob);
  return blob;
}

export async function decryptVaultItem(
  key: CryptoKey,
  blob: VaultBlobDTO,
  aad: string,
): Promise<VaultItemPlaintext> {
  assertBlob(blob);
  let effective = blob;
  if (typeof blob.envelope === 'string') {
    const fromEnv = parseCipherEnvelope(blob.envelope);
    if (fromEnv.iv !== blob.iv || fromEnv.ciphertext !== blob.ciphertext) {
      throw new VaultError('invalid_envelope', 'Vault envelope does not match ciphertext payload');
    }
    effective = { ...fromEnv, ...blob, aadVersion: fromEnv.aadVersion ?? blob.aadVersion };
  }
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(effective.iv),
        additionalData: utf8(aad),
        tagLength: 128,
      },
      key,
      base64ToBytes(effective.ciphertext),
    );
  } catch {
    throw new VaultError(
      'decrypt_failed',
      'Could not decrypt this item. The master password is wrong or the ciphertext was altered.',
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new VaultError('invalid_plaintext', 'Decrypted vault item is not valid JSON');
  }
  return validatePlaintext(parsed);
}

/**
 * Encrypt arbitrary raw key bytes (e.g. the 64-byte mobile sync symmetric key)
 * under the Clavis AES-256-GCM vault key so desktop clients can bridge vaults
 * without ever exposing plaintext keys to the Worker.
 */
export async function wrapRawSecret(
  key: CryptoKey,
  rawSecret: Uint8Array,
  aad: string,
): Promise<VaultBlobDTO> {
  const iv = randomBytes(12);
  const bytes = new Uint8Array(rawSecret);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
    key,
    bytes,
  );
  const blob: VaultBlobDTO = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    aadVersion: 2,
  };
  blob.envelope = encodeCipherEnvelope(blob);
  return blob;
}

export async function unwrapRawSecret(
  key: CryptoKey,
  blob: VaultBlobDTO,
  aad: string,
): Promise<Uint8Array> {
  if (typeof blob?.envelope === 'string') {
    const fromEnv = parseCipherEnvelope(blob.envelope);
    if (fromEnv.iv !== blob.iv || fromEnv.ciphertext !== blob.ciphertext) {
      throw new VaultError('invalid_envelope', 'Bridge envelope does not match ciphertext payload');
    }
  }
  assertBlob(blob);
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(blob.iv),
        additionalData: utf8(aad),
        tagLength: 128,
      },
      key,
      base64ToBytes(blob.ciphertext),
    );
    return new Uint8Array(plain);
  } catch {
    throw new VaultError('decrypt_failed', 'Could not unwrap bridge key with this vault key');
  }
}

export async function createVaultCheck(key: CryptoKey): Promise<VaultBlobDTO> {
  return encryptRaw(key, VAULT_CHECK_PLAINTEXT, VAULT_CHECK_AAD);
}

export async function verifyVaultCheck(key: CryptoKey, blob: VaultBlobDTO): Promise<boolean> {
  try {
    const value = await decryptRaw(key, blob, VAULT_CHECK_AAD);
    return timingSafeEqual(value, VAULT_CHECK_PLAINTEXT);
  } catch {
    return false;
  }
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  entropyBits: number;
}

export function generatePassword(length = 20): string {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new VaultError('invalid_length', 'Password length must be between 12 and 128');
  }
  const sets = [
    'abcdefghijkmnopqrstuvwxyz',
    'ABCDEFGHJKLMNPQRSTUVWXYZ',
    '23456789',
    '!@#$%^&*()-_=+[]{};:,.?',
  ];
  const all = sets.join('');
  const chars: string[] = sets.map((set) => set[randomInt(set.length)]);
  while (chars.length < length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export function passwordStrength(password: string): PasswordStrength {
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 32;
  const entropyBits = password.length > 0 && pool > 0 ? Math.round(password.length * Math.log2(pool)) : 0;
  const score: PasswordStrength['score'] =
    entropyBits >= 100 ? 4 : entropyBits >= 75 ? 3 : entropyBits >= 55 ? 2 : entropyBits >= 35 ? 1 : 0;
  const labels = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'] as const;
  return { score, label: labels[score], entropyBits };
}

/**
 * Validate a VaultKdf descriptor (PBKDF2-SHA256 or Argon2id) and salt length.
 * Throws VaultError('invalid_kdf') when parameters are out of supported bounds.
 */
export function validateVaultKdf(kdf: VaultKdf): void {
  if (!kdf || typeof kdf !== 'object') {
    throw new VaultError('invalid_kdf', 'Vault KDF descriptor is missing');
  }
  if (kdf.name === 'PBKDF2-SHA256') {
    assertIterations(kdf.iterations);
  } else if (kdf.name === 'Argon2id') {
    assertArgon2Params(
      kdf.iterations,
      kdf.memory ?? DEFAULT_ARGON2_MEMORY_MIB,
      kdf.parallelism ?? DEFAULT_ARGON2_PARALLELISM,
    );
  } else {
    throw new VaultError('invalid_kdf', 'Unsupported vault KDF');
  }
  try {
    const salt = base64ToBytes(kdf.salt);
    if (salt.length < 16 || salt.length > 64) {
      throw new VaultError('invalid_kdf', 'Vault salt must be 16-64 bytes of base64');
    }
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('invalid_kdf', 'Vault salt must be 16-64 bytes of base64');
  }
}

/**
 * Validate a VaultBlobDTO (header, 12-byte IV, ciphertext size bounds, and
 * optional versioned envelope consistency). Throws VaultError on any defect.
 */
export function validateVaultBlob(
  blob: VaultBlobDTO,
  options: { maxBytes?: number; checkEnvelope?: boolean } = {},
): void {
  const maxBytes = options.maxBytes ?? MAX_VAULT_BLOB_BYTES;
  if (!blob || blob.v !== 1 || blob.alg !== 'AES-256-GCM') {
    throw new VaultError('invalid_blob', 'Unsupported vault envelope');
  }
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = base64ToBytes(blob.iv);
    ciphertext = base64ToBytes(blob.ciphertext);
  } catch {
    throw new VaultError('invalid_blob', 'Vault blob encoding is invalid');
  }
  if (iv.length !== 12) throw new VaultError('invalid_blob', 'Vault IV must be 12 bytes');
  if (ciphertext.length < 17) throw new VaultError('invalid_blob', 'Vault ciphertext is too short');
  if (ciphertext.length > maxBytes) {
    throw new VaultError('invalid_blob', 'Vault ciphertext exceeds maximum allowed size');
  }
  if (options.checkEnvelope !== false && typeof blob.envelope === 'string') {
    const parsed = parseCipherEnvelope(blob.envelope);
    if (parsed.iv !== blob.iv || parsed.ciphertext !== blob.ciphertext) {
      throw new VaultError('invalid_envelope', 'Vault envelope does not match ciphertext payload');
    }
    if (blob.aadVersion && parsed.aadVersion && parsed.aadVersion !== blob.aadVersion) {
      throw new VaultError('invalid_envelope', 'Vault envelope AAD version mismatch');
    }
  }
}

function assertIterations(iterations: number): void {
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_VAULT_KDF_ITERATIONS ||
    iterations > MAX_VAULT_KDF_ITERATIONS
  ) {
    throw new VaultError('invalid_kdf', 'PBKDF2 iterations are outside the supported range');
  }
}

function assertArgon2Params(iterations: number, memory: number, parallelism: number): void {
  if (!Number.isInteger(iterations) || iterations < MIN_ARGON2_ITERATIONS || iterations > MAX_ARGON2_ITERATIONS) {
    throw new VaultError('invalid_kdf', 'Argon2id iterations must be between 1 and 10');
  }
  if (!Number.isInteger(memory) || memory < MIN_ARGON2_MEMORY_MIB || memory > MAX_ARGON2_MEMORY_MIB) {
    throw new VaultError('invalid_kdf', 'Argon2id memory must be between 16 and 1024 MiB');
  }
  if (!Number.isInteger(parallelism) || parallelism < MIN_ARGON2_PARALLELISM || parallelism > MAX_ARGON2_PARALLELISM) {
    throw new VaultError('invalid_kdf', 'Argon2id parallelism must be between 1 and 16');
  }
}

function assertBlob(blob: VaultBlobDTO): void {
  if (!blob || blob.v !== 1 || blob.alg !== 'AES-256-GCM') {
    throw new VaultError('invalid_blob', 'Unsupported vault envelope');
  }
  const iv = base64ToBytes(blob.iv);
  if (iv.length !== 12) throw new VaultError('invalid_blob', 'Vault IV must be 12 bytes');
  const ciphertext = base64ToBytes(blob.ciphertext);
  if (ciphertext.length < 17) throw new VaultError('invalid_blob', 'Vault ciphertext is too short');
}

function validatePlaintext(value: unknown): VaultItemPlaintext {
  if (!value || typeof value !== 'object') {
    throw new VaultError('invalid_plaintext', 'Vault item must be an object');
  }
  const item = value as Record<string, unknown>;
  const required = ['label', 'username', 'password'] as const;
  for (const field of required) {
    if (typeof item[field] !== 'string' || (item[field] as string).length > 4096) {
      throw new VaultError('invalid_plaintext', `Vault item field "${field}" is invalid`);
    }
  }
  const optional = ['url', 'notes', 'totp'] as const;
  for (const field of optional) {
    if (item[field] !== undefined && (typeof item[field] !== 'string' || (item[field] as string).length > 8192)) {
      throw new VaultError('invalid_plaintext', `Vault item field "${field}" is invalid`);
    }
  }
  return {
    label: item.label as string,
    username: item.username as string,
    password: item.password as string,
    ...(typeof item.url === 'string' ? { url: item.url } : {}),
    ...(typeof item.notes === 'string' ? { notes: item.notes } : {}),
    ...(typeof item.totp === 'string' ? { totp: item.totp } : {}),
  };
}

async function encryptRaw(key: CryptoKey, value: string, aad: string): Promise<VaultBlobDTO> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
    key,
    utf8(value),
  );
  return {
    v: 1,
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptRaw(key: CryptoKey, blob: VaultBlobDTO, aad: string): Promise<string> {
  assertBlob(blob);
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(blob.iv),
      additionalData: utf8(aad),
      tagLength: 128,
    },
    key,
    base64ToBytes(blob.ciphertext),
  );
  return new TextDecoder().decode(plaintext);
}

function randomInt(maxExclusive: number): number {
  if (maxExclusive <= 0) return 0;
  const limit = 256 - (256 % maxExclusive);
  const buffer = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buffer);
    if (buffer[0] < limit) return buffer[0] % maxExclusive;
  }
}
