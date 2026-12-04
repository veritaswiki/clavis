import { argon2idAsync } from '@noble/hashes/argon2.js';
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  randomBytes,
  timingSafeEqualBytes,
  utf8,
  zeroize,
} from './encoding';
import {
  BW_CIPHER_TYPE_LOGIN,
  BW_KDF_ARGON2ID,
  type BwCipherDTO,
  type BwKdfConfig,
  type BwLoginCipherPayload,
} from './bitwarden-types';
import type { VaultItemPlaintext } from './types';

/**
 * Clean-room Bitwarden-compatible sync protocol & client crypto.
 *
 * Written strictly from public protocol specifications. The Worker never sees
 * plaintext vault credentials: every cipher field, folder name, and attachment
 * blob is validated to be an opaque client-encrypted CipherString or binary.
 */

const B64_PART = /^[A-Za-z0-9+/]+=*$/;

/**
 * Validate that a string conforms to a client-encrypted CipherString envelope:
 *   - Type 0 (AES-256-CBC):              `0.<iv>|<ct>`
 *   - Type 2 (AES-256-CBC + HMAC-SHA256): `2.<iv>|<ct>|<mac>`
 *   - Type 3–6 (RSA-OAEP envelopes):      `<3|4|5|6>.<ct>`
 *
 * Rejects unencrypted plaintext strings so the server never accidentally
 * persists plaintext secrets sent by a buggy client.
 */
export function isValidCipherString(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 6 || value.length > 65_536) return false;
  const dot = value.indexOf('.');
  if (dot <= 0) return false;
  const typeStr = value.slice(0, dot);
  const body = value.slice(dot + 1);
  if (!body) return false;

  if (typeStr === '2') {
    const parts = body.split('|');
    return parts.length === 3 && parts.every((p) => p.length >= 4 && B64_PART.test(p));
  }
  if (typeStr === '0') {
    const parts = body.split('|');
    return parts.length === 2 && parts.every((p) => p.length >= 4 && B64_PART.test(p));
  }
  if (typeStr === '3' || typeStr === '4' || typeStr === '5' || typeStr === '6') {
    return body.length >= 8 && B64_PART.test(body);
  }
  return false;
}

// ------------------------------------------------------------------ clean-room client crypto

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.length));
  out.set(bytes);
  return out;
}

/**
 * Clean-room derivation of a 32-byte Master Key using either PBKDF2-SHA256
 * (type 0) or Argon2id (type 1, salt = SHA-256(lowercase email)).
 */
export async function deriveBwMasterKey(
  email: string,
  masterPassword: string,
  config: BwKdfConfig,
): Promise<Uint8Array<ArrayBuffer>> {
  const normalizedEmail = email.trim().toLowerCase();
  const pwBytes = utf8(masterPassword);
  let derived: Uint8Array | null = null;
  try {
    if (config.kdf === BW_KDF_ARGON2ID) {
      const memory = config.kdfMemory ?? 64;
      const parallelism = config.kdfParallelism ?? 4;
      const saltBuf = await crypto.subtle.digest('SHA-256', utf8(normalizedEmail));
      derived = await argon2idAsync(pwBytes, new Uint8Array(saltBuf), {
        t: config.kdfIterations,
        m: memory * 1024,
        p: parallelism,
        dkLen: 32,
      });
      return toArrayBufferView(derived);
    }

    const pwKey = await crypto.subtle.importKey('raw', pwBytes, { name: 'PBKDF2' }, false, [
      'deriveBits',
    ]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: utf8(normalizedEmail),
        iterations: config.kdfIterations,
      },
      pwKey,
      256,
    );
    return new Uint8Array(bits);
  } finally {
    zeroize(pwBytes, derived);
  }
}

/** Derive the client authentication hash sent to `/identity/connect/token`. */
export async function deriveBwMasterPasswordHash(
  masterKeyBytes: Uint8Array,
  masterPassword: string,
): Promise<string> {
  const mkCopy = toArrayBufferView(masterKeyBytes);
  const pwSalt = utf8(masterPassword);
  let authHashBits: ArrayBuffer | null = null;
  try {
    const mkAsKey = await crypto.subtle.importKey('raw', mkCopy, { name: 'PBKDF2' }, false, [
      'deriveBits',
    ]);
    authHashBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: 'SHA-256',
        salt: pwSalt,
        iterations: 1,
      },
      mkAsKey,
      256,
    );
    return bytesToBase64(new Uint8Array(authHashBits));
  } finally {
    zeroize(mkCopy, pwSalt, authHashBits);
  }
}

/** Stretch a 32-byte Master Key via HKDF-Expand into 32B enc + 32B mac keys. */
export async function stretchBwMasterKey(
  masterKeyBytes: Uint8Array,
): Promise<{ encKeyBytes: Uint8Array<ArrayBuffer>; macKeyBytes: Uint8Array<ArrayBuffer> }> {
  const mkCopy = toArrayBufferView(masterKeyBytes);
  try {
    const prk = await crypto.subtle.importKey(
      'raw',
      mkCopy,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const encKeyBytes = new Uint8Array(
      await crypto.subtle.sign('HMAC', prk, concatBytes(utf8('enc'), new Uint8Array([1]))),
    );
    const macKeyBytes = new Uint8Array(
      await crypto.subtle.sign('HMAC', prk, concatBytes(utf8('mac'), new Uint8Array([1]))),
    );
    return { encKeyBytes, macKeyBytes };
  } finally {
    zeroize(mkCopy);
  }
}

/** Encrypt bytes into an EncType-2 (`2.<iv>|<ct>|<mac>`) CipherString. */
export async function encryptBwCipherBytes(
  plaintext: Uint8Array,
  encKeyBytes: Uint8Array,
  macKeyBytes: Uint8Array,
): Promise<string> {
  const iv = randomBytes(16);
  const encCopy = toArrayBufferView(encKeyBytes);
  const macCopy = toArrayBufferView(macKeyBytes);
  const plainCopy = toArrayBufferView(plaintext);
  try {
    const aesKey = await crypto.subtle.importKey('raw', encCopy, { name: 'AES-CBC' }, false, [
      'encrypt',
    ]);
    const ctBuf = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, plainCopy);
    const ctBytes = new Uint8Array(ctBuf);
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      macCopy,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const macBytes = new Uint8Array(
      await crypto.subtle.sign('HMAC', hmacKey, concatBytes(iv, ctBytes)),
    );
    return `2.${bytesToBase64(iv)}|${bytesToBase64(ctBytes)}|${bytesToBase64(macBytes)}`;
  } finally {
    zeroize(encCopy, macCopy, plainCopy);
  }
}

/** Authenticate (HMAC-SHA256) and decrypt an EncType-2 CipherString. */
export async function decryptBwCipherBytes(
  cipherString: string,
  encKeyBytes: Uint8Array,
  macKeyBytes: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!cipherString.startsWith('2.')) {
    throw new Error('Unsupported CipherString type (expected EncType 2)');
  }
  const parts = cipherString.slice(2).split('|');
  if (parts.length !== 3) throw new Error('Malformed EncType-2 CipherString');
  const iv = base64ToBytes(parts[0]!);
  const ct = base64ToBytes(parts[1]!);
  const mac = base64ToBytes(parts[2]!);
  if (iv.length !== 16 || mac.length !== 32) {
    throw new Error('Invalid IV or MAC length in CipherString');
  }
  const encCopy = toArrayBufferView(encKeyBytes);
  const macCopy = toArrayBufferView(macKeyBytes);
  try {
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      macCopy,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const expectedMac = new Uint8Array(
      await crypto.subtle.sign('HMAC', hmacKey, concatBytes(iv, ct)),
    );
    if (!timingSafeEqualBytes(mac, expectedMac)) {
      throw new Error('CipherString MAC verification failed (wrong password or altered ciphertext)');
    }
    const aesKey = await crypto.subtle.importKey('raw', encCopy, { name: 'AES-CBC' }, false, [
      'decrypt',
    ]);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, ct);
    return new Uint8Array(plainBuf);
  } finally {
    zeroize(encCopy, macCopy);
  }
}

/** Encrypt a UTF-8 string using a 64-byte vault symmetric key (32B enc + 32B mac). */
export async function encryptBwString(plaintext: string, symmetricKey64: Uint8Array): Promise<string> {
  if (symmetricKey64.length !== 64) throw new Error('Vault symmetric key must be 64 bytes');
  const plainBytes = utf8(plaintext);
  try {
    return await encryptBwCipherBytes(
      plainBytes,
      symmetricKey64.subarray(0, 32),
      symmetricKey64.subarray(32, 64),
    );
  } finally {
    zeroize(plainBytes);
  }
}

/** Decrypt an EncType-2 CipherString to UTF-8 using a 64-byte vault symmetric key. */
export async function decryptBwString(cipherString: string, symmetricKey64: Uint8Array): Promise<string> {
  if (symmetricKey64.length !== 64) throw new Error('Vault symmetric key must be 64 bytes');
  const bytes = await decryptBwCipherBytes(
    cipherString,
    symmetricKey64.subarray(0, 32),
    symmetricKey64.subarray(32, 64),
  );
  try {
    return new TextDecoder().decode(bytes);
  } finally {
    zeroize(bytes);
  }
}

/** Generate initial mobile sync credentials and a fresh 64-byte vault symmetric key. */
export async function createBwInitialKeyMaterial(
  email: string,
  masterPassword: string,
  config: BwKdfConfig,
): Promise<{
  masterPasswordHash: string;
  encryptedSymmetricKey: string;
  symmetricKey: Uint8Array<ArrayBuffer>;
}> {
  const masterKey = await deriveBwMasterKey(email, masterPassword, config);
  let encKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  let macKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterPasswordHash = await deriveBwMasterPasswordHash(masterKey, masterPassword);
    const stretched = await stretchBwMasterKey(masterKey);
    encKeyBytes = stretched.encKeyBytes;
    macKeyBytes = stretched.macKeyBytes;
    const symmetricKey = randomBytes(64);
    const encryptedSymmetricKey = await encryptBwCipherBytes(symmetricKey, encKeyBytes, macKeyBytes);
    return { masterPasswordHash, encryptedSymmetricKey, symmetricKey };
  } finally {
    zeroize(masterKey, encKeyBytes, macKeyBytes);
  }
}

/**
 * Safely rotate sync credentials without losing vault data:
 * derives the current stretched key, unwraps the existing 64-byte symmetric
 * key, and rewraps that exact same key under the new passphrase/KDF.
 */
export async function rewrapBwKeyMaterial(input: {
  currentEmail: string;
  currentPassword: string;
  currentKdf: BwKdfConfig;
  currentEncryptedKey: string;
  newEmail: string;
  newPassword: string;
  newKdf: BwKdfConfig;
}): Promise<{
  currentMasterPasswordHash: string;
  newMasterPasswordHash: string;
  newEncryptedSymmetricKey: string;
  symmetricKey: Uint8Array<ArrayBuffer>;
}> {
  const currentMasterKey = await deriveBwMasterKey(
    input.currentEmail,
    input.currentPassword,
    input.currentKdf,
  );
  let currentEnc: Uint8Array<ArrayBuffer> | null = null;
  let currentMac: Uint8Array<ArrayBuffer> | null = null;
  let newMasterKey: Uint8Array<ArrayBuffer> | null = null;
  let newEnc: Uint8Array<ArrayBuffer> | null = null;
  let newMac: Uint8Array<ArrayBuffer> | null = null;
  try {
    const currentMasterPasswordHash = await deriveBwMasterPasswordHash(
      currentMasterKey,
      input.currentPassword,
    );
    const currentStretched = await stretchBwMasterKey(currentMasterKey);
    currentEnc = currentStretched.encKeyBytes;
    currentMac = currentStretched.macKeyBytes;
    const symmetricKey = await decryptBwCipherBytes(
      input.currentEncryptedKey,
      currentEnc,
      currentMac,
    );
    if (symmetricKey.length !== 64) {
      zeroize(symmetricKey);
      throw new Error('Unwrapped symmetric key has invalid length');
    }
    newMasterKey = await deriveBwMasterKey(input.newEmail, input.newPassword, input.newKdf);
    const newMasterPasswordHash = await deriveBwMasterPasswordHash(newMasterKey, input.newPassword);
    const newStretched = await stretchBwMasterKey(newMasterKey);
    newEnc = newStretched.encKeyBytes;
    newMac = newStretched.macKeyBytes;
    const newEncryptedSymmetricKey = await encryptBwCipherBytes(symmetricKey, newEnc, newMac);
    return {
      currentMasterPasswordHash,
      newMasterPasswordHash,
      newEncryptedSymmetricKey,
      symmetricKey,
    };
  } finally {
    zeroize(currentMasterKey, currentEnc, currentMac, newMasterKey, newEnc, newMac);
  }
}

/** Unwrap the 64-byte vault symmetric key locally from an account's encrypted key. */
export async function unwrapBwSymmetricKey(
  email: string,
  masterPassword: string,
  kdf: BwKdfConfig,
  encryptedSymmetricKey: string,
): Promise<{ symmetricKey: Uint8Array<ArrayBuffer>; masterPasswordHash: string }> {
  const masterKey = await deriveBwMasterKey(email, masterPassword, kdf);
  let encKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  let macKeyBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterPasswordHash = await deriveBwMasterPasswordHash(masterKey, masterPassword);
    const stretched = await stretchBwMasterKey(masterKey);
    encKeyBytes = stretched.encKeyBytes;
    macKeyBytes = stretched.macKeyBytes;
    const symmetricKey = await decryptBwCipherBytes(encryptedSymmetricKey, encKeyBytes, macKeyBytes);
    if (symmetricKey.length !== 64) {
      zeroize(symmetricKey);
      throw new Error('Unwrapped symmetric key has invalid length');
    }
    return { symmetricKey, masterPasswordHash };
  } finally {
    zeroize(masterKey, encKeyBytes, macKeyBytes);
  }
}

/** Encrypt a Clavis VaultItemPlaintext into a Bitwarden-compatible Type-1 Login cipher payload. */
export async function encryptBwLoginCipherPayload(
  plaintext: VaultItemPlaintext,
  symmetricKey64: Uint8Array,
  options: { id?: string; origin?: string } = {},
): Promise<BwLoginCipherPayload> {
  const uriTarget = plaintext.url?.trim() || options.origin?.trim() || null;
  const [name, username, password, notes, totp, uri] = await Promise.all([
    encryptBwString(plaintext.label || uriTarget || 'Login', symmetricKey64),
    plaintext.username ? encryptBwString(plaintext.username, symmetricKey64) : Promise.resolve(null),
    plaintext.password ? encryptBwString(plaintext.password, symmetricKey64) : Promise.resolve(null),
    plaintext.notes ? encryptBwString(plaintext.notes, symmetricKey64) : Promise.resolve(null),
    plaintext.totp ? encryptBwString(plaintext.totp, symmetricKey64) : Promise.resolve(null),
    uriTarget ? encryptBwString(uriTarget, symmetricKey64) : Promise.resolve(null),
  ]);
  return {
    ...(options.id ? { id: options.id } : {}),
    type: BW_CIPHER_TYPE_LOGIN,
    folderId: null,
    name,
    notes,
    favorite: false,
    reprompt: 0,
    login: {
      username,
      password,
      totp,
      uris: uri ? [{ uri, match: null }] : [],
    },
  };
}

/** Decrypt a Bitwarden-compatible Type-1 Login cipher into a VaultItemPlaintext. */
export async function decryptBwLoginCipher(
  cipher: BwCipherDTO,
  symmetricKey64: Uint8Array,
): Promise<VaultItemPlaintext | null> {
  if (cipher.type !== BW_CIPHER_TYPE_LOGIN) return null;
  const login = cipher.login ?? {};
  const label = await decryptBwString(cipher.name, symmetricKey64);
  const username =
    typeof login.username === 'string' ? await decryptBwString(login.username, symmetricKey64) : '';
  const password =
    typeof login.password === 'string' ? await decryptBwString(login.password, symmetricKey64) : '';
  const notes =
    typeof cipher.notes === 'string' ? await decryptBwString(cipher.notes, symmetricKey64) : undefined;
  const totp =
    typeof login.totp === 'string' ? await decryptBwString(login.totp, symmetricKey64) : undefined;
  let url: string | undefined;
  if (Array.isArray(login.uris) && login.uris.length > 0) {
    const first = login.uris[0] as Record<string, unknown> | undefined;
    if (first && typeof first.uri === 'string') {
      url = await decryptBwString(first.uri, symmetricKey64);
    }
  }
  return {
    label,
    username,
    password,
    ...(url ? { url } : {}),
    ...(notes ? { notes } : {}),
    ...(totp ? { totp } : {}),
  };
}
