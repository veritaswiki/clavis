import { bytesToBase64, randomBytes, timingSafeEqual, utf8, zeroize } from './encoding';
import type { VaultBlobDTO, VaultItemPlaintext } from './types';
import { VAULT_CHECK_AAD, VAULT_CHECK_PLAINTEXT, decodeVaultBlob, encodeCipherEnvelope } from './vault-envelope';
import { VaultError, validateVaultItemPlaintext } from './vault-password';

export { VaultError, generatePassword, passwordStrength, type PasswordStrength } from './vault-password';
export * from './vault-kdf';
export {
  VAULT_AAD_PREFIX,
  VAULT_AAD_V2_PREFIX,
  VAULT_BRIDGE_AAD_PREFIX,
  VAULT_CHECK_AAD,
  VAULT_CHECK_PLAINTEXT,
  encodeCipherEnvelope,
  parseCipherEnvelope,
  validateVaultBlob,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  type VaultItemAadV2Input,
} from './vault-envelope';

export async function encryptVaultItem(
  key: CryptoKey,
  plaintext: VaultItemPlaintext,
  aad: string,
  options: { aadVersion?: 1 | 2 } = {},
): Promise<VaultBlobDTO> {
  const plainBytes = utf8(JSON.stringify(validateVaultItemPlaintext(plaintext)));
  try {
    return await encryptAesGcmBlob(key, plainBytes, aad, { aadVersion: options.aadVersion, withEnvelope: true });
  } finally {
    zeroize(plainBytes);
  }
}

export async function decryptVaultItem(
  key: CryptoKey,
  blob: VaultBlobDTO,
  aad: string,
): Promise<VaultItemPlaintext> {
  const plaintext = await decryptAesGcmBlob(key, blob, aad, {
    checkEnvelope: true,
    decryptError: 'Could not decrypt this item. The master password is wrong or the ciphertext was altered.',
  });
  let parsed: unknown;
  try {
    try {
      parsed = JSON.parse(new TextDecoder().decode(plaintext));
    } catch {
      throw new VaultError('invalid_plaintext', 'Decrypted vault item is not valid JSON');
    }
  } finally {
    zeroize(plaintext);
  }
  return validateVaultItemPlaintext(parsed);
}

export async function wrapRawSecret(key: CryptoKey, rawSecret: Uint8Array, aad: string): Promise<VaultBlobDTO> {
  const copy = new Uint8Array(new ArrayBuffer(rawSecret.length));
  copy.set(rawSecret);
  try {
    return await encryptAesGcmBlob(key, copy, aad, { aadVersion: 2, withEnvelope: true });
  } finally {
    zeroize(copy);
  }
}

export async function unwrapRawSecret(key: CryptoKey, blob: VaultBlobDTO, aad: string): Promise<Uint8Array> {
  const plain = await decryptAesGcmBlob(key, blob, aad, {
    checkEnvelope: true,
    envelopeMismatchMessage: 'Bridge envelope does not match ciphertext payload',
    decryptError: 'Could not unwrap bridge key with this vault key',
  });
  return new Uint8Array(plain);
}

export async function createVaultCheck(key: CryptoKey): Promise<VaultBlobDTO> {
  return encryptAesGcmBlob(key, utf8(VAULT_CHECK_PLAINTEXT), VAULT_CHECK_AAD);
}

export async function verifyVaultCheck(key: CryptoKey, blob: VaultBlobDTO): Promise<boolean> {
  let plain: ArrayBuffer | null = null;
  try {
    plain = await decryptAesGcmBlob(key, blob, VAULT_CHECK_AAD, { checkEnvelope: false, decryptError: 'Vault check failed' });
    return timingSafeEqual(new TextDecoder().decode(plain), VAULT_CHECK_PLAINTEXT);
  } catch {
    return false;
  } finally {
    zeroize(plain);
  }
}

async function encryptAesGcmBlob(
  key: CryptoKey,
  plaintext: Uint8Array<ArrayBuffer>,
  aad: string,
  options: { aadVersion?: 1 | 2; withEnvelope?: boolean } = {},
): Promise<VaultBlobDTO> {
  const iv = randomBytes(12);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
    key,
    plaintext,
  );
  const blob: VaultBlobDTO = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    ...(options.aadVersion ? { aadVersion: options.aadVersion } : {}),
  };
  if (options.withEnvelope) blob.envelope = encodeCipherEnvelope(blob);
  return blob;
}

async function decryptAesGcmBlob(
  key: CryptoKey,
  blob: VaultBlobDTO,
  aad: string,
  options: { decryptError: string; checkEnvelope?: boolean; envelopeMismatchMessage?: string },
): Promise<ArrayBuffer> {
  const { iv, ciphertext } = decodeVaultBlob(blob, {
    checkEnvelope: options.checkEnvelope,
    envelopeMismatchMessage: options.envelopeMismatchMessage,
  });
  try {
    return await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 },
      key,
      ciphertext,
    );
  } catch {
    throw new VaultError('decrypt_failed', options.decryptError);
  }
}
