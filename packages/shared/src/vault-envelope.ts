import { base64ToBytes } from './encoding';
import { MAX_VAULT_BLOB_BYTES, type CryptoVersion, type VaultBlobDTO } from './types';
import { VaultError } from './vault-password';

export const VAULT_CHECK_PLAINTEXT = 'clavis:vault-check:v1';
export const VAULT_CHECK_AAD = 'clavis:vault-check:v1';
export const VAULT_BRIDGE_AAD_PREFIX = 'clavis:vault-bridge:v1';
export const VAULT_AAD_PREFIX = 'clavis:vault-item:v1';
export const VAULT_AAD_V2_PREFIX = 'clavis:vault-item:v2';

export interface VaultItemAadV2Input {
  accountId: string;
  identityId?: string;
  itemId: string;
  origin: string;
  cryptoVersion?: CryptoVersion;
}

export function vaultItemAad(identityId: string, itemId: string): string {
  if (!identityId || !itemId) throw new VaultError('invalid_binding', 'Vault item binding is incomplete');
  return `${VAULT_AAD_PREFIX}:${identityId}:${itemId}`;
}

export function vaultBridgeAad(accountId: string): string {
  if (!accountId) throw new VaultError('invalid_binding', 'Vault bridge binding requires accountId');
  return `${VAULT_BRIDGE_AAD_PREFIX}:${accountId}`;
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

export function encodeCipherEnvelope(blob: VaultBlobDTO): string {
  decodeVaultBlob(blob, { checkEnvelope: false });
  const aadTag = blob.aadVersion === 2 ? 'aad2' : 'aad1';
  return `clv1:aes256gcm:${aadTag}:${blob.iv}.${blob.ciphertext}`;
}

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
  decodeVaultBlob(blob, { checkEnvelope: false });
  return blob;
}

export function decodeVaultBlob(
  blob: VaultBlobDTO,
  options: { maxBytes?: number; checkEnvelope?: boolean; envelopeMismatchMessage?: string } = {},
): { iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> } {
  if (!blob || typeof blob !== 'object' || blob.v !== 1 || blob.alg !== 'AES-256-GCM') {
    throw new VaultError('invalid_blob', 'Unsupported vault envelope');
  }
  const rawBlob = blob as unknown as Record<string, unknown>;
  if (rawBlob.aadVersion !== undefined && rawBlob.aadVersion !== 1 && rawBlob.aadVersion !== 2) {
    throw new VaultError('invalid_blob', 'Unsupported vault AAD version');
  }
  if (rawBlob.envelope !== undefined && typeof rawBlob.envelope !== 'string') {
    throw new VaultError('invalid_envelope', 'Vault envelope must be a string');
  }
  if (rawBlob.cryptoVersion !== undefined && rawBlob.cryptoVersion !== 'clv1:aes256gcm') {
    throw new VaultError('unsupported_crypto_version', 'Unsupported vault cryptoVersion');
  }
  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = base64ToBytes(blob.iv);
    ciphertext = base64ToBytes(blob.ciphertext);
  } catch {
    throw new VaultError('invalid_blob', 'Vault blob encoding is invalid');
  }
  if (iv.length !== 12) throw new VaultError('invalid_blob', 'Vault IV must be 12 bytes');
  if (ciphertext.length < 17) throw new VaultError('invalid_blob', 'Vault ciphertext is too short');
  if (options.maxBytes !== undefined && ciphertext.length > options.maxBytes) {
    throw new VaultError('invalid_blob', 'Vault ciphertext exceeds maximum allowed size');
  }
  if (options.checkEnvelope && typeof blob.envelope === 'string') {
    const parsed = parseCipherEnvelope(blob.envelope);
    if (parsed.iv !== blob.iv || parsed.ciphertext !== blob.ciphertext) {
      throw new VaultError(
        'invalid_envelope',
        options.envelopeMismatchMessage ?? 'Vault envelope does not match ciphertext payload',
      );
    }
    if (blob.aadVersion && parsed.aadVersion && parsed.aadVersion !== blob.aadVersion) {
      throw new VaultError('invalid_envelope', 'Vault envelope AAD version mismatch');
    }
  }
  return { iv, ciphertext };
}

export function validateVaultBlob(
  blob: VaultBlobDTO,
  options: { maxBytes?: number; checkEnvelope?: boolean } = {},
): void {
  decodeVaultBlob(blob, {
    maxBytes: options.maxBytes ?? MAX_VAULT_BLOB_BYTES,
    checkEnvelope: options.checkEnvelope !== false,
  });
}
