import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { canonicalAuditCheckpointMessage } from './audit-chain';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  randomBytes,
  timingSafeEqualBytes,
  utf8,
  zeroize,
} from './encoding';
import type {
  AuditCheckpointPayloadDTO,
  HybridAuditPublicKeyDTO,
  HybridAuditSignatureDTO,
} from './security-types';

/**
 * NIST FIPS 203 (ML-KEM-768) + NIST FIPS 204 (ML-DSA-65) hybrid post-quantum
 * cryptography primitives for Clavis.
 *
 * Isolation guarantee: `@noble/post-quantum` is imported ONLY inside this
 * module and exposed exclusively via `@clavis/shared/pq` (never re-exported
 * from `@clavis/shared`) so non-PQC bundles incur zero PQC bytes.
 */

export const PQ_HYBRID_SHARE_VERSION = 'clv2:pq-hybrid-mlkem768' as const;
export const PQ_HYBRID_KEM_ALGORITHM = 'ECDH-P256+ML-KEM-768' as const;
export const PQ_HYBRID_SIG_ALGORITHM = 'ECDSA-P256+ML-DSA-65' as const;

const AUDIT_SIG_DOMAIN_PREFIX = 'clv2:audit-checkpoint:v1:';
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const EC_P256_SPKI_MIN_BYTES = 64;
const EC_P256_SPKI_MAX_BYTES = 160;
const EC_P256_SIG_BYTES = 64;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;

export interface PqHybridKemPublicKey {
  algorithm: typeof PQ_HYBRID_KEM_ALGORITHM;
  ecSpkiB64u: string;
  mlKemPubB64u: string;
}

export interface PqHybridKemPrivateKey {
  algorithm: typeof PQ_HYBRID_KEM_ALGORITHM;
  ecPkcs8B64u: string;
  ecSpkiB64u: string;
  mlKemSecB64u: string;
  mlKemPubB64u?: string;
}

export interface PqHybridKemKeypair {
  publicKey: PqHybridKemPublicKey;
  privateKey: PqHybridKemPrivateKey;
}

export type HybridAuditPublicKey = HybridAuditPublicKeyDTO;
export type HybridAuditSignature = HybridAuditSignatureDTO;

export interface HybridAuditPrivateKey {
  keyId: string;
  algorithm: typeof PQ_HYBRID_SIG_ALGORITHM;
  ecdsaPkcs8B64u: string;
  mlDsaSecB64u: string;
  createdAt: string;
}

export interface HybridAuditSigningKeypair {
  keyId: string;
  algorithm: typeof PQ_HYBRID_SIG_ALGORITHM;
  publicKey: HybridAuditPublicKey;
  privateKey: HybridAuditPrivateKey;
}

export type HybridAuditSignablePayload = string | Uint8Array | AuditCheckpointPayloadDTO;

function decodeStrictBase64Url(value: unknown, label: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL_RE.test(value)) {
    throw new Error(`Invalid base64url encoding for ${label}`);
  }
  return base64UrlToBytes(value);
}

function assertByteLength(bytes: Uint8Array, expected: number, label: string): void {
  if (bytes.length !== expected) {
    throw new Error(`Invalid ${label} length: expected ${expected} bytes, got ${bytes.length}`);
  }
}

function assertEcSpkiLength(bytes: Uint8Array, label: string): void {
  if (bytes.length < EC_P256_SPKI_MIN_BYTES || bytes.length > EC_P256_SPKI_MAX_BYTES) {
    throw new Error(`Invalid ${label} SPKI length: ${bytes.length}`);
  }
}

async function deriveHybridShareAesKey(input: {
  ssPq: Uint8Array;
  ssClassical: Uint8Array;
  ctMlKem: Uint8Array;
  epkSpki: Uint8Array;
  pkMlKem: Uint8Array;
  pkEcSpki: Uint8Array;
  aadLabel: string;
  usage: 'encrypt' | 'decrypt';
}): Promise<CryptoKey> {
  const transcript = concatBytes(input.ctMlKem, input.epkSpki, input.pkMlKem, input.pkEcSpki);
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-512', transcript));
  const ikm = concatBytes(input.ssPq, input.ssClassical);
  try {
    const hkdfKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-512',
        salt,
        info: utf8(`${PQ_HYBRID_SHARE_VERSION}:kem:${input.aadLabel}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      [input.usage],
    );
  } finally {
    zeroize(ikm, salt);
  }
}

// ------------------------------------------------------------ A. FIPS 203 Hybrid KEM Shares

/**
 * Generate a recipient hybrid KEM keypair combining WebCrypto ECDH P-256
 * (SPKI/PKCS8) and NIST FIPS 203 ML-KEM-768.
 */
export async function generatePqHybridShareKeypair(): Promise<PqHybridKemKeypair> {
  const ecPair = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const ecSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ecPair.publicKey)) as ArrayBuffer);
  const ecPkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', ecPair.privateKey)) as ArrayBuffer);
  const mlKem = ml_kem768.keygen();
  try {
    const ecSpkiB64u = bytesToBase64Url(ecSpki);
    const ecPkcs8B64u = bytesToBase64Url(ecPkcs8);
    const mlKemPubB64u = bytesToBase64Url(mlKem.publicKey);
    const mlKemSecB64u = bytesToBase64Url(mlKem.secretKey);
    return {
      publicKey: {
        algorithm: PQ_HYBRID_KEM_ALGORITHM,
        ecSpkiB64u,
        mlKemPubB64u,
      },
      privateKey: {
        algorithm: PQ_HYBRID_KEM_ALGORITHM,
        ecPkcs8B64u,
        ecSpkiB64u,
        mlKemSecB64u,
        mlKemPubB64u,
      },
    };
  } finally {
    zeroize(ecPkcs8, mlKem.secretKey);
  }
}

/**
 * Encrypt a plaintext share to a recipient's ECDH-P256+ML-KEM-768 hybrid public
 * key using IETF LAMPS-style transcript-bound HKDF-SHA-512 and AES-256-GCM.
 */
export async function encryptPqHybridShare(
  plaintext: string,
  recipientPublicKey: PqHybridKemPublicKey,
  aadLabel: string,
): Promise<{ cryptoVersion: typeof PQ_HYBRID_SHARE_VERSION; envelope: string }> {
  if (!recipientPublicKey || recipientPublicKey.algorithm !== PQ_HYBRID_KEM_ALGORITHM) {
    throw new Error('Unsupported PQ hybrid KEM public key algorithm');
  }
  const pkEcSpki = decodeStrictBase64Url(recipientPublicKey.ecSpkiB64u, 'recipient EC SPKI');
  assertEcSpkiLength(pkEcSpki, 'recipient EC');
  const pkMlKem = decodeStrictBase64Url(recipientPublicKey.mlKemPubB64u, 'recipient ML-KEM-768 public key');
  assertByteLength(pkMlKem, ml_kem768.lengths.publicKey!, 'ML-KEM-768 public key');

  const recipientEcKey = await crypto.subtle.importKey(
    'spki',
    pkEcSpki,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const ephemeral = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;

  let ssClassical: Uint8Array<ArrayBuffer> | null = null;
  let ssPq: Uint8Array | null = null;
  let plainBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const epkSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ephemeral.publicKey)) as ArrayBuffer);
    const derivedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: recipientEcKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
      ephemeral.privateKey,
      256,
    );
    ssClassical = new Uint8Array(derivedBits);

    const encap = ml_kem768.encapsulate(pkMlKem);
    ssPq = encap.sharedSecret;
    const ctMlKem = encap.cipherText;

    const aesKey = await deriveHybridShareAesKey({
      ssPq,
      ssClassical,
      ctMlKem,
      epkSpki,
      pkMlKem,
      pkEcSpki,
      aadLabel,
      usage: 'encrypt',
    });

    const iv = randomBytes(AES_GCM_IV_BYTES);
    plainBytes = utf8(plaintext);
    const aesCt = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData: utf8(`${PQ_HYBRID_SHARE_VERSION}:share:${aadLabel}`),
          tagLength: 128,
        },
        aesKey,
        plainBytes,
      ),
    );

    return {
      cryptoVersion: PQ_HYBRID_SHARE_VERSION,
      envelope: `${PQ_HYBRID_SHARE_VERSION}:${bytesToBase64Url(epkSpki)}.${bytesToBase64Url(ctMlKem)}.${bytesToBase64Url(iv)}.${bytesToBase64Url(aesCt)}`,
    };
  } finally {
    zeroize(ssClassical, ssPq, plainBytes);
  }
}

/**
 * Decrypt a `clv2:pq-hybrid-mlkem768` share envelope using the recipient's
 * hybrid private key. Fails closed on any prefix, size, transcript, KEM, ECDH,
 * AAD, or AES-GCM tag mismatch.
 */
export async function decryptPqHybridShare(
  envelope: string,
  recipientPrivateKey: PqHybridKemPrivateKey,
  aadLabel: string,
): Promise<string> {
  if (!recipientPrivateKey || recipientPrivateKey.algorithm !== PQ_HYBRID_KEM_ALGORITHM) {
    throw new Error('Unsupported PQ hybrid KEM private key algorithm');
  }
  const prefix = `${PQ_HYBRID_SHARE_VERSION}:`;
  if (typeof envelope !== 'string' || !envelope.startsWith(prefix)) {
    throw new Error('Unsupported PQ hybrid share envelope prefix');
  }
  const segments = envelope.slice(prefix.length).split('.');
  if (segments.length !== 4) {
    throw new Error('Malformed PQ hybrid share envelope (expected 4 segments)');
  }

  const epkSpki = decodeStrictBase64Url(segments[0], 'ephemeral EC SPKI');
  assertEcSpkiLength(epkSpki, 'ephemeral EC');
  const ctMlKem = decodeStrictBase64Url(segments[1], 'ML-KEM-768 ciphertext');
  assertByteLength(ctMlKem, ml_kem768.lengths.cipherText!, 'ML-KEM-768 ciphertext');
  const iv = decodeStrictBase64Url(segments[2], 'AES-GCM IV');
  assertByteLength(iv, AES_GCM_IV_BYTES, 'AES-GCM IV');
  const aesCt = decodeStrictBase64Url(segments[3], 'AES-GCM ciphertext');
  if (aesCt.length < AES_GCM_TAG_BYTES) {
    throw new Error('AES-GCM ciphertext is shorter than authentication tag');
  }

  const pkEcSpki = decodeStrictBase64Url(recipientPrivateKey.ecSpkiB64u, 'recipient EC SPKI');
  assertEcSpkiLength(pkEcSpki, 'recipient EC');

  let ecPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let skMlKem: Uint8Array<ArrayBuffer> | null = null;
  let ssClassical: Uint8Array<ArrayBuffer> | null = null;
  let ssPq: Uint8Array | null = null;
  let plainBuf: ArrayBuffer | null = null;

  try {
    ecPkcs8 = decodeStrictBase64Url(recipientPrivateKey.ecPkcs8B64u, 'recipient EC PKCS8');
    skMlKem = decodeStrictBase64Url(recipientPrivateKey.mlKemSecB64u, 'recipient ML-KEM-768 secret key');
    assertByteLength(skMlKem, ml_kem768.lengths.secretKey!, 'ML-KEM-768 secret key');

    const pkMlKem = ml_kem768.getPublicKey(skMlKem);
    if (recipientPrivateKey.mlKemPubB64u !== undefined) {
      const providedPkMlKem = decodeStrictBase64Url(
        recipientPrivateKey.mlKemPubB64u,
        'recipient ML-KEM-768 public key',
      );
      if (!timingSafeEqualBytes(pkMlKem, providedPkMlKem)) {
        throw new Error('ML-KEM-768 public key does not match secret key');
      }
    }

    // Validate recipient SPKI is a well-formed P-256 public key before transcript binding.
    await crypto.subtle.importKey('spki', pkEcSpki, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const epkKey = await crypto.subtle.importKey(
      'spki',
      epkSpki,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const ecPrivateKey = await crypto.subtle.importKey(
      'pkcs8',
      ecPkcs8,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );

    const derivedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: epkKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
      ecPrivateKey,
      256,
    );
    ssClassical = new Uint8Array(derivedBits);
    ssPq = ml_kem768.decapsulate(ctMlKem, skMlKem);

    const aesKey = await deriveHybridShareAesKey({
      ssPq,
      ssClassical,
      ctMlKem,
      epkSpki,
      pkMlKem,
      pkEcSpki,
      aadLabel,
      usage: 'decrypt',
    });

    plainBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: utf8(`${PQ_HYBRID_SHARE_VERSION}:share:${aadLabel}`),
        tagLength: 128,
      },
      aesKey,
      aesCt,
    );
    return new TextDecoder().decode(plainBuf);
  } finally {
    zeroize(ecPkcs8, skMlKem, ssClassical, ssPq, plainBuf);
  }
}

// ------------------------------------------------------ B. FIPS 204 Hybrid Audit Signatures

function canonicalAuditPayloadBytes(payload: HybridAuditSignablePayload): Uint8Array<ArrayBuffer> {
  if (typeof payload === 'string') return utf8(payload);
  if (payload instanceof Uint8Array) {
    const copy = new Uint8Array(new ArrayBuffer(payload.length));
    copy.set(payload);
    return copy;
  }
  return utf8(canonicalAuditCheckpointMessage(payload));
}

async function computeAuditCheckpointDigest(
  payload: HybridAuditSignablePayload,
): Promise<Uint8Array<ArrayBuffer>> {
  const canonicalBytes = canonicalAuditPayloadBytes(payload);
  const input = concatBytes(utf8(AUDIT_SIG_DOMAIN_PREFIX), canonicalBytes);
  return new Uint8Array(await crypto.subtle.digest('SHA-512', input));
}

/**
 * Generate a hybrid audit checkpoint signing keypair combining WebCrypto
 * ECDSA P-256 and NIST FIPS 204 ML-DSA-65.
 */
export async function generateHybridAuditSigningKeypair(): Promise<HybridAuditSigningKeypair> {
  const ecdsaPair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const ecdsaSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ecdsaPair.publicKey)) as ArrayBuffer);
  const ecdsaPkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', ecdsaPair.privateKey)) as ArrayBuffer);
  const mlDsa = ml_dsa65.keygen();
  try {
    const pubHash = new Uint8Array(
      await crypto.subtle.digest('SHA-256', concatBytes(ecdsaSpki, mlDsa.publicKey)),
    );
    const keyId = `pqsig_${bytesToBase64Url(pubHash.subarray(0, 12))}`;
    const createdAt = new Date().toISOString();
    const ecdsaSpkiB64u = bytesToBase64Url(ecdsaSpki);
    const ecdsaPkcs8B64u = bytesToBase64Url(ecdsaPkcs8);
    const mlDsaPubB64u = bytesToBase64Url(mlDsa.publicKey);
    const mlDsaSecB64u = bytesToBase64Url(mlDsa.secretKey);
    return {
      keyId,
      algorithm: PQ_HYBRID_SIG_ALGORITHM,
      publicKey: {
        keyId,
        algorithm: PQ_HYBRID_SIG_ALGORITHM,
        ecdsaSpkiB64u,
        mlDsaPubB64u,
        createdAt,
      },
      privateKey: {
        keyId,
        algorithm: PQ_HYBRID_SIG_ALGORITHM,
        ecdsaPkcs8B64u,
        mlDsaSecB64u,
        createdAt,
      },
    };
  } finally {
    zeroize(ecdsaPkcs8, mlDsa.secretKey);
  }
}

/**
 * Sign an audit checkpoint payload with BOTH ECDSA P-256 (SHA-256) and
 * NIST FIPS 204 ML-DSA-65 over a domain-separated SHA-512 digest.
 */
export async function signHybridAuditPayload(
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  if (!privateKey || privateKey.algorithm !== PQ_HYBRID_SIG_ALGORITHM || !privateKey.keyId) {
    throw new Error('Unsupported hybrid audit signing private key');
  }
  let ecdsaPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let skMlDsa: Uint8Array<ArrayBuffer> | null = null;
  try {
    ecdsaPkcs8 = decodeStrictBase64Url(privateKey.ecdsaPkcs8B64u, 'ECDSA P-256 PKCS8');
    skMlDsa = decodeStrictBase64Url(privateKey.mlDsaSecB64u, 'ML-DSA-65 secret key');
    assertByteLength(skMlDsa, ml_dsa65.lengths.secretKey!, 'ML-DSA-65 secret key');

    const digest = await computeAuditCheckpointDigest(payload);
    const ecdsaKey = await crypto.subtle.importKey(
      'pkcs8',
      ecdsaPkcs8,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    const ecdsaSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecdsaKey, digest),
    );
    const mlDsaSig = ml_dsa65.sign(digest, skMlDsa);

    return {
      algorithm: PQ_HYBRID_SIG_ALGORITHM,
      keyId: privateKey.keyId,
      ecdsaSigB64u: bytesToBase64Url(ecdsaSig),
      mlDsaSigB64u: bytesToBase64Url(mlDsaSig),
    };
  } finally {
    zeroize(ecdsaPkcs8, skMlDsa);
  }
}

/**
 * Verify a hybrid `ECDSA-P256+ML-DSA-65` audit checkpoint signature.
 * Returns `true` ONLY if BOTH ECDSA P-256 and ML-DSA-65 signatures verify
 * cleanly; fails closed (`false`) on any mismatch or malformed input.
 */
export async function verifyHybridAuditPayload(
  payload: HybridAuditSignablePayload,
  signature: HybridAuditSignature,
  publicKey: HybridAuditPublicKey,
): Promise<boolean> {
  try {
    if (
      !signature ||
      !publicKey ||
      signature.algorithm !== PQ_HYBRID_SIG_ALGORITHM ||
      publicKey.algorithm !== PQ_HYBRID_SIG_ALGORITHM ||
      !signature.keyId ||
      signature.keyId !== publicKey.keyId
    ) {
      return false;
    }

    const ecdsaSpki = decodeStrictBase64Url(publicKey.ecdsaSpkiB64u, 'ECDSA P-256 SPKI');
    assertEcSpkiLength(ecdsaSpki, 'ECDSA P-256');
    const mlDsaPub = decodeStrictBase64Url(publicKey.mlDsaPubB64u, 'ML-DSA-65 public key');
    assertByteLength(mlDsaPub, ml_dsa65.lengths.publicKey!, 'ML-DSA-65 public key');
    const ecdsaSig = decodeStrictBase64Url(signature.ecdsaSigB64u, 'ECDSA P-256 signature');
    assertByteLength(ecdsaSig, EC_P256_SIG_BYTES, 'ECDSA P-256 signature');
    const mlDsaSig = decodeStrictBase64Url(signature.mlDsaSigB64u, 'ML-DSA-65 signature');
    assertByteLength(mlDsaSig, ml_dsa65.lengths.signature!, 'ML-DSA-65 signature');

    const digest = await computeAuditCheckpointDigest(payload);
    const ecdsaKey = await crypto.subtle.importKey(
      'spki',
      ecdsaSpki,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const ecdsaValid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      ecdsaKey,
      ecdsaSig,
      digest,
    );
    const mlDsaValid = ml_dsa65.verify(mlDsaSig, digest, mlDsaPub);
    return ecdsaValid === true && mlDsaValid === true;
  } catch {
    return false;
  }
}
