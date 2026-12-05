import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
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
import type { HybridKemAlgorithm, HybridSigAlgorithm } from './security-types';
import {
  CNSA2_KEM_ALGORITHM,
  CNSA2_KEM_VERSION,
  CNSA2_SIG_ALGORITHM,
  CNSA2_SIG_VERSION,
  PQ_HYBRID_KEM_ALGORITHM,
  PQ_HYBRID_SHARE_VERSION,
  PQ_HYBRID_SIG_ALGORITHM,
  type HybridAuditPrivateKey,
  type HybridAuditPublicKey,
  type HybridAuditSignablePayload,
  type HybridAuditSignature,
  type HybridAuditSigningKeypair,
  type PqHybridKemKeypair,
  type PqHybridKemPrivateKey,
  type PqHybridKemPublicKey,
  type PqShareCryptoVersion,
} from './pq-types';

export * from './pq-types';

/**
 * Post-quantum hybrid cryptography primitives for Clavis:
 * - NSA CNSA Suite 2.0: ML-KEM-1024 + ECDH P-384 (`clavis-cnsa2-kem-v1`),
 *   ML-DSA-87 + ECDSA P-384 (`clavis-cnsa2-sig-v1`), AES-256-GCM, SHA-384/SHA-512.
 * - Backward-compatible v1: ML-KEM-768 + ECDH P-256 (`clv2:pq-hybrid-mlkem768`),
 *   ML-DSA-65 + ECDSA P-256 (`ECDSA-P256+ML-DSA-65`).
 *
 * Isolation guarantee: `@noble/post-quantum` is imported ONLY inside this
 * module and exposed exclusively via `@clavis/shared/pq` (never re-exported
 * from `@clavis/shared`) so non-PQC bundles incur zero PQC bytes.
 */

const AUDIT_SIG_DOMAIN_V1 = 'clv2:audit-checkpoint:v1:';
const AUDIT_SIG_DOMAIN_CNSA2 = `${CNSA2_SIG_VERSION}:audit-checkpoint:`;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const EC_SPKI_MIN_BYTES = 64;
const EC_SPKI_MAX_BYTES = 200;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;

interface KemProfile {
  readonly algorithm: HybridKemAlgorithm;
  readonly version: PqShareCryptoVersion;
  readonly curve: 'P-256' | 'P-384';
  readonly ecdhBits: 256 | 384;
  readonly mlKem: typeof ml_kem768;
  readonly label: string;
}

interface SigProfile {
  readonly algorithm: HybridSigAlgorithm;
  readonly curve: 'P-256' | 'P-384';
  readonly ecdsaHash: 'SHA-256' | 'SHA-384';
  readonly ecdsaSigBytes: 64 | 96;
  readonly domainPrefix: string;
  readonly keyIdPrefix: 'pqsig_' | 'cnsa2sig_';
  readonly mlDsa: typeof ml_dsa65;
  readonly label: string;
}

const KEM_PROFILES: Readonly<Record<HybridKemAlgorithm, KemProfile>> = {
  [PQ_HYBRID_KEM_ALGORITHM]: {
    algorithm: PQ_HYBRID_KEM_ALGORITHM,
    version: PQ_HYBRID_SHARE_VERSION,
    curve: 'P-256',
    ecdhBits: 256,
    mlKem: ml_kem768,
    label: 'ML-KEM-768',
  },
  [CNSA2_KEM_ALGORITHM]: {
    algorithm: CNSA2_KEM_ALGORITHM,
    version: CNSA2_KEM_VERSION,
    curve: 'P-384',
    ecdhBits: 384,
    mlKem: ml_kem1024,
    label: 'ML-KEM-1024',
  },
};

const SIG_PROFILES: Readonly<Record<HybridSigAlgorithm, SigProfile>> = {
  [PQ_HYBRID_SIG_ALGORITHM]: {
    algorithm: PQ_HYBRID_SIG_ALGORITHM,
    curve: 'P-256',
    ecdsaHash: 'SHA-256',
    ecdsaSigBytes: 64,
    domainPrefix: AUDIT_SIG_DOMAIN_V1,
    keyIdPrefix: 'pqsig_',
    mlDsa: ml_dsa65,
    label: 'ML-DSA-65',
  },
  [CNSA2_SIG_ALGORITHM]: {
    algorithm: CNSA2_SIG_ALGORITHM,
    curve: 'P-384',
    ecdsaHash: 'SHA-384',
    ecdsaSigBytes: 96,
    domainPrefix: AUDIT_SIG_DOMAIN_CNSA2,
    keyIdPrefix: 'cnsa2sig_',
    mlDsa: ml_dsa87,
    label: 'ML-DSA-87',
  },
};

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
  if (bytes.length < EC_SPKI_MIN_BYTES || bytes.length > EC_SPKI_MAX_BYTES) {
    throw new Error(`Invalid ${label} SPKI length: ${bytes.length}`);
  }
}

function getKemProfile(algorithm: unknown): KemProfile {
  if (typeof algorithm === 'string' && Object.prototype.hasOwnProperty.call(KEM_PROFILES, algorithm)) {
    return KEM_PROFILES[algorithm as HybridKemAlgorithm];
  }
  throw new Error('Unsupported PQ hybrid KEM algorithm');
}

function getSigProfile(algorithm: unknown): SigProfile {
  if (typeof algorithm === 'string' && Object.prototype.hasOwnProperty.call(SIG_PROFILES, algorithm)) {
    return SIG_PROFILES[algorithm as HybridSigAlgorithm];
  }
  throw new Error('Unsupported hybrid audit signing algorithm');
}

async function deriveHybridShareAesKey(input: {
  version: PqShareCryptoVersion;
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
      { name: 'HKDF', hash: 'SHA-512', salt, info: utf8(`${input.version}:kem:${input.aadLabel}`) },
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

async function generateHybridKemKeypairForProfile(profile: KemProfile): Promise<PqHybridKemKeypair> {
  const ecPair = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: profile.curve },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const ecSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ecPair.publicKey)) as ArrayBuffer);
  const ecPkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', ecPair.privateKey)) as ArrayBuffer);
  const mlKem = profile.mlKem.keygen();
  try {
    const ecSpkiB64u = bytesToBase64Url(ecSpki);
    const ecPkcs8B64u = bytesToBase64Url(ecPkcs8);
    const mlKemPubB64u = bytesToBase64Url(mlKem.publicKey);
    const mlKemSecB64u = bytesToBase64Url(mlKem.secretKey);
    return {
      publicKey: {
        algorithm: profile.algorithm,
        ecSpkiB64u,
        mlKemPubB64u,
      },
      privateKey: {
        algorithm: profile.algorithm,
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
 * Generate a recipient hybrid KEM keypair.
 * Defaults to v1 (`ECDH-P256+ML-KEM-768`) for backward compatibility; pass
 * `CNSA2_KEM_ALGORITHM` or call `generateCnsa2KemKeypair()` for CNSA Suite 2.0.
 */
export async function generatePqHybridShareKeypair(
  algorithm: HybridKemAlgorithm = PQ_HYBRID_KEM_ALGORITHM,
): Promise<PqHybridKemKeypair> {
  return generateHybridKemKeypairForProfile(getKemProfile(algorithm));
}

/**
 * Generate an NSA CNSA Suite 2.0 hybrid KEM keypair combining WebCrypto ECDH
 * P-384 and NIST FIPS 203 ML-KEM-1024 (`ECDH-P384+ML-KEM-1024`).
 */
export async function generateCnsa2KemKeypair(): Promise<PqHybridKemKeypair> {
  return generateHybridKemKeypairForProfile(KEM_PROFILES[CNSA2_KEM_ALGORITHM]);
}

/**
 * Encrypt a plaintext share to either a CNSA 2.0 (`ECDH-P384+ML-KEM-1024`) or
 * v1 (`ECDH-P256+ML-KEM-768`) hybrid public key using transcript-bound
 * HKDF-SHA-512 and AES-256-GCM.
 */
export async function encryptPqHybridShare(
  plaintext: string,
  recipientPublicKey: PqHybridKemPublicKey,
  aadLabel: string,
): Promise<{ cryptoVersion: PqShareCryptoVersion; envelope: string }> {
  const profile = getKemProfile(recipientPublicKey?.algorithm);
  const pkEcSpki = decodeStrictBase64Url(recipientPublicKey.ecSpkiB64u, 'recipient EC SPKI');
  assertEcSpkiLength(pkEcSpki, 'recipient EC');
  const pkMlKem = decodeStrictBase64Url(recipientPublicKey.mlKemPubB64u, `recipient ${profile.label} public key`);
  assertByteLength(pkMlKem, profile.mlKem.lengths.publicKey!, `${profile.label} public key`);

  const recipientEcKey = await crypto.subtle.importKey(
    'spki',
    pkEcSpki,
    { name: 'ECDH', namedCurve: profile.curve },
    false,
    [],
  );
  const ephemeral = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: profile.curve },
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
      profile.ecdhBits,
    );
    ssClassical = new Uint8Array(derivedBits);

    const encap = profile.mlKem.encapsulate(pkMlKem);
    ssPq = encap.sharedSecret;
    const ctMlKem = encap.cipherText;

    const aesKey = await deriveHybridShareAesKey({
      version: profile.version,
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
          additionalData: utf8(`${profile.version}:share:${aadLabel}`),
          tagLength: 128,
        },
        aesKey,
        plainBytes,
      ),
    );

    return {
      cryptoVersion: profile.version,
      envelope: `${profile.version}:${bytesToBase64Url(epkSpki)}.${bytesToBase64Url(ctMlKem)}.${bytesToBase64Url(iv)}.${bytesToBase64Url(aesCt)}`,
    };
  } finally {
    zeroize(ssClassical, ssPq, plainBytes);
  }
}

/** Strict CNSA Suite 2.0 share encryption (`clavis-cnsa2-kem-v1`). */
export async function encryptCnsa2Share(
  plaintext: string,
  recipientPublicKey: PqHybridKemPublicKey,
  aadLabel: string,
): Promise<{ cryptoVersion: typeof CNSA2_KEM_VERSION; envelope: string }> {
  if (!recipientPublicKey || recipientPublicKey.algorithm !== CNSA2_KEM_ALGORITHM) {
    throw new Error(`CNSA 2.0 encryption requires ${CNSA2_KEM_ALGORITHM} public key`);
  }
  const sealed = await encryptPqHybridShare(plaintext, recipientPublicKey, aadLabel);
  return { cryptoVersion: CNSA2_KEM_VERSION, envelope: sealed.envelope };
}

/**
 * Decrypt a `clavis-cnsa2-kem-v1` (CNSA 2.0) or `clv2:pq-hybrid-mlkem768` (v1)
 * share envelope using the recipient's matching hybrid private key.
 * Fails closed on any prefix, size, transcript, KEM, ECDH, AAD, or AES-GCM mismatch.
 */
export async function decryptPqHybridShare(
  envelope: string,
  recipientPrivateKey: PqHybridKemPrivateKey,
  aadLabel: string,
): Promise<string> {
  const profile = getKemProfile(recipientPrivateKey?.algorithm);
  const prefix = `${profile.version}:`;
  if (typeof envelope !== 'string' || !envelope.startsWith(prefix)) {
    throw new Error('Unsupported PQ hybrid share envelope prefix');
  }
  const segments = envelope.slice(prefix.length).split('.');
  if (segments.length !== 4) {
    throw new Error('Malformed PQ hybrid share envelope (expected 4 segments)');
  }

  const epkSpki = decodeStrictBase64Url(segments[0], 'ephemeral EC SPKI');
  assertEcSpkiLength(epkSpki, 'ephemeral EC');
  const ctMlKem = decodeStrictBase64Url(segments[1], `${profile.label} ciphertext`);
  assertByteLength(ctMlKem, profile.mlKem.lengths.cipherText!, `${profile.label} ciphertext`);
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
    skMlKem = decodeStrictBase64Url(recipientPrivateKey.mlKemSecB64u, `recipient ${profile.label} secret key`);
    assertByteLength(skMlKem, profile.mlKem.lengths.secretKey!, `${profile.label} secret key`);

    const pkMlKem = profile.mlKem.getPublicKey(skMlKem);
    if (recipientPrivateKey.mlKemPubB64u !== undefined) {
      const providedPkMlKem = decodeStrictBase64Url(
        recipientPrivateKey.mlKemPubB64u,
        `recipient ${profile.label} public key`,
      );
      if (!timingSafeEqualBytes(pkMlKem, providedPkMlKem)) {
        throw new Error(`${profile.label} public key does not match secret key`);
      }
    }

    await crypto.subtle.importKey('spki', pkEcSpki, { name: 'ECDH', namedCurve: profile.curve }, false, []);
    const epkKey = await crypto.subtle.importKey(
      'spki',
      epkSpki,
      { name: 'ECDH', namedCurve: profile.curve },
      false,
      [],
    );
    const ecPrivateKey = await crypto.subtle.importKey(
      'pkcs8',
      ecPkcs8,
      { name: 'ECDH', namedCurve: profile.curve },
      false,
      ['deriveBits'],
    );

    const derivedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: epkKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
      ecPrivateKey,
      profile.ecdhBits,
    );
    ssClassical = new Uint8Array(derivedBits);
    ssPq = profile.mlKem.decapsulate(ctMlKem, skMlKem);

    const aesKey = await deriveHybridShareAesKey({
      version: profile.version,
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
        additionalData: utf8(`${profile.version}:share:${aadLabel}`),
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

/** Strict CNSA Suite 2.0 share decryption (`clavis-cnsa2-kem-v1`). */
export async function decryptCnsa2Share(
  envelope: string,
  recipientPrivateKey: PqHybridKemPrivateKey,
  aadLabel: string,
): Promise<string> {
  if (!recipientPrivateKey || recipientPrivateKey.algorithm !== CNSA2_KEM_ALGORITHM) {
    throw new Error(`CNSA 2.0 decryption requires ${CNSA2_KEM_ALGORITHM} private key`);
  }
  return decryptPqHybridShare(envelope, recipientPrivateKey, aadLabel);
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
  domainPrefix: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const canonicalBytes = canonicalAuditPayloadBytes(payload);
  const input = concatBytes(utf8(domainPrefix), canonicalBytes);
  return new Uint8Array(await crypto.subtle.digest('SHA-512', input));
}

async function generateHybridSigKeypairForProfile(
  profile: SigProfile,
): Promise<HybridAuditSigningKeypair> {
  const ecdsaPair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: profile.curve },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const ecdsaSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ecdsaPair.publicKey)) as ArrayBuffer);
  const ecdsaPkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', ecdsaPair.privateKey)) as ArrayBuffer);
  const mlDsa = profile.mlDsa.keygen();
  try {
    const hashAlg = profile.curve === 'P-384' ? 'SHA-384' : 'SHA-256';
    const pubHash = new Uint8Array(
      await crypto.subtle.digest(hashAlg, concatBytes(ecdsaSpki, mlDsa.publicKey)),
    );
    const keyId = `${profile.keyIdPrefix}${bytesToBase64Url(pubHash.subarray(0, 12))}`;
    const createdAt = new Date().toISOString();
    const ecdsaSpkiB64u = bytesToBase64Url(ecdsaSpki);
    const ecdsaPkcs8B64u = bytesToBase64Url(ecdsaPkcs8);
    const mlDsaPubB64u = bytesToBase64Url(mlDsa.publicKey);
    const mlDsaSecB64u = bytesToBase64Url(mlDsa.secretKey);
    return {
      keyId,
      algorithm: profile.algorithm,
      publicKey: {
        keyId,
        algorithm: profile.algorithm,
        ecdsaSpkiB64u,
        mlDsaPubB64u,
        createdAt,
      },
      privateKey: {
        keyId,
        algorithm: profile.algorithm,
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
 * Generate a hybrid audit checkpoint signing keypair.
 * Defaults to v1 (`ECDSA-P256+ML-DSA-65`) for backward compatibility; pass
 * `CNSA2_SIG_ALGORITHM` or call `generateCnsa2SigningKeypair()` for CNSA Suite 2.0.
 */
export async function generateHybridAuditSigningKeypair(
  algorithm: HybridSigAlgorithm = PQ_HYBRID_SIG_ALGORITHM,
): Promise<HybridAuditSigningKeypair> {
  return generateHybridSigKeypairForProfile(getSigProfile(algorithm));
}

/**
 * Generate an NSA CNSA Suite 2.0 hybrid signing keypair combining WebCrypto
 * ECDSA P-384 (SHA-384) and NIST FIPS 204 ML-DSA-87 (`ECDSA-P384+ML-DSA-87`).
 */
export async function generateCnsa2SigningKeypair(): Promise<HybridAuditSigningKeypair> {
  return generateHybridSigKeypairForProfile(SIG_PROFILES[CNSA2_SIG_ALGORITHM]);
}

/**
 * Sign a payload with BOTH classical ECDSA and NIST FIPS 204 ML-DSA over a
 * domain-separated SHA-512 digest. Supports both v1 and CNSA Suite 2.0 keys.
 */
export async function signHybridAuditPayload(
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  if (!privateKey || !privateKey.keyId) {
    throw new Error('Unsupported hybrid audit signing private key');
  }
  const profile = getSigProfile(privateKey.algorithm);
  let ecdsaPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let skMlDsa: Uint8Array<ArrayBuffer> | null = null;
  try {
    ecdsaPkcs8 = decodeStrictBase64Url(privateKey.ecdsaPkcs8B64u, `ECDSA ${profile.curve} PKCS8`);
    skMlDsa = decodeStrictBase64Url(privateKey.mlDsaSecB64u, `${profile.label} secret key`);
    assertByteLength(skMlDsa, profile.mlDsa.lengths.secretKey!, `${profile.label} secret key`);

    const digest = await computeAuditCheckpointDigest(payload, profile.domainPrefix);
    const ecdsaKey = await crypto.subtle.importKey(
      'pkcs8',
      ecdsaPkcs8,
      { name: 'ECDSA', namedCurve: profile.curve },
      false,
      ['sign'],
    );
    const ecdsaSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: profile.ecdsaHash }, ecdsaKey, digest),
    );
    const mlDsaSig = profile.mlDsa.sign(digest, skMlDsa);

    return {
      algorithm: profile.algorithm,
      keyId: privateKey.keyId,
      ecdsaSigB64u: bytesToBase64Url(ecdsaSig),
      mlDsaSigB64u: bytesToBase64Url(mlDsaSig),
    };
  } finally {
    zeroize(ecdsaPkcs8, skMlDsa);
  }
}

/** Strict CNSA Suite 2.0 hybrid signature (`ECDSA-P384+ML-DSA-87`). */
export async function signCnsa2Payload(
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  if (!privateKey || privateKey.algorithm !== CNSA2_SIG_ALGORITHM) {
    throw new Error(`CNSA 2.0 signing requires ${CNSA2_SIG_ALGORITHM} private key`);
  }
  return signHybridAuditPayload(payload, privateKey);
}

/**
 * Verify a hybrid signature (both CNSA 2.0 `ECDSA-P384+ML-DSA-87` and v1
 * `ECDSA-P256+ML-DSA-65`). Returns `true` ONLY if BOTH classical ECDSA and
 * post-quantum ML-DSA signatures verify cleanly; fails closed (`false`) on
 * any mismatch or malformed input.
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
      signature.algorithm !== publicKey.algorithm ||
      !signature.keyId ||
      signature.keyId !== publicKey.keyId
    ) {
      return false;
    }
    const profile = getSigProfile(signature.algorithm);

    const ecdsaSpki = decodeStrictBase64Url(publicKey.ecdsaSpkiB64u, `ECDSA ${profile.curve} SPKI`);
    assertEcSpkiLength(ecdsaSpki, `ECDSA ${profile.curve}`);
    const mlDsaPub = decodeStrictBase64Url(publicKey.mlDsaPubB64u, `${profile.label} public key`);
    assertByteLength(mlDsaPub, profile.mlDsa.lengths.publicKey!, `${profile.label} public key`);
    const ecdsaSig = decodeStrictBase64Url(signature.ecdsaSigB64u, `ECDSA ${profile.curve} signature`);
    assertByteLength(ecdsaSig, profile.ecdsaSigBytes, `ECDSA ${profile.curve} signature`);
    const mlDsaSig = decodeStrictBase64Url(signature.mlDsaSigB64u, `${profile.label} signature`);
    assertByteLength(mlDsaSig, profile.mlDsa.lengths.signature!, `${profile.label} signature`);

    const digest = await computeAuditCheckpointDigest(payload, profile.domainPrefix);
    const ecdsaKey = await crypto.subtle.importKey(
      'spki',
      ecdsaSpki,
      { name: 'ECDSA', namedCurve: profile.curve },
      false,
      ['verify'],
    );
    const ecdsaValid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: profile.ecdsaHash },
      ecdsaKey,
      ecdsaSig,
      digest,
    );
    const mlDsaValid = profile.mlDsa.verify(mlDsaSig, digest, mlDsaPub);
    return ecdsaValid === true && mlDsaValid === true;
  } catch {
    return false;
  }
}

/** Strict CNSA Suite 2.0 hybrid signature verification (`ECDSA-P384+ML-DSA-87`). */
export async function verifyCnsa2Payload(
  payload: HybridAuditSignablePayload,
  signature: HybridAuditSignature,
  publicKey: HybridAuditPublicKey,
): Promise<boolean> {
  if (!signature || !publicKey || signature.algorithm !== CNSA2_SIG_ALGORITHM) {
    return false;
  }
  return verifyHybridAuditPayload(payload, signature, publicKey);
}
