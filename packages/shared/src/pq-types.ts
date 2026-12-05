import type {
  AuditCheckpointPayloadDTO,
  HybridAuditPublicKeyDTO,
  HybridAuditSignatureDTO,
  HybridKemAlgorithm,
  HybridSigAlgorithm,
} from './security-types';

/**
 * Pure type and posture specification definitions for Clavis hybrid
 * post-quantum cryptography (v1 ML-KEM-768/ML-DSA-65 and NSA CNSA Suite 2.0
 * ML-KEM-1024/ML-DSA-87). Imports zero `@noble/post-quantum` code.
 */

export const PQ_HYBRID_SHARE_VERSION = 'clv2:pq-hybrid-mlkem768' as const;
export const PQ_HYBRID_KEM_ALGORITHM = 'ECDH-P256+ML-KEM-768' as const;
export const PQ_HYBRID_SIG_ALGORITHM = 'ECDSA-P256+ML-DSA-65' as const;

export const CNSA2_KEM_VERSION = 'clavis-cnsa2-kem-v1' as const;
export const CNSA2_SIG_VERSION = 'clavis-cnsa2-sig-v1' as const;
export const CNSA2_KEM_ALGORITHM = 'ECDH-P384+ML-KEM-1024' as const;
export const CNSA2_SIG_ALGORITHM = 'ECDSA-P384+ML-DSA-87' as const;

export type PqShareCryptoVersion = typeof PQ_HYBRID_SHARE_VERSION | typeof CNSA2_KEM_VERSION;

export const CNSA2_SUITE_SPEC = Object.freeze({
  suite: 'NSA-CNSA-2.0',
  kemVersion: CNSA2_KEM_VERSION,
  sigVersion: CNSA2_SIG_VERSION,
  kemAlgorithm: CNSA2_KEM_ALGORITHM,
  sigAlgorithm: CNSA2_SIG_ALGORITHM,
  symmetricCipher: 'AES-256-GCM',
  hashAlgorithms: ['SHA-384', 'SHA-512'] as const,
  nistStandards: [
    'FIPS-203-ML-KEM-1024',
    'FIPS-204-ML-DSA-87',
    'FIPS-197-AES-256',
    'FIPS-180-4-SHA-384/512',
  ] as const,
  classicalHybridCurve: 'P-384',
  legacyCompat: {
    kemVersion: PQ_HYBRID_SHARE_VERSION,
    kemAlgorithm: PQ_HYBRID_KEM_ALGORITHM,
    sigAlgorithm: PQ_HYBRID_SIG_ALGORITHM,
  },
} as const);

export interface PqHybridKemPublicKey {
  algorithm: HybridKemAlgorithm;
  ecSpkiB64u: string;
  mlKemPubB64u: string;
}

export interface PqHybridKemPrivateKey {
  algorithm: HybridKemAlgorithm;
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
  algorithm: HybridSigAlgorithm;
  ecdsaPkcs8B64u: string;
  mlDsaSecB64u: string;
  createdAt: string;
}

export interface HybridAuditSigningKeypair {
  keyId: string;
  algorithm: HybridSigAlgorithm;
  publicKey: HybridAuditPublicKey;
  privateKey: HybridAuditPrivateKey;
}

export type HybridAuditSignablePayload = string | Uint8Array | AuditCheckpointPayloadDTO;
