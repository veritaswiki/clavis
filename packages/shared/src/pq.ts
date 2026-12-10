import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { resolveProfile, type KemProfile, type SigProfile } from './pq-core';
import { decryptHybridShareForProfile, encryptHybridShareForProfile, generateHybridKemKeypairForProfile } from './pq-kem';
import { generateHybridSigKeypairForProfile, signHybridAuditPayloadForProfile, verifyHybridAuditPayloadForProfile } from './pq-sig';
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
import type { HybridKemAlgorithm, HybridSigAlgorithm } from './security-types';

export * from './pq-types';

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
    domainPrefix: 'clv2:audit-checkpoint:v1:',
    keyIdPrefix: 'pqsig_',
    mlDsa: ml_dsa65,
    label: 'ML-DSA-65',
  },
  [CNSA2_SIG_ALGORITHM]: {
    algorithm: CNSA2_SIG_ALGORITHM,
    curve: 'P-384',
    ecdsaHash: 'SHA-384',
    ecdsaSigBytes: 96,
    domainPrefix: `${CNSA2_SIG_VERSION}:audit-checkpoint:`,
    keyIdPrefix: 'cnsa2sig_',
    mlDsa: ml_dsa87,
    label: 'ML-DSA-87',
  },
};

const getKemProfile = (algorithm: unknown): KemProfile =>
  resolveProfile(KEM_PROFILES, algorithm, 'Unsupported PQ hybrid KEM algorithm');

const getSigProfile = (algorithm: unknown): SigProfile =>
  resolveProfile(SIG_PROFILES, algorithm, 'Unsupported hybrid audit signing algorithm');

export async function generatePqHybridShareKeypair(
  algorithm: HybridKemAlgorithm = PQ_HYBRID_KEM_ALGORITHM,
): Promise<PqHybridKemKeypair> {
  return generateHybridKemKeypairForProfile(getKemProfile(algorithm));
}

export async function generateCnsa2KemKeypair(): Promise<PqHybridKemKeypair> {
  return generateHybridKemKeypairForProfile(KEM_PROFILES[CNSA2_KEM_ALGORITHM]);
}

export async function encryptPqHybridShare(
  plaintext: string,
  recipientPublicKey: PqHybridKemPublicKey,
  aadLabel: string,
): Promise<{ cryptoVersion: PqShareCryptoVersion; envelope: string }> {
  return encryptHybridShareForProfile(getKemProfile(recipientPublicKey?.algorithm), plaintext, recipientPublicKey, aadLabel);
}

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

export async function decryptPqHybridShare(
  envelope: string,
  recipientPrivateKey: PqHybridKemPrivateKey,
  aadLabel: string,
): Promise<string> {
  return decryptHybridShareForProfile(getKemProfile(recipientPrivateKey?.algorithm), envelope, recipientPrivateKey, aadLabel);
}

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

export async function generateHybridAuditSigningKeypair(
  algorithm: HybridSigAlgorithm = PQ_HYBRID_SIG_ALGORITHM,
): Promise<HybridAuditSigningKeypair> {
  return generateHybridSigKeypairForProfile(getSigProfile(algorithm));
}

export async function generateCnsa2SigningKeypair(): Promise<HybridAuditSigningKeypair> {
  return generateHybridSigKeypairForProfile(SIG_PROFILES[CNSA2_SIG_ALGORITHM]);
}

export async function signHybridAuditPayload(
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  if (!privateKey || typeof privateKey.keyId !== 'string' || privateKey.keyId.length === 0) {
    throw new Error('Unsupported hybrid audit signing private key');
  }
  return signHybridAuditPayloadForProfile(getSigProfile(privateKey.algorithm), payload, privateKey);
}

export async function signCnsa2Payload(
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  if (!privateKey || privateKey.algorithm !== CNSA2_SIG_ALGORITHM) {
    throw new Error(`CNSA 2.0 signing requires ${CNSA2_SIG_ALGORITHM} private key`);
  }
  return signHybridAuditPayload(payload, privateKey);
}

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
      typeof signature.keyId !== 'string' ||
      signature.keyId.length === 0 ||
      signature.keyId !== publicKey.keyId
    ) {
      return false;
    }
    return await verifyHybridAuditPayloadForProfile(getSigProfile(signature.algorithm), payload, signature, publicKey);
  } catch {
    return false;
  }
}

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
