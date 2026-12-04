/**
 * Bank-grade security posture, active session management, SHA-512 audit chain
 * verification, and NIST FIPS 204 hybrid audit signature DTOs.
 */

export interface ActiveSessionDTO {
  id: string;
  current: boolean;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
  idleExpiresAt: string;
  ip: string | null;
  userAgent: string | null;
  reauthenticatedAt: string | null;
}

export interface AuditLedgerChainStatusDTO {
  ledger: 'account' | 'gateway';
  ok: boolean;
  totalEntries: number;
  chainedEntries: number;
  legacyUnchainedEntries: number;
  headSeq: number;
  headHash: string;
  brokenAtSeq: number | null;
  reason: string | null;
}

export interface HybridAuditPublicKeyDTO {
  keyId: string;
  algorithm: 'ECDSA-P256+ML-DSA-65';
  ecdsaSpkiB64u: string;
  mlDsaPubB64u: string;
  createdAt: string;
}

export interface HybridAuditSignatureDTO {
  algorithm: 'ECDSA-P256+ML-DSA-65';
  keyId: string;
  ecdsaSigB64u: string;
  mlDsaSigB64u: string;
}

export interface AuditCheckpointPayloadDTO {
  issuedAt: string;
  accountHeadSeq: number;
  accountHeadHash: string;
  accountChainedEntries: number;
  gatewayHeadSeq: number;
  gatewayHeadHash: string;
  gatewayChainedEntries: number;
}

export interface AuditVerificationDTO {
  verified: boolean;
  hashAlgorithm: 'SHA-512';
  signatureAlgorithm: 'ECDSA-P256+ML-DSA-65';
  accountLedger: AuditLedgerChainStatusDTO;
  gatewayLedger: AuditLedgerChainStatusDTO;
  checkpoint: AuditCheckpointPayloadDTO;
  signature: HybridAuditSignatureDTO;
  publicKey: HybridAuditPublicKeyDTO;
}

export interface SecurityPostureCheckDTO {
  id: string;
  category: 'pqc' | 'crypto' | 'auth' | 'transport' | 'audit';
  status: 'pass' | 'warn' | 'info';
  summaryKey: string;
  detail?: Record<string, string | number | boolean>;
}

export interface SecurityPostureDTO {
  generatedAt: string;
  tls: {
    protocol: string | null;
    cipher: string | null;
    pqEdgeSupported: boolean;
    https: boolean;
  };
  crypto: {
    vaultKdf: string | null;
    symmetricCipher: 'AES-256-GCM';
    kekMode: 'external' | 'managed' | 'dev-fallback';
    kekVersion: 'v2-hkdf-sha512' | 'v1';
    kekRotationReady: boolean;
    vapidEncrypted: boolean;
    pqKemAlgorithm: 'ECDH-P256+ML-KEM-768';
    pqSigAlgorithm: 'ECDSA-P256+ML-DSA-65';
  };
  auth: {
    hostCookiePrefix: boolean;
    idleTimeoutSeconds: number;
    absoluteTimeoutSeconds: number;
    activeSessions: number;
    passkeyCount: number;
    backoffLockoutEnabled: boolean;
    singleUseProofEnabled: boolean;
  };
  audit: {
    hashAlgorithm: 'SHA-512';
    accountChainedEntries: number;
    gatewayChainedEntries: number;
    hybridSigningReady: boolean;
    signatureKeyId: string | null;
  };
  checks: SecurityPostureCheckDTO[];
}
