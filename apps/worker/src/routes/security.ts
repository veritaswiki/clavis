import { Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import {
  HOST_SESSION_COOKIE,
  SESSION_IDLE_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  type AuditCheckpointPayloadDTO,
  type AuditLedgerChainStatusDTO,
  type AuditVerificationDTO,
  type HybridAuditPublicKeyDTO,
  type HybridAuditSignatureDTO,
  type SecurityPostureCheckDTO,
  type SecurityPostureDTO,
  type VaultKeyDTO,
} from '@clavis/shared';
import { AUDIT_CHAIN_HASH_ALGORITHM } from '@clavis/shared/audit-chain';
import {
  PQ_HYBRID_KEM_ALGORITHM,
  PQ_HYBRID_SIG_ALGORITHM,
  verifyHybridAuditPayload,
} from '@clavis/shared/pq';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, getVaultStub } from '../lib/account';
import { doJson, doPost } from '../lib/do';
import { isHttpsRequest } from '../lib/http';
import { nowIso } from '../lib/ids';
import { getKekPosture } from '../lib/kek-wrap';
import { requireAuth, requireWeb } from '../middleware';

interface AccountSecuritySummary {
  activeSessions: number;
  accountChainedEntries: number;
  hybridSigningReady: boolean;
  signatureKeyId: string | null;
  vapidEncrypted: boolean;
  vaultKdf: string | null;
}

interface GatewaySecuritySummary {
  passkeyCount: number;
  gatewayChainedEntries: number;
}

/**
 * Live Security Posture & Post-Quantum Signed SHA-512 Audit Verification routes.
 */
export const securityRoutes = new Hono<AppEnv>();
export const auditVerifyRoutes = new Hono<AppEnv>();

securityRoutes.get('/posture', requireAuth, requireWeb, async (c) => {
  const https = isHttpsRequest(c);
  const cf = (c.req.raw as Request & { cf?: Record<string, unknown> }).cf;
  const tlsProtocol =
    typeof cf?.tlsVersion === 'string' && cf.tlsVersion.trim() ? cf.tlsVersion.trim() : null;
  const tlsCipher =
    typeof cf?.tlsCipher === 'string' && cf.tlsCipher.trim() ? cf.tlsCipher.trim() : null;
  const pqEdgeSupported = https && tlsProtocol === 'TLSv1.3';

  const [accountSummary, gatewaySummary, nativeVaultKey, kekPosture] = await Promise.all([
    doJson<AccountSecuritySummary>(getAccountStub(c.env), '/security/summary'),
    doJson<GatewaySecuritySummary>(getGatewayStub(c.env), '/security/summary'),
    doJson<VaultKeyDTO>(getVaultStub(c.env), '/native/key').catch(() => null),
    getKekPosture(c.env),
  ]);

  const vaultKdf = nativeVaultKey?.kdf?.name ?? accountSummary.vaultKdf ?? null;
  const hostCookiePrefix = https && Boolean(getCookie(c, HOST_SESSION_COOKIE));

  const checks: SecurityPostureCheckDTO[] = [
    {
      id: 'transport-https-hsts',
      category: 'transport',
      status: https ? 'pass' : 'warn',
      summaryKey: https ? 'posture.https_hsts_preload' : 'posture.http_local_dev',
      detail: { https, pqEdgeSupported, ...(tlsProtocol ? { tlsProtocol } : {}) },
    },
    {
      id: 'pqc-hybrid-kem',
      category: 'pqc',
      status: 'pass',
      summaryKey: 'posture.pqc_hybrid_kem_ready',
      detail: { algorithm: PQ_HYBRID_KEM_ALGORITHM },
    },
    {
      id: 'pqc-hybrid-audit-sig',
      category: 'pqc',
      status: accountSummary.hybridSigningReady ? 'pass' : 'warn',
      summaryKey: accountSummary.hybridSigningReady
        ? 'posture.pqc_hybrid_audit_sig_ready'
        : 'posture.pqc_hybrid_audit_sig_pending',
      detail: {
        algorithm: PQ_HYBRID_SIG_ALGORITHM,
        ...(accountSummary.signatureKeyId ? { keyId: accountSummary.signatureKeyId } : {}),
      },
    },
    {
      id: 'crypto-kek-mode',
      category: 'crypto',
      status:
        kekPosture.kekMode === 'external'
          ? 'pass'
          : kekPosture.kekMode === 'managed'
            ? 'info'
            : 'warn',
      summaryKey: `posture.kek_mode_${kekPosture.kekMode}`,
      detail: {
        kekMode: kekPosture.kekMode,
        kekVersion: kekPosture.kekVersion,
        kekRotationReady: kekPosture.kekRotationReady,
      },
    },
    {
      id: 'crypto-vault-kdf',
      category: 'crypto',
      status: vaultKdf === 'Argon2id' ? 'pass' : vaultKdf ? 'info' : 'warn',
      summaryKey:
        vaultKdf === 'Argon2id'
          ? 'posture.vault_kdf_argon2id'
          : vaultKdf
            ? 'posture.vault_kdf_pbkdf2'
            : 'posture.vault_unconfigured',
      detail: { vaultKdf: vaultKdf ?? 'none' },
    },
    {
      id: 'crypto-vapid-at-rest',
      category: 'crypto',
      status: accountSummary.vapidEncrypted ? 'pass' : 'warn',
      summaryKey: accountSummary.vapidEncrypted
        ? 'posture.vapid_encrypted'
        : 'posture.vapid_plaintext',
    },
    {
      id: 'auth-host-cookie',
      category: 'auth',
      status: hostCookiePrefix ? 'pass' : 'warn',
      summaryKey: hostCookiePrefix ? 'posture.host_cookie_active' : 'posture.host_cookie_inactive',
      detail: {
        hostCookiePrefix,
        idleTimeoutSeconds: SESSION_IDLE_TTL_SECONDS,
        absoluteTimeoutSeconds: SESSION_TTL_SECONDS,
      },
    },
    {
      id: 'auth-passkeys',
      category: 'auth',
      status: gatewaySummary.passkeyCount > 0 ? 'pass' : 'info',
      summaryKey:
        gatewaySummary.passkeyCount > 0 ? 'posture.passkeys_enrolled' : 'posture.passkeys_none',
      detail: { passkeyCount: gatewaySummary.passkeyCount },
    },
    {
      id: 'audit-sha512-chain',
      category: 'audit',
      status: 'pass',
      summaryKey: 'posture.audit_sha512_chain_active',
      detail: {
        accountChainedEntries: accountSummary.accountChainedEntries,
        gatewayChainedEntries: gatewaySummary.gatewayChainedEntries,
      },
    },
  ];

  const posture: SecurityPostureDTO = {
    generatedAt: nowIso(),
    tls: {
      protocol: tlsProtocol,
      cipher: tlsCipher,
      pqEdgeSupported,
      https,
    },
    crypto: {
      vaultKdf,
      symmetricCipher: 'AES-256-GCM',
      kekMode: kekPosture.kekMode,
      kekVersion: kekPosture.kekVersion,
      kekRotationReady: kekPosture.kekRotationReady,
      vapidEncrypted: accountSummary.vapidEncrypted,
      pqKemAlgorithm: PQ_HYBRID_KEM_ALGORITHM,
      pqSigAlgorithm: PQ_HYBRID_SIG_ALGORITHM,
    },
    auth: {
      hostCookiePrefix,
      idleTimeoutSeconds: SESSION_IDLE_TTL_SECONDS,
      absoluteTimeoutSeconds: SESSION_TTL_SECONDS,
      activeSessions: accountSummary.activeSessions,
      passkeyCount: gatewaySummary.passkeyCount,
      backoffLockoutEnabled: true,
      singleUseProofEnabled: true,
    },
    audit: {
      hashAlgorithm: AUDIT_CHAIN_HASH_ALGORITHM,
      accountChainedEntries: accountSummary.accountChainedEntries,
      gatewayChainedEntries: gatewaySummary.gatewayChainedEntries,
      hybridSigningReady: accountSummary.hybridSigningReady,
      signatureKeyId: accountSummary.signatureKeyId,
    },
    checks,
  };

  return c.json(posture);
});

auditVerifyRoutes.get('/verify', requireAuth, requireWeb, async (c) => {
  const [accountLedger, gatewayLedger] = await Promise.all([
    doJson<AuditLedgerChainStatusDTO>(getAccountStub(c.env), '/audit/verify'),
    doJson<AuditLedgerChainStatusDTO>(getGatewayStub(c.env), '/audit/verify'),
  ]);

  const checkpoint: AuditCheckpointPayloadDTO = {
    issuedAt: nowIso(),
    accountHeadSeq: accountLedger.headSeq,
    accountHeadHash: accountLedger.headHash,
    accountChainedEntries: accountLedger.chainedEntries,
    gatewayHeadSeq: gatewayLedger.headSeq,
    gatewayHeadHash: gatewayLedger.headHash,
    gatewayChainedEntries: gatewayLedger.chainedEntries,
  };

  const signed = await doPost<{
    signature: HybridAuditSignatureDTO;
    publicKey: HybridAuditPublicKeyDTO;
  }>(getAccountStub(c.env), '/audit/sign-checkpoint', checkpoint);

  const signatureValid = await verifyHybridAuditPayload(
    checkpoint,
    signed.signature,
    signed.publicKey,
  );

  const response: AuditVerificationDTO = {
    verified: accountLedger.ok && gatewayLedger.ok && signatureValid,
    hashAlgorithm: AUDIT_CHAIN_HASH_ALGORITHM,
    signatureAlgorithm: PQ_HYBRID_SIG_ALGORITHM,
    accountLedger,
    gatewayLedger,
    checkpoint,
    signature: signed.signature,
    publicKey: signed.publicKey,
  };

  return c.json(response);
});
