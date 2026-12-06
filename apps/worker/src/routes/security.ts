import { Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import {
  evaluateAllFeatureFlags,
  FEATURE_FLAGS,
  HOST_SESSION_COOKIE,
  isFeatureFlagKey,
  parseFeatureFlagOverrides,
  SESSION_IDLE_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  type AuditCheckpointPayloadDTO,
  type AuditLedgerChainStatusDTO,
  type AuditVerificationDTO,
  type FeatureFlagOverride,
  type FeatureFlagOverrides,
  type HybridAuditPublicKeyDTO,
  type HybridAuditSignatureDTO,
  type HybridSigAlgorithm,
  type SecurityPostureCheckDTO,
  type SecurityPostureDTO,
  type VaultKeyDTO,
} from '@clavis/shared';
import { AUDIT_CHAIN_HASH_ALGORITHM } from '@clavis/shared/audit-chain';
import {
  CNSA2_KEM_ALGORITHM,
  CNSA2_SIG_ALGORITHM,
  CNSA2_SUITE_SPEC,
  verifyHybridAuditPayload,
} from '@clavis/shared/pq';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, getVaultStub } from '../lib/account';
import { requireAuthZ } from '../lib/authz-pdp';
import { DOError, doRpc } from '../lib/do';
import { recordAudit } from '../lib/effects';
import { apiError, isHttpsRequest, safeJsonObject } from '../lib/http';
import { nowIso } from '../lib/ids';
import { getKekPosture } from '../lib/kek-wrap';
import { requireAuth, requireWeb } from '../middleware';

interface AccountSecuritySummary {
  activeSessions: number;
  accountChainedEntries: number;
  hybridSigningReady: boolean;
  signatureKeyId: string | null;
  signatureAlgorithm?: HybridSigAlgorithm | null;
  vapidEncrypted: boolean;
  vaultKdf: string | null;
}

interface GatewaySecuritySummary {
  passkeyCount: number;
  gatewayChainedEntries: number;
}

/**
 * Live Security Posture, Feature Flags, & Post-Quantum Signed SHA-512 Audit Verification routes.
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

  const [accountSummary, gatewaySummary, nativeVaultKeyRes, kekPosture] = await Promise.all([
    doRpc('account.getSecuritySummary', () => getAccountStub(c.env).getSecuritySummaryRpc()),
    doRpc('gateway.getSecuritySummary', () => getGatewayStub(c.env).getSecuritySummaryRpc()),
    doRpc('vault.getNativeKey', () => getVaultStub(c.env).getNativeKeyRpc()).catch(() => null),
    getKekPosture(c.env),
  ]);
  const nativeVaultKey = nativeVaultKeyRes?.ok ? (nativeVaultKeyRes.key ?? null) : null;

  const vaultKdf = nativeVaultKey?.kdf?.name ?? accountSummary.vaultKdf ?? null;
  const hostCookiePrefix = https && Boolean(getCookie(c, HOST_SESSION_COOKIE));
  const activeSigAlgorithm: HybridSigAlgorithm =
    accountSummary.signatureAlgorithm ?? CNSA2_SIG_ALGORITHM;
  const cnsa2Compliant = activeSigAlgorithm === CNSA2_SIG_ALGORITHM;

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
      detail: { algorithm: CNSA2_KEM_ALGORITHM, suite: CNSA2_SUITE_SPEC.suite },
    },
    {
      id: 'pqc-hybrid-audit-sig',
      category: 'pqc',
      status: accountSummary.hybridSigningReady ? 'pass' : 'warn',
      summaryKey: accountSummary.hybridSigningReady
        ? 'posture.pqc_hybrid_audit_sig_ready'
        : 'posture.pqc_hybrid_audit_sig_pending',
      detail: {
        algorithm: activeSigAlgorithm,
        cnsa2Compliant,
        ...(accountSummary.signatureKeyId ? { keyId: accountSummary.signatureKeyId } : {}),
      },
    },
    {
      id: 'pqc-cnsa2-suite',
      category: 'pqc',
      status: cnsa2Compliant ? 'pass' : 'info',
      summaryKey: cnsa2Compliant
        ? 'posture.pqc_hybrid_audit_sig_ready'
        : 'posture.pqc_hybrid_audit_sig_pending',
      detail: {
        suite: CNSA2_SUITE_SPEC.suite,
        kem: CNSA2_KEM_ALGORITHM,
        sig: activeSigAlgorithm,
        symmetric: CNSA2_SUITE_SPEC.symmetricCipher,
        hash: AUDIT_CHAIN_HASH_ALGORITHM,
        compliant: cnsa2Compliant,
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

  const posture: SecurityPostureDTO & { cnsa2: typeof CNSA2_SUITE_SPEC & { compliant: boolean } } = {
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
      pqKemAlgorithm: CNSA2_KEM_ALGORITHM,
      pqSigAlgorithm: activeSigAlgorithm,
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
    cnsa2: {
      ...CNSA2_SUITE_SPEC,
      compliant: cnsa2Compliant,
    },
  };

  return c.json(posture);
});

securityRoutes.get(
  '/flags',
  requireAuth,
  requireWeb,
  requireAuthZ('flags:read', 'flags'),
  async (c) => {
    const envOverrides = parseFeatureFlagOverrides(c.env.CLAVIS_FEATURE_FLAGS);
    const stored = await doRpc('account.getFeatureFlags', () =>
      getAccountStub(c.env).getFeatureFlagsRpc(),
    );
    const merged: FeatureFlagOverrides = { ...envOverrides, ...stored.overrides };
    const effective = evaluateAllFeatureFlags({ environment: c.env.ENVIRONMENT }, merged);
    return c.json({
      flags: effective,
      definitions: FEATURE_FLAGS,
      envOverrides,
      overrides: stored.overrides,
    });
  },
);

securityRoutes.put(
  '/flags',
  requireAuth,
  requireWeb,
  requireAuthZ('flags:write', 'flags'),
  async (c) => {
    const body = await safeJsonObject(c);
    const rawOverrides = body.overrides;
    if (!rawOverrides || typeof rawOverrides !== 'object' || Array.isArray(rawOverrides)) {
      return apiError(c, 400, 'invalid_flags', 'Request body must include an "overrides" object');
    }

    const sanitized: Record<string, boolean | FeatureFlagOverride | null> = {};
    for (const [k, v] of Object.entries(rawOverrides as Record<string, unknown>)) {
      if (!isFeatureFlagKey(k)) {
        return apiError(c, 400, 'unknown_feature_flag', `Unknown feature flag: ${k}`);
      }
      if (v === null || typeof v === 'boolean') {
        sanitized[k] = v;
      } else if (v && typeof v === 'object' && !Array.isArray(v)) {
        sanitized[k] = v as FeatureFlagOverride;
      } else {
        return apiError(c, 400, 'invalid_flag_value', `Invalid override value for flag: ${k}`);
      }
    }

    const updatedRes = await doRpc('account.setFeatureFlags', () =>
      getAccountStub(c.env).setFeatureFlagsRpc({
        overrides: sanitized,
        replace: body.replace === true,
      }),
    );
    if (!updatedRes.ok || !updatedRes.overrides) {
      throw new DOError(
        updatedRes.status ?? 400,
        updatedRes.code ?? 'invalid_flags',
        updatedRes.error ?? 'Failed to update feature flags',
      );
    }
    const updated = { overrides: updatedRes.overrides, updatedAt: updatedRes.updatedAt! };

    const envOverrides = parseFeatureFlagOverrides(c.env.CLAVIS_FEATURE_FLAGS);
    const merged: FeatureFlagOverrides = { ...envOverrides, ...updated.overrides };
    const effective = evaluateAllFeatureFlags({ environment: c.env.ENVIRONMENT }, merged);

    await recordAudit(c.env, {
      event: 'security.flags_updated',
      actor: 'owner',
      detail: { updatedKeys: Object.keys(sanitized), replace: body.replace === true },
      ip: c.req.header('cf-connecting-ip') ?? null,
      traceId: c.get('requestContext')?.traceId,
    });

    return c.json({
      flags: effective,
      overrides: updated.overrides,
      updatedAt: updated.updatedAt,
    });
  },
);

auditVerifyRoutes.get('/verify', requireAuth, requireWeb, async (c) => {
  const [accountLedger, gatewayLedger] = await Promise.all([
    doRpc('account.verifyAuditLedger', () => getAccountStub(c.env).verifyAuditLedgerRpc()),
    doRpc('gateway.verifyAuditLedger', () => getGatewayStub(c.env).verifyAuditLedgerRpc()),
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

  const signedRes = await doRpc('account.signAuditCheckpoint', () =>
    getAccountStub(c.env).signAuditCheckpointRpc(checkpoint),
  );
  if (!signedRes.ok || !signedRes.signature || !signedRes.publicKey) {
    throw new DOError(
      signedRes.status ?? 500,
      signedRes.code ?? 'signature_self_check_failed',
      signedRes.error ?? 'Hybrid audit signature failed',
    );
  }
  const signed = {
    signature: signedRes.signature,
    publicKey: signedRes.publicKey,
    algorithm: signedRes.algorithm,
  };

  const signatureValid = await verifyHybridAuditPayload(
    checkpoint,
    signed.signature,
    signed.publicKey,
  );

  const response: AuditVerificationDTO = {
    verified: accountLedger.ok && gatewayLedger.ok && signatureValid,
    hashAlgorithm: AUDIT_CHAIN_HASH_ALGORITHM,
    signatureAlgorithm: signed.publicKey.algorithm,
    accountLedger,
    gatewayLedger,
    checkpoint,
    signature: signed.signature,
    publicKey: signed.publicKey,
  };

  return c.json(response);
});
