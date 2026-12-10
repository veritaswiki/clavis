import {
  SESSION_IDLE_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  type HybridSigAlgorithm,
  type SecurityPostureCheckDTO,
  type SecurityPostureDTO,
} from '@clavis/shared';
import { AUDIT_CHAIN_HASH_ALGORITHM } from '@clavis/shared/audit-chain';
import { CNSA2_KEM_ALGORITHM, CNSA2_SIG_ALGORITHM, CNSA2_SUITE_SPEC } from '@clavis/shared/pq';

export interface SecurityPostureInput {
  generatedAt: string;
  https: boolean;
  tlsProtocol: string | null;
  tlsCipher: string | null;
  hostCookiePrefix: boolean;
  vaultKdf: string | null;
  accountSummary: {
    activeSessions: number;
    accountChainedEntries: number;
    hybridSigningReady: boolean;
    signatureKeyId: string | null;
    signatureAlgorithm?: HybridSigAlgorithm | null;
    vapidEncrypted: boolean;
  };
  gatewaySummary: {
    passkeyCount: number;
    gatewayChainedEntries: number;
  };
  kekPosture: Pick<SecurityPostureDTO['crypto'], 'kekMode' | 'kekVersion' | 'kekRotationReady'>;
}

export type SecurityPostureResponse = SecurityPostureDTO & {
  cnsa2: typeof CNSA2_SUITE_SPEC & { compliant: boolean };
};

function check(
  id: string,
  category: SecurityPostureCheckDTO['category'],
  status: SecurityPostureCheckDTO['status'],
  summaryKey: string,
  detail?: SecurityPostureCheckDTO['detail'],
): SecurityPostureCheckDTO {
  return detail ? { id, category, status, summaryKey, detail } : { id, category, status, summaryKey };
}

export function buildSecurityPosture(input: SecurityPostureInput): SecurityPostureResponse {
  const { generatedAt, https, tlsProtocol, tlsCipher, hostCookiePrefix, vaultKdf } = input;
  const { accountSummary: acct, gatewaySummary: gw, kekPosture: kek } = input;
  const pqEdgeSupported = https && tlsProtocol === 'TLSv1.3';
  const activeSigAlgorithm: HybridSigAlgorithm = acct.signatureAlgorithm ?? CNSA2_SIG_ALGORITHM;
  const cnsa2Compliant = activeSigAlgorithm === CNSA2_SIG_ALGORITHM;
  const sigKey = (ready: boolean) =>
    ready ? 'posture.pqc_hybrid_audit_sig_ready' : 'posture.pqc_hybrid_audit_sig_pending';
  const kekStatus = kek.kekMode === 'external' ? 'pass' : kek.kekMode === 'managed' ? 'info' : 'warn';
  const kdfStatus = vaultKdf === 'Argon2id' ? 'pass' : vaultKdf ? 'info' : 'warn';
  const kdfKey =
    vaultKdf === 'Argon2id'
      ? 'posture.vault_kdf_argon2id'
      : vaultKdf
        ? 'posture.vault_kdf_pbkdf2'
        : 'posture.vault_unconfigured';

  const checks: SecurityPostureCheckDTO[] = [
    check(
      'transport-https-hsts',
      'transport',
      https ? 'pass' : 'warn',
      https ? 'posture.https_hsts_preload' : 'posture.http_local_dev',
      { https, pqEdgeSupported, ...(tlsProtocol ? { tlsProtocol } : {}) },
    ),
    check('pqc-hybrid-kem', 'pqc', 'pass', 'posture.pqc_hybrid_kem_ready', {
      algorithm: CNSA2_KEM_ALGORITHM,
      suite: CNSA2_SUITE_SPEC.suite,
    }),
    check('pqc-hybrid-audit-sig', 'pqc', acct.hybridSigningReady ? 'pass' : 'warn', sigKey(acct.hybridSigningReady), {
      algorithm: activeSigAlgorithm,
      cnsa2Compliant,
      ...(acct.signatureKeyId ? { keyId: acct.signatureKeyId } : {}),
    }),
    check('pqc-cnsa2-suite', 'pqc', cnsa2Compliant ? 'pass' : 'info', sigKey(cnsa2Compliant), {
      suite: CNSA2_SUITE_SPEC.suite,
      kem: CNSA2_KEM_ALGORITHM,
      sig: activeSigAlgorithm,
      symmetric: CNSA2_SUITE_SPEC.symmetricCipher,
      hash: AUDIT_CHAIN_HASH_ALGORITHM,
      compliant: cnsa2Compliant,
    }),
    check('crypto-kek-mode', 'crypto', kekStatus, `posture.kek_mode_${kek.kekMode}`, {
      kekMode: kek.kekMode,
      kekVersion: kek.kekVersion,
      kekRotationReady: kek.kekRotationReady,
    }),
    check('crypto-vault-kdf', 'crypto', kdfStatus, kdfKey, { vaultKdf: vaultKdf ?? 'none' }),
    check(
      'crypto-vapid-at-rest',
      'crypto',
      acct.vapidEncrypted ? 'pass' : 'warn',
      acct.vapidEncrypted ? 'posture.vapid_encrypted' : 'posture.vapid_plaintext',
    ),
    check(
      'auth-host-cookie',
      'auth',
      hostCookiePrefix ? 'pass' : 'warn',
      hostCookiePrefix ? 'posture.host_cookie_active' : 'posture.host_cookie_inactive',
      {
        hostCookiePrefix,
        idleTimeoutSeconds: SESSION_IDLE_TTL_SECONDS,
        absoluteTimeoutSeconds: SESSION_TTL_SECONDS,
      },
    ),
    check(
      'auth-passkeys',
      'auth',
      gw.passkeyCount > 0 ? 'pass' : 'info',
      gw.passkeyCount > 0 ? 'posture.passkeys_enrolled' : 'posture.passkeys_none',
      { passkeyCount: gw.passkeyCount },
    ),
    check('audit-sha512-chain', 'audit', 'pass', 'posture.audit_sha512_chain_active', {
      accountChainedEntries: acct.accountChainedEntries,
      gatewayChainedEntries: gw.gatewayChainedEntries,
    }),
  ];

  return {
    generatedAt,
    tls: { protocol: tlsProtocol, cipher: tlsCipher, pqEdgeSupported, https },
    crypto: {
      vaultKdf,
      symmetricCipher: 'AES-256-GCM',
      kekMode: kek.kekMode,
      kekVersion: kek.kekVersion,
      kekRotationReady: kek.kekRotationReady,
      vapidEncrypted: acct.vapidEncrypted,
      pqKemAlgorithm: CNSA2_KEM_ALGORITHM,
      pqSigAlgorithm: activeSigAlgorithm,
    },
    auth: {
      hostCookiePrefix,
      idleTimeoutSeconds: SESSION_IDLE_TTL_SECONDS,
      absoluteTimeoutSeconds: SESSION_TTL_SECONDS,
      activeSessions: acct.activeSessions,
      passkeyCount: gw.passkeyCount,
      backoffLockoutEnabled: true,
      singleUseProofEnabled: true,
    },
    audit: {
      hashAlgorithm: AUDIT_CHAIN_HASH_ALGORITHM,
      accountChainedEntries: acct.accountChainedEntries,
      gatewayChainedEntries: gw.gatewayChainedEntries,
      hybridSigningReady: acct.hybridSigningReady,
      signatureKeyId: acct.signatureKeyId,
    },
    checks,
    cnsa2: { ...CNSA2_SUITE_SPEC, compliant: cnsa2Compliant },
  };
}
