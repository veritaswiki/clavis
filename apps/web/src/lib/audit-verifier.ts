import type { AuditVerificationDTO } from '@clavis/shared/types';
import { api } from './api';

export type AuditSignatureSuite = 'v1-ml-dsa-65' | 'cnsa2-ml-dsa-87' | 'unsupported';

export interface ClientAuditVerificationResult {
  dto: AuditVerificationDTO;
  canonicalMessage: string;
  suite: AuditSignatureSuite;
  chainsOk: boolean;
  nonEmptyChains: boolean;
  checkpointMatchesLedgers: boolean;
  signatureVerified: boolean;
  overallVerified: boolean;
  verifiedAt: string;
}

const V1_AUDIT_ALGORITHMS = new Set(['ECDSA-P256+ML-DSA-65']);
const CNSA2_AUDIT_ALGORITHMS = new Set(['ECDSA-P384+ML-DSA-87', 'ML-DSA-87']);

/**
 * Classifies the hybrid audit signature suite (v1 FIPS 204 ML-DSA-65 or
 * NSA CNSA 2.0 ML-DSA-87). Any unknown algorithm fails closed as `unsupported`.
 */
export function classifyAuditSignatureSuite(algorithm: string | undefined | null): AuditSignatureSuite {
  if (!algorithm) return 'unsupported';
  if (V1_AUDIT_ALGORITHMS.has(algorithm)) return 'v1-ml-dsa-65';
  if (CNSA2_AUDIT_ALGORITHMS.has(algorithm)) return 'cnsa2-ml-dsa-87';
  return 'unsupported';
}

/**
 * Truncates long hex hashes or key IDs cleanly while preserving both head and
 * tail characters for visual verification without horizontal overflow.
 */
export function truncateMiddle(value: string, head = 12, tail = 8): string {
  if (!value) return '—';
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

type DynamicPqVerifierModule = {
  verifyHybridAuditPayload: (
    payload: string,
    signature: AuditVerificationDTO['signature'],
    publicKey: AuditVerificationDTO['publicKey'],
  ) => Promise<boolean>;
  verifyCnsaAuditPayload?: (
    payload: string,
    signature: AuditVerificationDTO['signature'],
    publicKey: AuditVerificationDTO['publicKey'],
  ) => Promise<boolean>;
};

/**
 * Dynamically loads `@clavis/shared/pq` (v1 ML-DSA-65 + ECDSA-P256 and CNSA 2.0
 * ML-DSA-87 + ECDSA-P384) and `@clavis/shared/audit-chain` on demand so initial
 * page loads incur zero post-quantum bundle weight, then independently verifies
 * the checkpoint signature and enforces non-empty chain guards in the browser.
 */
export async function verifyAuditCheckpointClientSide(
  dto: AuditVerificationDTO,
): Promise<ClientAuditVerificationResult> {
  const [pqMod, { canonicalAuditCheckpointMessage }] = await Promise.all([
    import('@clavis/shared/pq') as Promise<DynamicPqVerifierModule>,
    import('@clavis/shared/audit-chain'),
  ]);

  const sigAlgo = dto.signature?.algorithm ?? dto.signatureAlgorithm;
  const pubAlgo = dto.publicKey?.algorithm ?? dto.signatureAlgorithm;
  const suite =
    sigAlgo === pubAlgo ? classifyAuditSignatureSuite(sigAlgo) : ('unsupported' as const);

  const canonicalMessage = canonicalAuditCheckpointMessage(dto.checkpoint);

  let signatureVerified = false;
  if (suite !== 'unsupported') {
    if (suite === 'cnsa2-ml-dsa-87' && typeof pqMod.verifyCnsaAuditPayload === 'function') {
      signatureVerified = await pqMod.verifyCnsaAuditPayload(
        canonicalMessage,
        dto.signature,
        dto.publicKey,
      );
    } else {
      signatureVerified = await pqMod.verifyHybridAuditPayload(
        canonicalMessage,
        dto.signature,
        dto.publicKey,
      );
    }
  }

  const chainsOk = dto.accountLedger.ok === true && dto.gatewayLedger.ok === true;
  // Vacuous truth guard (#40): reject empty audit chains where zero entries are chained.
  const totalChainedEntries =
    Math.max(0, dto.accountLedger.chainedEntries) + Math.max(0, dto.gatewayLedger.chainedEntries);
  const accountConsistent =
    dto.accountLedger.totalEntries === 0 || dto.accountLedger.chainedEntries > 0;
  const gatewayConsistent =
    dto.gatewayLedger.totalEntries === 0 || dto.gatewayLedger.chainedEntries > 0;
  const nonEmptyChains =
    totalChainedEntries > 0 &&
    accountConsistent &&
    gatewayConsistent &&
    Boolean(dto.accountLedger.headHash) &&
    Boolean(dto.gatewayLedger.headHash);

  const checkpointMatchesLedgers =
    dto.checkpoint.accountHeadSeq === dto.accountLedger.headSeq &&
    dto.checkpoint.accountHeadHash === dto.accountLedger.headHash &&
    dto.checkpoint.accountChainedEntries === dto.accountLedger.chainedEntries &&
    dto.checkpoint.gatewayHeadSeq === dto.gatewayLedger.headSeq &&
    dto.checkpoint.gatewayHeadHash === dto.gatewayLedger.headHash &&
    dto.checkpoint.gatewayChainedEntries === dto.gatewayLedger.chainedEntries;

  const overallVerified =
    dto.verified === true &&
    suite !== 'unsupported' &&
    chainsOk &&
    nonEmptyChains &&
    checkpointMatchesLedgers &&
    signatureVerified;

  return {
    dto,
    canonicalMessage,
    suite,
    chainsOk,
    nonEmptyChains,
    checkpointMatchesLedgers,
    signatureVerified,
    overallVerified,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * Fetches the signed audit checkpoint from the Worker and independently
 * verifies its hybrid post-quantum signature in the browser.
 */
export async function verifyAuditLedgerClient(
  fetchLedger: () => Promise<AuditVerificationDTO> = () => api.verifyAuditLedger(),
): Promise<ClientAuditVerificationResult> {
  const dto = await fetchLedger();
  return verifyAuditCheckpointClientSide(dto);
}
