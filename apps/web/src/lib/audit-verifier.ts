import type { AuditVerificationDTO } from '@clavis/shared/types';
import { api } from './api';

export interface ClientAuditVerificationResult {
  dto: AuditVerificationDTO;
  canonicalMessage: string;
  chainsOk: boolean;
  checkpointMatchesLedgers: boolean;
  signatureVerified: boolean;
  overallVerified: boolean;
  verifiedAt: string;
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

/**
 * Dynamically loads `@clavis/shared/pq` (ML-DSA-65 + ECDSA-P256) and
 * `@clavis/shared/audit-chain` (`canonicalAuditCheckpointMessage`) on demand
 * so initial page loads incur zero post-quantum bundle weight, then
 * independently verifies the checkpoint signature inside the browser.
 */
export async function verifyAuditCheckpointClientSide(
  dto: AuditVerificationDTO,
): Promise<ClientAuditVerificationResult> {
  const [{ verifyHybridAuditPayload }, { canonicalAuditCheckpointMessage }] = await Promise.all([
    import('@clavis/shared/pq'),
    import('@clavis/shared/audit-chain'),
  ]);

  const canonicalMessage = canonicalAuditCheckpointMessage(dto.checkpoint);
  const signatureVerified = await verifyHybridAuditPayload(
    canonicalMessage,
    dto.signature,
    dto.publicKey,
  );

  const chainsOk = dto.accountLedger.ok === true && dto.gatewayLedger.ok === true;
  const checkpointMatchesLedgers =
    dto.checkpoint.accountHeadSeq === dto.accountLedger.headSeq &&
    dto.checkpoint.accountHeadHash === dto.accountLedger.headHash &&
    dto.checkpoint.accountChainedEntries === dto.accountLedger.chainedEntries &&
    dto.checkpoint.gatewayHeadSeq === dto.gatewayLedger.headSeq &&
    dto.checkpoint.gatewayHeadHash === dto.gatewayLedger.headHash &&
    dto.checkpoint.gatewayChainedEntries === dto.gatewayLedger.chainedEntries;

  const overallVerified =
    dto.verified === true && chainsOk && checkpointMatchesLedgers && signatureVerified;

  return {
    dto,
    canonicalMessage,
    chainsOk,
    checkpointMatchesLedgers,
    signatureVerified,
    overallVerified,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * Fetches the signed audit checkpoint from the Worker and independently
 * verifies its hybrid `ECDSA-P256 + ML-DSA-65` signature in the browser.
 */
export async function verifyAuditLedgerClient(
  fetchLedger: () => Promise<AuditVerificationDTO> = () => api.verifyAuditLedger(),
): Promise<ClientAuditVerificationResult> {
  const dto = await fetchLedger();
  return verifyAuditCheckpointClientSide(dto);
}
