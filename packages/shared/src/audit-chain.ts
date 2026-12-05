import { bytesToHex, concatBytes, timingSafeEqual, utf8 } from './encoding';
import type { AuditCheckpointPayloadDTO } from './security-types';

/**
 * Bank-grade SHA-512 tamper-evident audit hash chain primitives.
 *
 * Uses 512-bit SHA-512 (256-bit post-quantum collision resistance against
 * Grover/BHT) with unambiguous length-prefixed framing so no field delimiter
 * ambiguity or second-preimage splicing is possible.
 */

export const AUDIT_CHAIN_HASH_ALGORITHM = 'SHA-512' as const;
export const AUDIT_CHAIN_GENESIS_HASH = '0'.repeat(128);

const AUDIT_ENTRY_DOMAIN = 'clv2:audit-entry:sha512:v1';
const AUDIT_CHECKPOINT_DOMAIN = 'clv2:audit-checkpoint:v1';
const SHA512_HEX_RE = /^[0-9a-f]{128}$/;

export interface AuditChainEntryInput {
  seq: number;
  prevHash: string;
  id: string;
  event: string;
  actor: string;
  detailJson: string;
  ip: string | null;
  createdAt: string;
}

export interface AuditChainEntry extends AuditChainEntryInput {
  entryHash: string;
}

export interface VerifyAuditHashChainOptions {
  /**
   * When true (default), requires a non-empty chain to start at `seq === 1`
   * with `prevHash === AUDIT_CHAIN_GENESIS_HASH`. Set to `false` when
   * verifying a contiguous paginated tail slice.
   */
  requireGenesis?: boolean;
  /** Optional expected `prevHash` anchor for the first entry of a non-genesis slice. */
  expectedStartPrevHash?: string;
  /**
   * Vacuous truth guard (#40): when false (default), an empty entry list fails
   * with `{ ok: false, reason: 'empty_chain' }`. Pass `true` only when an empty
   * ledger is explicitly expected.
   */
  allowEmpty?: boolean;
}

export interface AuditChainVerificationResult {
  ok: boolean;
  checkedCount: number;
  headSeq: number;
  headHash: string;
  genesisVerified: boolean;
  brokenAtSeq: number | null;
  reason: string | null;
}

function isSha512Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA512_HEX_RE.test(value);
}

function hasValidAuditEntryFields(entry: unknown): boolean {
  if (entry === null || typeof entry !== 'object') {
    return false;
  }
  const candidate = entry as Record<string, unknown>;
  return (
    typeof candidate.id === 'string' &&
    typeof candidate.event === 'string' &&
    typeof candidate.actor === 'string' &&
    typeof candidate.detailJson === 'string' &&
    typeof candidate.createdAt === 'string' &&
    (candidate.ip === null || typeof candidate.ip === 'string')
  );
}

function assertNonNegativeSafeInteger(value: unknown, field: string): void {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new Error(`Audit checkpoint ${field} must be a non-negative safe integer`);
  }
}

function encodeLengthPrefixedField(value: string | null): Uint8Array<ArrayBuffer> {
  if (value === null) {
    // Presence byte 0x00 distinguishes null from empty string (0x01 + length 0).
    return new Uint8Array([0]);
  }
  const bytes = utf8(value);
  const frame = new Uint8Array(new ArrayBuffer(1 + 4 + bytes.length));
  const view = new DataView(frame.buffer);
  frame[0] = 1;
  view.setUint32(1, bytes.length, false);
  frame.set(bytes, 5);
  return frame;
}

/**
 * Deterministically compute the 128-char lowercase hex SHA-512 hash of an audit
 * ledger entry using unambiguous length-prefixed framing.
 */
export async function computeAuditEntryHash(entry: AuditChainEntryInput): Promise<string> {
  if (entry === null || typeof entry !== 'object') {
    throw new Error('Audit entry must be a non-null object');
  }
  if (!Number.isSafeInteger(entry.seq) || entry.seq < 1) {
    throw new Error('Audit entry sequence number must be a positive safe integer');
  }
  if (!isSha512Hex(entry.prevHash)) {
    throw new Error('Audit entry prevHash must be a 128-character lowercase hex SHA-512 digest');
  }
  if (!hasValidAuditEntryFields(entry)) {
    throw new Error('Audit entry contains malformed field types');
  }
  const payload = concatBytes(
    encodeLengthPrefixedField(AUDIT_ENTRY_DOMAIN),
    encodeLengthPrefixedField(String(entry.seq)),
    encodeLengthPrefixedField(entry.prevHash),
    encodeLengthPrefixedField(entry.id),
    encodeLengthPrefixedField(entry.event),
    encodeLengthPrefixedField(entry.actor),
    encodeLengthPrefixedField(entry.detailJson),
    encodeLengthPrefixedField(entry.ip),
    encodeLengthPrefixedField(entry.createdAt),
  );
  const digest = await crypto.subtle.digest(AUDIT_CHAIN_HASH_ALGORITHM, payload);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Verify a sequence of audit hash-chain entries in ascending `seq` order.
 * Supports both full-ledger verification from genesis (`requireGenesis: true`)
 * and contiguous tail-slice verification (`requireGenesis: false`).
 * Rejects empty chains by default (`reason: 'empty_chain'`) unless
 * `{ allowEmpty: true }` is explicitly passed.
 */
export async function verifyAuditHashChain(
  entries: readonly AuditChainEntry[],
  options: VerifyAuditHashChainOptions = {},
): Promise<AuditChainVerificationResult> {
  if (options.expectedStartPrevHash !== undefined && !isSha512Hex(options.expectedStartPrevHash)) {
    return {
      ok: false,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: 'Malformed expectedStartPrevHash (expected 128 lowercase hex SHA-512 digest)',
    };
  }

  if (entries.length === 0) {
    if (options.allowEmpty === true) {
      return {
        ok: true,
        checkedCount: 0,
        headSeq: 0,
        headHash: AUDIT_CHAIN_GENESIS_HASH,
        genesisVerified: true,
        brokenAtSeq: null,
        reason: null,
      };
    }
    return {
      ok: false,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: 'empty_chain',
    };
  }

  const requireGenesis = options.requireGenesis ?? true;
  let genesisVerified = false;
  let lastSeq = 0;
  let lastHash = AUDIT_CHAIN_GENESIS_HASH;

  const fail = (
    checkedCount: number,
    brokenAtSeq: number | null,
    reason: string,
  ): AuditChainVerificationResult => ({
    ok: false,
    checkedCount,
    headSeq: lastSeq,
    headHash: lastHash,
    genesisVerified,
    brokenAtSeq,
    reason,
  });

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry === null || typeof entry !== 'object') {
      return fail(i, null, 'Malformed audit entry object');
    }
    if (!Number.isSafeInteger(entry.seq) || entry.seq < 1) {
      return fail(i, Number.isSafeInteger(entry.seq) ? entry.seq : null, 'Invalid audit sequence number');
    }
    if (!isSha512Hex(entry.prevHash)) {
      return fail(i, entry.seq, 'Malformed prevHash (expected 128 lowercase hex SHA-512 digest)');
    }
    if (!isSha512Hex(entry.entryHash)) {
      return fail(i, entry.seq, 'Malformed entryHash (expected 128 lowercase hex SHA-512 digest)');
    }
    if (!hasValidAuditEntryFields(entry)) {
      return fail(i, entry.seq, 'Malformed audit entry field types');
    }

    if (i === 0) {
      if (requireGenesis) {
        if (entry.seq !== 1) {
          return fail(0, entry.seq, `Chain must start at seq 1 (got ${entry.seq})`);
        }
        if (!timingSafeEqual(entry.prevHash, AUDIT_CHAIN_GENESIS_HASH)) {
          return fail(0, entry.seq, 'Genesis entry prevHash does not match AUDIT_CHAIN_GENESIS_HASH');
        }
        genesisVerified = true;
      } else {
        if (entry.seq === 1) {
          if (!timingSafeEqual(entry.prevHash, AUDIT_CHAIN_GENESIS_HASH)) {
            return fail(0, entry.seq, 'Genesis entry prevHash does not match AUDIT_CHAIN_GENESIS_HASH');
          }
          genesisVerified = true;
        }
        if (
          options.expectedStartPrevHash !== undefined &&
          !timingSafeEqual(entry.prevHash, options.expectedStartPrevHash)
        ) {
          return fail(0, entry.seq, 'Slice start prevHash does not match expected anchor');
        }
      }
    } else {
      if (lastSeq === Number.MAX_SAFE_INTEGER) {
        return fail(i, entry.seq, 'Audit sequence number overflow beyond Number.MAX_SAFE_INTEGER');
      }
      if (entry.seq !== lastSeq + 1) {
        return fail(i, entry.seq, `Non-contiguous sequence: expected ${lastSeq + 1}, got ${entry.seq}`);
      }
      if (!timingSafeEqual(entry.prevHash, lastHash)) {
        return fail(i, entry.seq, `Broken chain link at seq ${entry.seq}: prevHash mismatch`);
      }
    }

    const expectedHash = await computeAuditEntryHash(entry);
    if (!timingSafeEqual(entry.entryHash, expectedHash)) {
      return fail(i, entry.seq, `Entry digest mismatch at seq ${entry.seq}`);
    }

    lastSeq = entry.seq;
    lastHash = entry.entryHash;
  }

  return {
    ok: true,
    checkedCount: entries.length,
    headSeq: lastSeq,
    headHash: lastHash,
    genesisVerified,
    brokenAtSeq: null,
    reason: null,
  };
}

/**
 * Produce the deterministic canonical string for an audit checkpoint payload so
 * Worker signing and Browser/CLI offline verification hash identical bytes.
 */
export function canonicalAuditCheckpointMessage(checkpoint: AuditCheckpointPayloadDTO): string {
  if (checkpoint === null || typeof checkpoint !== 'object') {
    throw new Error('Audit checkpoint payload must be a non-null object');
  }
  if (typeof checkpoint.issuedAt !== 'string' || checkpoint.issuedAt.length === 0) {
    throw new Error('Audit checkpoint issuedAt must be a non-empty string');
  }
  assertNonNegativeSafeInteger(checkpoint.accountHeadSeq, 'accountHeadSeq');
  assertNonNegativeSafeInteger(checkpoint.accountChainedEntries, 'accountChainedEntries');
  assertNonNegativeSafeInteger(checkpoint.gatewayHeadSeq, 'gatewayHeadSeq');
  assertNonNegativeSafeInteger(checkpoint.gatewayChainedEntries, 'gatewayChainedEntries');
  if (!isSha512Hex(checkpoint.accountHeadHash)) {
    throw new Error('Audit checkpoint accountHeadHash must be a 128-character lowercase hex SHA-512 digest');
  }
  if (!isSha512Hex(checkpoint.gatewayHeadHash)) {
    throw new Error('Audit checkpoint gatewayHeadHash must be a 128-character lowercase hex SHA-512 digest');
  }
  return JSON.stringify({
    v: 1,
    domain: AUDIT_CHECKPOINT_DOMAIN,
    issuedAt: checkpoint.issuedAt,
    accountHeadSeq: checkpoint.accountHeadSeq,
    accountHeadHash: checkpoint.accountHeadHash,
    accountChainedEntries: checkpoint.accountChainedEntries,
    gatewayHeadSeq: checkpoint.gatewayHeadSeq,
    gatewayHeadHash: checkpoint.gatewayHeadHash,
    gatewayChainedEntries: checkpoint.gatewayChainedEntries,
  });
}
