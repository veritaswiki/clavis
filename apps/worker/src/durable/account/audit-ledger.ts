import { redactObject, type AuditLedgerChainStatusDTO } from '@clavis/shared';
import { createKeyedAsyncQueue } from '@clavis/shared/async';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  computeAuditEntryHash,
  verifyAuditHashChain,
  type AuditChainEntry,
} from '@clavis/shared/audit-chain';
import { internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import type { AccountStore, AuditRow } from './types';

/**
 * Bank-grade SHA-512 tamper-evident audit hash ledger for AccountDO.
 *
 * Every newly appended `audit_log` row receives a strictly sequential `seq`,
 * `prev_hash`, and `entry_hash` computed with canonical length-prefixed SHA-512
 * framing via `@clavis/shared/audit-chain`. Writes are serialized per DO SQLite
 * instance using `createKeyedAsyncQueue` so concurrent calls never collide on `seq`.
 */
const auditWriteQueue = createKeyedAsyncQueue<DoSql>();

export async function recordAudit(
  store: AccountStore,
  event: string,
  actor: string,
  detail: Record<string, unknown>,
  ip: string | null,
): Promise<void> {
  await auditWriteQueue(store.db, async () => {
    const head = store.db.one<{ seq: number; entry_hash: string }>(
      'SELECT seq, entry_hash FROM audit_log WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1',
    );
    const seq = (head?.seq ?? 0) + 1;
    const prevHash = head?.entry_hash ?? AUDIT_CHAIN_GENESIS_HASH;
    const id = crypto.randomUUID();
    const detailJson = JSON.stringify(redactObject(detail));
    const createdAt = nowIso();
    const entryHash = await computeAuditEntryHash({
      seq,
      prevHash,
      id,
      event,
      actor,
      detailJson,
      ip,
      createdAt,
    });
    store.db.exec(
      `INSERT INTO audit_log (id, event, actor, detail_json, ip, created_at, seq, prev_hash, entry_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      event,
      actor,
      detailJson,
      ip,
      createdAt,
      seq,
      prevHash,
      entryHash,
    );
  });
}

export function getAccountAuditChainedCount(store: AccountStore): number {
  return (
    store.db.one<{ count: number }>(
      'SELECT COUNT(*) AS count FROM audit_log WHERE seq IS NOT NULL AND entry_hash IS NOT NULL',
    )?.count ?? 0
  );
}

export async function verifyAccountAuditLedger(
  store: AccountStore,
): Promise<AuditLedgerChainStatusDTO> {
  const totalEntries =
    store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM audit_log')?.count ?? 0;
  const legacyUnchainedEntries =
    store.db.one<{ count: number }>(
      'SELECT COUNT(*) AS count FROM audit_log WHERE seq IS NULL AND prev_hash IS NULL AND entry_hash IS NULL',
    )?.count ?? 0;

  const chainedRows = store.db.all<AuditRow>(
    `SELECT id, event, actor, detail_json, ip, created_at, seq, prev_hash, entry_hash
     FROM audit_log
     WHERE seq IS NOT NULL OR prev_hash IS NOT NULL OR entry_hash IS NOT NULL
     ORDER BY seq ASC, created_at ASC`,
  );

  const entries: AuditChainEntry[] = chainedRows.map((row) => ({
    seq: row.seq ?? -1,
    prevHash: row.prev_hash ?? '',
    id: row.id,
    event: row.event,
    actor: row.actor,
    detailJson: row.detail_json,
    ip: row.ip,
    createdAt: row.created_at,
    entryHash: row.entry_hash ?? '',
  }));

  const res = await verifyAuditHashChain(entries, {
    requireGenesis: true,
    allowEmpty: chainedRows.length === 0,
  });
  return {
    ledger: 'account',
    ok: res.ok,
    totalEntries,
    chainedEntries: chainedRows.length,
    legacyUnchainedEntries,
    headSeq: res.headSeq,
    headHash: res.headHash,
    brokenAtSeq: res.brokenAtSeq,
    reason: res.reason,
  };
}

export async function verifyAccountAuditResponse(store: AccountStore): Promise<Response> {
  const status = await verifyAccountAuditLedger(store);
  return internalJson(status);
}
