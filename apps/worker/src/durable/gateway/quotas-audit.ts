import type { AuditLedgerChainStatusDTO, CustodyAuditEntryDTO, CustodyOutcome } from '@clavis/shared';
import { createKeyedAsyncQueue } from '@clavis/shared/async';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  computeAuditEntryHash,
  verifyAuditHashChain,
  type AuditChainEntry,
  type AuditChainEntryInput,
} from '@clavis/shared/audit-chain';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, nowIso } from '../../lib/ids';
import {
  listToolQuotas,
  reserveToolQuotaSlot,
  resetToolQuotaCircuit,
  resolveToolQuota,
  upsertToolQuota,
  type ResolvedQuota,
} from './quota-store';
import { toAuditDto, todayUtc, type AgentPrincipal, type AuditRow, type UsageRow } from './types';

const gatewayAuditWriteQueue = createKeyedAsyncQueue<DoSql>();

interface ExecutionRecordInput {
  outcome: CustodyOutcome;
  refusalReason?: string | null;
  principal: Pick<AgentPrincipal, 'id' | 'name'>;
  credentialId: string | null;
  quotaCredKey: string;
  service: string;
  toolName: string;
  actionSummary: string;
  targetHost: string | null;
  httpMethod: string | null;
  httpStatus: number | null;
  costEstimateUsd: number;
  latencyMs: number;
}

function sanitizeNonNegative(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function toGatewayAuditChainInput(
  seq: number,
  prevHash: string,
  id: string,
  createdAt: string,
  entry: Omit<CustodyAuditEntryDTO, 'id' | 'createdAt'>,
): AuditChainEntryInput {
  return {
    seq,
    prevHash,
    id,
    event: `custody.${entry.outcome}`,
    actor: entry.agentId ?? entry.agentName,
    detailJson: JSON.stringify({
      outcome: entry.outcome,
      refusalReason: entry.refusalReason,
      agentId: entry.agentId,
      agentName: entry.agentName,
      credentialId: entry.credentialId,
      service: entry.service,
      toolName: entry.toolName,
      actionSummary: entry.actionSummary,
      targetHost: entry.targetHost,
      httpMethod: entry.httpMethod,
      httpStatus: entry.httpStatus,
      costEstimateUsd: entry.costEstimateUsd,
      latencyMs: entry.latencyMs,
    }),
    ip: null,
    createdAt,
  };
}

export class QuotasAuditStore {
  constructor(private readonly sql: DoSql) {}

  listQuotas(): Response { return listToolQuotas(this.sql); }
  upsertQuota(body: unknown): Response { return upsertToolQuota(this.sql, body); }
  resetQuotaCircuit(body: unknown): Response { return resetToolQuotaCircuit(this.sql, body); }
  resolveQuota(credentialKey: string, toolName: string): ResolvedQuota { return resolveToolQuota(this.sql, credentialKey, toolName); }
  reserveQuotaSlot(today: string, quotaCredKey: string, toolName: string, costEst: number, now: string) {
    return reserveToolQuotaSlot(this.sql, today, quotaCredKey, toolName, costEst, now);
  }

  listAudit(limitParam: string | null): Response {
    const limit = clampInt(limitParam, 1, 200, 50);
    const rows = this.sql.all<AuditRow>('SELECT * FROM custody_audit ORDER BY created_at DESC LIMIT ?', limit);
    return internalJson({ items: rows.map(toAuditDto) });
  }

  async recordExecutionResult(
    body: unknown,
  ): Promise<{ ok: boolean; auditId: string; stoppedForToday: boolean; error?: string }> {
    const input = body as ExecutionRecordInput | null | undefined;
    if (
      !input || typeof input !== 'object' || typeof input.outcome !== 'string' || !input.outcome.trim() ||
      !input.principal || typeof input.principal !== 'object' || typeof input.principal.id !== 'string' ||
      !input.principal.id.trim() || typeof input.principal.name !== 'string' ||
      typeof input.toolName !== 'string' || !input.toolName.trim()
    ) {
      return { ok: false, auditId: '', stoppedForToday: false, error: 'Invalid execution record input' };
    }
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      todayUtc(), input.quotaCredKey, input.toolName,
    );
    const auditId = await this.insertAudit({
      outcome: input.outcome,
      refusalReason: input.refusalReason ?? null,
      agentId: input.principal.id,
      agentName: input.principal.name,
      credentialId: input.credentialId,
      service: input.service,
      toolName: input.toolName,
      actionSummary: input.actionSummary,
      targetHost: input.targetHost,
      httpMethod: input.httpMethod,
      httpStatus: input.httpStatus,
      costEstimateUsd: sanitizeNonNegative(input.costEstimateUsd),
      latencyMs: sanitizeNonNegative(input.latencyMs),
    });
    return { ok: true, auditId, stoppedForToday: Boolean(usage?.stopped_at) };
  }

  async recordExecution(body: unknown): Promise<Response> {
    const result = await this.recordExecutionResult(body);
    return result.ok
      ? internalJson({ auditId: result.auditId, stoppedForToday: result.stoppedForToday })
      : internalError(400, 'invalid_request', result.error ?? 'Invalid execution record input');
  }

  async insertAudit(entry: Omit<CustodyAuditEntryDTO, 'id' | 'createdAt'>): Promise<string> {
    return gatewayAuditWriteQueue(this.sql, async () => {
      const head = this.sql.one<{ seq: number; entry_hash: string }>(
        'SELECT seq, entry_hash FROM custody_audit WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1',
      );
      const seq = (head?.seq ?? 0) + 1;
      const prevHash = head?.entry_hash ?? AUDIT_CHAIN_GENESIS_HASH;
      const id = crypto.randomUUID();
      const createdAt = nowIso();
      const entryHash = await computeAuditEntryHash(toGatewayAuditChainInput(seq, prevHash, id, createdAt, entry));
      this.sql.exec(
        `INSERT INTO custody_audit (
          id, outcome, refusal_reason, agent_id, agent_name, credential_id, service,
          tool_name, action_summary, target_host, http_method, http_status,
          cost_estimate_usd, latency_ms, created_at, seq, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id, entry.outcome, entry.refusalReason, entry.agentId, entry.agentName, entry.credentialId,
        entry.service, entry.toolName, entry.actionSummary, entry.targetHost, entry.httpMethod,
        entry.httpStatus, entry.costEstimateUsd, entry.latencyMs, createdAt, seq, prevHash, entryHash,
      );
      return id;
    });
  }

  getAuditChainedCount(): number {
    return this.sql.one<{ count: number }>(
      'SELECT COUNT(*) AS count FROM custody_audit WHERE seq IS NOT NULL AND entry_hash IS NOT NULL',
    )?.count ?? 0;
  }

  async verifyAuditLedgerResult(): Promise<AuditLedgerChainStatusDTO> {
    const totalEntries = this.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM custody_audit')?.count ?? 0;
    const legacyUnchainedEntries =
      this.sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM custody_audit WHERE seq IS NULL AND prev_hash IS NULL AND entry_hash IS NULL',
      )?.count ?? 0;
    const chainedRows = this.sql.all<AuditRow>(
      `SELECT * FROM custody_audit
       WHERE seq IS NOT NULL OR prev_hash IS NOT NULL OR entry_hash IS NOT NULL
       ORDER BY seq ASC, created_at ASC`,
    );
    const entries: AuditChainEntry[] = chainedRows.map((row) => ({
      ...toGatewayAuditChainInput(row.seq ?? -1, row.prev_hash ?? '', row.id, row.created_at, toAuditDto(row)),
      entryHash: row.entry_hash ?? '',
    }));
    const res = await verifyAuditHashChain(entries, { requireGenesis: true, allowEmpty: chainedRows.length === 0 });
    return {
      ledger: 'gateway',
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

  async verifyAuditLedger(): Promise<Response> {
    return internalJson(await this.verifyAuditLedgerResult());
  }
}
