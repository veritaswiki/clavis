import {
  DEFAULT_TOOL_DAILY_LIMITS,
  type AuditLedgerChainStatusDTO,
  type CustodyAuditEntryDTO,
  type CustodyOutcome,
  type ToolUsageDTO,
} from '@clavis/shared';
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
  toAuditDto,
  toQuotaDto,
  todayUtc,
  type AgentPrincipal,
  type AuditRow,
  type QuotaRow,
  type UsageRow,
} from './types';

const gatewayAuditWriteQueue = createKeyedAsyncQueue<DoSql>();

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

  listQuotas(): Response {
    const quotas = this.sql.all<QuotaRow>('SELECT * FROM tool_quotas ORDER BY tool_name ASC');
    const today = todayUtc();
    const usages = this.sql.all<UsageRow>('SELECT * FROM tool_usage WHERE date_utc = ?', today);
    return internalJson({
      quotas: quotas.map(toQuotaDto),
      usage: this.buildUsageSummaries(today, quotas, usages),
    });
  }

  upsertQuota(body: unknown): Response {
    const input = body as {
      credentialId: string;
      toolName: string;
      dailyCallLimit: number;
      dailyCostLimitUsd?: number | null;
    };
    const now = nowIso();
    const existing = this.sql.one<QuotaRow>(
      'SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?',
      input.credentialId,
      input.toolName,
    );
    const id = existing?.id ?? crypto.randomUUID();
    const callLimit = clampInt(input.dailyCallLimit, 1, 100_000, 200);
    const costLimit =
      typeof input.dailyCostLimitUsd === 'number' &&
      Number.isFinite(input.dailyCostLimitUsd) &&
      input.dailyCostLimitUsd > 0 &&
      input.dailyCostLimitUsd <= 1_000_000
        ? input.dailyCostLimitUsd
        : null;
    this.sql.exec(
      `INSERT INTO tool_quotas (id, credential_id, tool_name, daily_call_limit, daily_cost_limit_usd, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(credential_id, tool_name) DO UPDATE SET
         daily_call_limit = excluded.daily_call_limit,
         daily_cost_limit_usd = excluded.daily_cost_limit_usd,
         updated_at = excluded.updated_at`,
      id,
      input.credentialId,
      input.toolName,
      callLimit,
      costLimit,
      now,
    );
    const row = this.sql.one<QuotaRow>('SELECT * FROM tool_quotas WHERE id = ?', id)!;
    return internalJson(toQuotaDto(row));
  }

  resetQuotaCircuit(body: unknown): Response {
    const input = body as { credentialId: string; toolName: string };
    const today = todayUtc();
    this.sql.exec(
      'UPDATE tool_usage SET calls_used = 0, cost_used_usd = 0, stopped_at = NULL WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      input.credentialId,
      input.toolName,
    );
    return internalJson({ ok: true });
  }

  listAudit(limitParam: string | null): Response {
    const limit = clampInt(limitParam, 1, 200, 50);
    const rows = this.sql.all<AuditRow>(
      'SELECT * FROM custody_audit ORDER BY created_at DESC LIMIT ?',
      limit,
    );
    return internalJson({ items: rows.map(toAuditDto) });
  }

  resolveQuota(
    credentialKey: string,
    toolName: string,
  ): { dailyCallLimit: number; dailyCostLimitUsd: number | null } {
    const exact = this.sql.one<QuotaRow>(
      'SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?',
      credentialKey,
      toolName,
    );
    if (exact) {
      return { dailyCallLimit: exact.daily_call_limit, dailyCostLimitUsd: exact.daily_cost_limit_usd };
    }
    const wildcard = this.sql.one<QuotaRow>(
      'SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?',
      '*',
      toolName,
    );
    if (wildcard) {
      return {
        dailyCallLimit: wildcard.daily_call_limit,
        dailyCostLimitUsd: wildcard.daily_cost_limit_usd,
      };
    }
    return {
      dailyCallLimit: DEFAULT_TOOL_DAILY_LIMITS[toolName] ?? 500,
      dailyCostLimitUsd: null,
    };
  }

  reserveQuotaSlot(
    today: string,
    quotaCredKey: string,
    toolName: string,
    costEst: number,
    now: string,
  ):
    | {
        allowed: true;
        quota: { dailyCallLimit: number; dailyCostLimitUsd: number | null };
        hitLimitNow: boolean;
      }
    | {
        allowed: false;
        usedCalls: number;
        quota: { dailyCallLimit: number; dailyCostLimitUsd: number | null };
      } {
    const quota = this.resolveQuota(quotaCredKey, toolName);
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      quotaCredKey,
      toolName,
    );
    const usedCalls = usage?.calls_used ?? 0;
    const usedCost = usage?.cost_used_usd ?? 0;

    if (
      Boolean(usage?.stopped_at) ||
      usedCalls >= quota.dailyCallLimit ||
      (quota.dailyCostLimitUsd !== null && usedCost + costEst > quota.dailyCostLimitUsd)
    ) {
      this.sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
        today,
        quotaCredKey,
        toolName,
        usedCalls,
        usedCost,
        now,
      );
      return { allowed: false, usedCalls, quota };
    }

    const nextCalls = usedCalls + 1;
    const nextCost = usedCost + costEst;
    const hitLimitNow =
      nextCalls >= quota.dailyCallLimit ||
      (quota.dailyCostLimitUsd !== null && nextCost >= quota.dailyCostLimitUsd);
    this.sql.exec(
      `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
       VALUES (?, ?, ?, 1, ?, ?)
       ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET
         calls_used = calls_used + 1,
         cost_used_usd = cost_used_usd + excluded.cost_used_usd,
         stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
      today,
      quotaCredKey,
      toolName,
      costEst,
      hitLimitNow ? now : null,
    );
    return { allowed: true, quota, hitLimitNow };
  }

  async recordExecutionResult(
    body: unknown,
  ): Promise<{ ok: boolean; auditId: string; stoppedForToday: boolean; error?: string }> {
    const input = body as
      | {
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
      | null
      | undefined;

    if (
      !input ||
      typeof input !== 'object' ||
      typeof input.outcome !== 'string' ||
      !input.outcome.trim() ||
      !input.principal ||
      typeof input.principal !== 'object' ||
      typeof input.principal.id !== 'string' ||
      !input.principal.id.trim() ||
      typeof input.principal.name !== 'string' ||
      typeof input.toolName !== 'string' ||
      !input.toolName.trim()
    ) {
      return {
        ok: false,
        auditId: '',
        stoppedForToday: false,
        error: 'Invalid execution record input',
      };
    }

    const today = todayUtc();
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      input.quotaCredKey,
      input.toolName,
    );
    const stoppedForToday = Boolean(usage?.stopped_at);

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
      costEstimateUsd: input.costEstimateUsd,
      latencyMs: input.latencyMs,
    });

    return { ok: true, auditId, stoppedForToday };
  }

  async recordExecution(body: unknown): Promise<Response> {
    const result = await this.recordExecutionResult(body);
    if (!result.ok) {
      return internalError(400, 'invalid_request', result.error ?? 'Invalid execution record input');
    }
    return internalJson({ auditId: result.auditId, stoppedForToday: result.stoppedForToday });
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
      const entryHash = await computeAuditEntryHash(
        toGatewayAuditChainInput(seq, prevHash, id, createdAt, entry),
      );
      this.sql.exec(
        `INSERT INTO custody_audit (
          id, outcome, refusal_reason, agent_id, agent_name, credential_id, service,
          tool_name, action_summary, target_host, http_method, http_status,
          cost_estimate_usd, latency_ms, created_at, seq, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id,
        entry.outcome,
        entry.refusalReason,
        entry.agentId,
        entry.agentName,
        entry.credentialId,
        entry.service,
        entry.toolName,
        entry.actionSummary,
        entry.targetHost,
        entry.httpMethod,
        entry.httpStatus,
        entry.costEstimateUsd,
        entry.latencyMs,
        createdAt,
        seq,
        prevHash,
        entryHash,
      );
      return id;
    });
  }

  getAuditChainedCount(): number {
    return (
      this.sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM custody_audit WHERE seq IS NOT NULL AND entry_hash IS NOT NULL',
      )?.count ?? 0
    );
  }

  async verifyAuditLedgerResult(): Promise<AuditLedgerChainStatusDTO> {
    const totalEntries =
      this.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM custody_audit')?.count ?? 0;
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
      ...toGatewayAuditChainInput(row.seq ?? -1, row.prev_hash ?? '', row.id, row.created_at, {
        outcome: row.outcome,
        refusalReason: row.refusal_reason,
        agentId: row.agent_id,
        agentName: row.agent_name,
        credentialId: row.credential_id,
        service: row.service,
        toolName: row.tool_name,
        actionSummary: row.action_summary,
        targetHost: row.target_host,
        httpMethod: row.http_method,
        httpStatus: row.http_status,
        costEstimateUsd: row.cost_estimate_usd,
        latencyMs: row.latency_ms,
      }),
      entryHash: row.entry_hash ?? '',
    }));

    const res = await verifyAuditHashChain(entries, {
      requireGenesis: true,
      allowEmpty: chainedRows.length === 0,
    });
    const status: AuditLedgerChainStatusDTO = {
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
    return status;
  }

  async verifyAuditLedger(): Promise<Response> {
    return internalJson(await this.verifyAuditLedgerResult());
  }

  private buildUsageSummaries(
    today: string,
    quotas: QuotaRow[],
    usages: UsageRow[],
  ): ToolUsageDTO[] {
    const keys = new Map<string, { credentialId: string; toolName: string }>();
    const quotaByKey = new Map<string, QuotaRow>();
    const usageByKey = new Map<string, UsageRow>();

    for (const q of quotas) {
      const key = `${q.credential_id}::${q.tool_name}`;
      quotaByKey.set(key, q);
      keys.set(key, {
        credentialId: q.credential_id,
        toolName: q.tool_name,
      });
    }
    for (const u of usages) {
      const key = `${u.credential_id}::${u.tool_name}`;
      usageByKey.set(key, u);
      keys.set(key, {
        credentialId: u.credential_id,
        toolName: u.tool_name,
      });
    }

    const out: ToolUsageDTO[] = [];
    for (const [key, entry] of keys.entries()) {
      const matchedQuota = quotaByKey.get(key) ?? quotaByKey.get(`*::${entry.toolName}`);
      const dailyCallLimit =
        matchedQuota?.daily_call_limit ?? DEFAULT_TOOL_DAILY_LIMITS[entry.toolName] ?? 500;
      const dailyCostLimitUsd = matchedQuota?.daily_cost_limit_usd ?? null;
      const u = usageByKey.get(key);
      const callsUsed = u?.calls_used ?? 0;
      const costUsedUsd = u?.cost_used_usd ?? 0;
      const stopped =
        Boolean(u?.stopped_at) ||
        callsUsed >= dailyCallLimit ||
        (dailyCostLimitUsd !== null && costUsedUsd >= dailyCostLimitUsd);
      out.push({
        dateUtc: today,
        credentialId: entry.credentialId,
        toolName: entry.toolName,
        callsUsed,
        costUsedUsd,
        dailyCallLimit,
        dailyCostLimitUsd,
        stoppedForToday: stopped,
        stoppedAt: u?.stopped_at ?? null,
      });
    }
    return out;
  }
}
