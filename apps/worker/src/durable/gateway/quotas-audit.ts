import {
  DEFAULT_TOOL_DAILY_LIMITS,
  type CustodyAuditEntryDTO,
  type CustodyOutcome,
  type ToolUsageDTO,
} from '@clavis/shared';
import { internalJson } from '../../lib/do';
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

/**
 * Per-tool Daily Limits quota ledger and immutable custody audit log for GatewayDO.
 */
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
      typeof input.dailyCostLimitUsd === 'number' && input.dailyCostLimitUsd > 0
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

  /**
   * Synchronously check and reserve a Daily Limits slot before any await (H1)
   * so concurrent callers cannot bypass caps and failed upstream calls still count.
   */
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

  recordExecution(body: unknown): Response {
    const input = body as {
      outcome: CustodyOutcome;
      refusalReason?: string | null;
      principal: AgentPrincipal;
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
    };

    const today = todayUtc();
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      input.quotaCredKey,
      input.toolName,
    );
    const stoppedForToday = Boolean(usage?.stopped_at);

    const auditId = this.insertAudit({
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

    return internalJson({ auditId, stoppedForToday });
  }

  insertAudit(entry: Omit<CustodyAuditEntryDTO, 'id' | 'createdAt'>): string {
    const id = crypto.randomUUID();
    const createdAt = nowIso();
    this.sql.exec(
      `INSERT INTO custody_audit (
        id, outcome, refusal_reason, agent_id, agent_name, credential_id, service,
        tool_name, action_summary, target_host, http_method, http_status,
        cost_estimate_usd, latency_ms, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
    );
    return id;
  }

  private buildUsageSummaries(
    today: string,
    quotas: QuotaRow[],
    usages: UsageRow[],
  ): ToolUsageDTO[] {
    const keys = new Map<string, { credentialId: string; toolName: string }>();
    for (const q of quotas) {
      keys.set(`${q.credential_id}::${q.tool_name}`, {
        credentialId: q.credential_id,
        toolName: q.tool_name,
      });
    }
    for (const u of usages) {
      keys.set(`${u.credential_id}::${u.tool_name}`, {
        credentialId: u.credential_id,
        toolName: u.tool_name,
      });
    }

    const out: ToolUsageDTO[] = [];
    for (const entry of keys.values()) {
      const q = this.resolveQuota(entry.credentialId, entry.toolName);
      const u = usages.find(
        (row) => row.credential_id === entry.credentialId && row.tool_name === entry.toolName,
      );
      const callsUsed = u?.calls_used ?? 0;
      const costUsedUsd = u?.cost_used_usd ?? 0;
      const stopped =
        Boolean(u?.stopped_at) ||
        callsUsed >= q.dailyCallLimit ||
        (q.dailyCostLimitUsd !== null && costUsedUsd >= q.dailyCostLimitUsd);
      out.push({
        dateUtc: today,
        credentialId: entry.credentialId,
        toolName: entry.toolName,
        callsUsed,
        costUsedUsd,
        dailyCallLimit: q.dailyCallLimit,
        dailyCostLimitUsd: q.dailyCostLimitUsd,
        stoppedForToday: stopped,
        stoppedAt: u?.stopped_at ?? null,
      });
    }
    return out;
  }
}
