import { DEFAULT_TOOL_DAILY_LIMITS, type ToolUsageDTO } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, nowIso } from '../../lib/ids';
import { toQuotaDto, todayUtc, type QuotaRow, type UsageRow } from './types';

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export type ResolvedQuota = { dailyCallLimit: number; dailyCostLimitUsd: number | null };

function parseBoundedKey(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed && trimmed.length <= 128 && !CONTROL_CHAR_RE.test(trimmed) ? trimmed : null;
}

function parseQuotaKeyPair(body: unknown): { credentialId: string; toolName: string; raw: Record<string, unknown> } | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const raw = body as Record<string, unknown>;
  const credentialId = parseBoundedKey(raw.credentialId);
  const toolName = parseBoundedKey(raw.toolName);
  return credentialId && toolName ? { credentialId, toolName, raw } : null;
}

export function listToolQuotas(sql: DoSql): Response {
  const quotas = sql.all<QuotaRow>('SELECT * FROM tool_quotas ORDER BY tool_name ASC');
  const today = todayUtc();
  const usages = sql.all<UsageRow>('SELECT * FROM tool_usage WHERE date_utc = ?', today);
  return internalJson({ quotas: quotas.map(toQuotaDto), usage: buildUsageSummaries(today, quotas, usages) });
}

export function upsertToolQuota(sql: DoSql, body: unknown): Response {
  const parsed = parseQuotaKeyPair(body);
  if (!parsed) return internalError(400, 'invalid_request', 'credentialId and toolName are required');
  const { credentialId, toolName, raw } = parsed;
  const existing = sql.one<QuotaRow>('SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?', credentialId, toolName);
  const id = existing?.id ?? crypto.randomUUID();
  const callLimit = clampInt(raw.dailyCallLimit as number | string | null | undefined, 1, 100_000, 200);
  const costLimit =
    typeof raw.dailyCostLimitUsd === 'number' && Number.isFinite(raw.dailyCostLimitUsd) && raw.dailyCostLimitUsd > 0 && raw.dailyCostLimitUsd <= 1_000_000
      ? raw.dailyCostLimitUsd
      : null;
  sql.exec(
    `INSERT INTO tool_quotas (id, credential_id, tool_name, daily_call_limit, daily_cost_limit_usd, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(credential_id, tool_name) DO UPDATE SET
       daily_call_limit = excluded.daily_call_limit,
       daily_cost_limit_usd = excluded.daily_cost_limit_usd,
       updated_at = excluded.updated_at`,
    id, credentialId, toolName, callLimit, costLimit, nowIso(),
  );
  return internalJson(toQuotaDto(sql.one<QuotaRow>('SELECT * FROM tool_quotas WHERE id = ?', id)!));
}

export function resetToolQuotaCircuit(sql: DoSql, body: unknown): Response {
  const parsed = parseQuotaKeyPair(body);
  if (!parsed) return internalError(400, 'invalid_request', 'credentialId and toolName are required');
  sql.exec(
    'UPDATE tool_usage SET calls_used = 0, cost_used_usd = 0, stopped_at = NULL WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
    todayUtc(), parsed.credentialId, parsed.toolName,
  );
  return internalJson({ ok: true });
}

export function resolveToolQuota(sql: DoSql, credentialKey: string, toolName: string): ResolvedQuota {
  const row =
    sql.one<QuotaRow>('SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?', credentialKey, toolName) ??
    sql.one<QuotaRow>('SELECT * FROM tool_quotas WHERE credential_id = ? AND tool_name = ?', '*', toolName);
  return row
    ? { dailyCallLimit: row.daily_call_limit, dailyCostLimitUsd: row.daily_cost_limit_usd }
    : { dailyCallLimit: DEFAULT_TOOL_DAILY_LIMITS[toolName] ?? 500, dailyCostLimitUsd: null };
}

export function reserveToolQuotaSlot(
  sql: DoSql,
  today: string,
  quotaCredKey: string,
  toolName: string,
  costEst: number,
  now: string,
):
  | { allowed: true; quota: ResolvedQuota; hitLimitNow: boolean }
  | { allowed: false; usedCalls: number; quota: ResolvedQuota } {
  const quota = resolveToolQuota(sql, quotaCredKey, toolName);
  const usage = sql.one<UsageRow>(
    'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
    today, quotaCredKey, toolName,
  );
  const usedCalls = usage?.calls_used ?? 0;
  const usedCost = usage?.cost_used_usd ?? 0;
  if (!Number.isFinite(costEst) || costEst < 0) return { allowed: false, usedCalls, quota };
  if (Boolean(usage?.stopped_at) || usedCalls >= quota.dailyCallLimit || (quota.dailyCostLimitUsd !== null && usedCost + costEst > quota.dailyCostLimitUsd)) {
    sql.exec(
      `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
      today, quotaCredKey, toolName, usedCalls, usedCost, now,
    );
    return { allowed: false, usedCalls, quota };
  }
  const hitLimitNow = usedCalls + 1 >= quota.dailyCallLimit || (quota.dailyCostLimitUsd !== null && usedCost + costEst >= quota.dailyCostLimitUsd);
  sql.exec(
    `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
     VALUES (?, ?, ?, 1, ?, ?)
     ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET
       calls_used = calls_used + 1,
       cost_used_usd = cost_used_usd + excluded.cost_used_usd,
       stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
    today, quotaCredKey, toolName, costEst, hitLimitNow ? now : null,
  );
  return { allowed: true, quota, hitLimitNow };
}

function buildUsageSummaries(today: string, quotas: QuotaRow[], usages: UsageRow[]): ToolUsageDTO[] {
  const keys = new Map<string, { credentialId: string; toolName: string }>();
  const quotaByKey = new Map<string, QuotaRow>();
  const usageByKey = new Map<string, UsageRow>();
  for (const q of quotas) {
    const k = `${q.credential_id}::${q.tool_name}`;
    quotaByKey.set(k, q);
    keys.set(k, { credentialId: q.credential_id, toolName: q.tool_name });
  }
  for (const u of usages) {
    const k = `${u.credential_id}::${u.tool_name}`;
    usageByKey.set(k, u);
    keys.set(k, { credentialId: u.credential_id, toolName: u.tool_name });
  }
  return [...keys.entries()].map(([k, entry]) => {
    const matched = quotaByKey.get(k) ?? quotaByKey.get(`*::${entry.toolName}`);
    const dailyCallLimit = matched?.daily_call_limit ?? DEFAULT_TOOL_DAILY_LIMITS[entry.toolName] ?? 500;
    const dailyCostLimitUsd = matched?.daily_cost_limit_usd ?? null;
    const u = usageByKey.get(k);
    const callsUsed = u?.calls_used ?? 0;
    const costUsedUsd = u?.cost_used_usd ?? 0;
    return {
      dateUtc: today,
      credentialId: entry.credentialId,
      toolName: entry.toolName,
      callsUsed,
      costUsedUsd,
      dailyCallLimit,
      dailyCostLimitUsd,
      stoppedForToday: Boolean(u?.stopped_at) || callsUsed >= dailyCallLimit || (dailyCostLimitUsd !== null && costUsedUsd >= dailyCostLimitUsd),
      stoppedAt: u?.stopped_at ?? null,
    };
  });
}
