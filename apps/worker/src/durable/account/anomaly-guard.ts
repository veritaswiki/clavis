import {
  evaluateAnomalies,
  redactObject,
  type AnomalyAssessment,
  type AnomalyDetectorConfig,
  type SecuritySignal,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { recordAudit } from './audit-ledger';
import type { AccountStore } from './types';

/**
 * Behavioral & security anomaly detector guard for AccountDO (#13).
 * Persists a bounded sliding window of `anomaly_signals` in SQLite, evaluates
 * auth-failure bursts, velocity spikes, IP/UA drift, and token spray using
 * `@clavis/shared/anomaly`, and writes redacted `security.anomaly_detected`
 * audit entries when `assessment.anomalous` is true.
 */

interface SignalRow {
  actor_id: string;
  event_type: string;
  outcome: 'success' | 'failure';
  ip: string | null;
  user_agent: string | null;
  token_id: string | null;
  timestamp_ms: number;
}

const DEFAULT_SIGNAL_RETENTION_MS = 15 * 60 * 1000;
const MAX_HISTORY_ROWS = 200;

export async function observeAccountAnomaly(
  store: AccountStore,
  signal: SecuritySignal,
  config: AnomalyDetectorConfig = {},
): Promise<AnomalyAssessment> {
  const cutoff = signal.timestampMs - DEFAULT_SIGNAL_RETENTION_MS;
  const rows = store.db.all<SignalRow>(
    `SELECT actor_id, event_type, outcome, ip, user_agent, token_id, timestamp_ms
     FROM anomaly_signals
     WHERE timestamp_ms >= ?
     ORDER BY timestamp_ms ASC
     LIMIT ?`,
    cutoff,
    MAX_HISTORY_ROWS,
  );

  const history: SecuritySignal[] = rows.map((r) => ({
    actorId: r.actor_id,
    eventType: r.event_type,
    outcome: r.outcome,
    ip: r.ip,
    userAgent: r.user_agent,
    tokenId: r.token_id,
    timestampMs: r.timestamp_ms,
  }));

  const assessment = evaluateAnomalies(history, signal, config);

  store.db.exec(
    `INSERT INTO anomaly_signals (
      id, actor_id, event_type, outcome, ip, user_agent, token_id, timestamp_ms
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    crypto.randomUUID(),
    signal.actorId,
    signal.eventType,
    signal.outcome,
    signal.ip ?? null,
    signal.userAgent ?? null,
    signal.tokenId ?? null,
    signal.timestampMs,
  );

  if (assessment.anomalous) {
    await recordAudit(
      store,
      'security.anomaly_detected',
      signal.actorId,
      redactObject({
        eventType: signal.eventType,
        outcome: signal.outcome,
        score: assessment.score,
        severity: assessment.severity,
        findings: assessment.findings,
        ip: signal.ip ?? null,
      }),
      signal.ip ?? null,
    );
  }

  return assessment;
}

export function purgeStaleAnomalySignals(
  store: AccountStore,
  nowMs = Date.now(),
  retentionMs = DEFAULT_SIGNAL_RETENTION_MS,
): number {
  const cutoff = nowMs - retentionMs;
  const count =
    store.db.one<{ count: number }>(
      'SELECT COUNT(*) AS count FROM anomaly_signals WHERE timestamp_ms < ?',
      cutoff,
    )?.count ?? 0;
  if (count > 0) {
    store.db.exec('DELETE FROM anomaly_signals WHERE timestamp_ms < ?', cutoff);
  }
  return count;
}

export async function handleObserveAnomaly(store: AccountStore, body: unknown): Promise<Response> {
  const input = (body ?? {}) as Partial<SecuritySignal> & { config?: AnomalyDetectorConfig };
  if (!input.actorId || !input.eventType || (input.outcome !== 'success' && input.outcome !== 'failure')) {
    return internalError(400, 'invalid_signal', 'actorId, eventType, and outcome are required');
  }
  const assessment = await observeAccountAnomaly(
    store,
    {
      actorId: input.actorId,
      eventType: input.eventType,
      outcome: input.outcome,
      ip: input.ip ?? null,
      userAgent: input.userAgent ?? null,
      tokenId: input.tokenId ?? null,
      timestampMs: typeof input.timestampMs === 'number' ? input.timestampMs : Date.now(),
    },
    input.config,
  );
  return internalJson(assessment);
}
