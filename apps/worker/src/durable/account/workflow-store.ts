import { WorkflowMachine, type WorkflowState } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { futureIso, nowIso } from '../../lib/ids';
import type { AccountStore } from './types';

/**
 * Durable SQLite workflow orchestration & Saga checkpoint store (#11, #20, #28)
 * with AccountDO alarm-driven recovery and terminal-run retention cleanup.
 */

export interface WorkflowRunRecord<Ctx = unknown> {
  readonly id: string;
  readonly workflowType: string;
  readonly status: WorkflowState<Ctx>['status'];
  readonly state: WorkflowState<Ctx>;
  readonly nextRetryAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface WorkflowRunRow {
  id: string;
  workflow_type: string;
  status: WorkflowState<unknown>['status'];
  state_json: string;
  next_retry_at: string | null;
  created_at: string;
  updated_at: string;
}

const DEFAULT_RECOVERY_ALARM_MS = 60_000;
const TERMINAL_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

function rowToRecord<Ctx>(row: WorkflowRunRow): WorkflowRunRecord<Ctx> {
  return {
    id: row.id,
    workflowType: row.workflow_type,
    status: row.status,
    state: JSON.parse(row.state_json) as WorkflowState<Ctx>,
    nextRetryAt: row.next_retry_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class SqliteWorkflowStore {
  constructor(
    private readonly db: DoSql,
    private readonly storage?: Pick<DurableObjectStorage, 'getAlarm' | 'setAlarm'>,
  ) {}

  save<Ctx>(
    workflowType: string,
    state: WorkflowState<Ctx>,
    nextRetryAt: string | null = null,
  ): WorkflowRunRecord<Ctx> {
    const now = nowIso();
    this.db.exec(
      `INSERT INTO workflow_runs (
        id, workflow_type, status, state_json, next_retry_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        status = excluded.status,
        state_json = excluded.state_json,
        next_retry_at = excluded.next_retry_at,
        updated_at = excluded.updated_at`,
      state.id,
      workflowType,
      state.status,
      JSON.stringify(state),
      nextRetryAt,
      state.startedAt || now,
      state.updatedAt || now,
    );
    return this.get<Ctx>(state.id)!;
  }

  get<Ctx = unknown>(id: string): WorkflowRunRecord<Ctx> | null {
    const row = this.db.one<WorkflowRunRow>('SELECT * FROM workflow_runs WHERE id = ?', id);
    return row ? rowToRecord<Ctx>(row) : null;
  }

  list(limit = 50): WorkflowRunRecord[] {
    const rows = this.db.all<WorkflowRunRow>(
      'SELECT * FROM workflow_runs ORDER BY updated_at DESC LIMIT ?',
      Math.max(1, Math.min(200, limit)),
    );
    return rows.map((r) => rowToRecord(r));
  }

  /** Return non-terminal runs whose retry/recovery deadline has arrived. */
  listRecoverable(now = nowIso()): WorkflowRunRecord[] {
    const rows = this.db.all<WorkflowRunRow>(
      `SELECT * FROM workflow_runs
       WHERE status IN ('pending', 'running', 'paused', 'compensating')
         AND (next_retry_at IS NULL OR next_retry_at <= ?)
       ORDER BY updated_at ASC`,
      now,
    );
    return rows.map((r) => rowToRecord(r));
  }

  /**
   * Alarm maintenance pass:
   * 1. Marks stalled `running` workflows older than `staleAfterMs` as `paused`
   *    with a fresh `next_retry_at` so callers/resumers can safely pick them up.
   * 2. Purges terminal (`completed`, `compensated`, `failed`) runs older than retention.
   */
  runMaintenance(options: { staleAfterMs?: number; nowMs?: number } = {}): {
    pausedStalled: number;
    purgedTerminal: number;
  } {
    const nowMs = options.nowMs ?? Date.now();
    const staleAfterMs = options.staleAfterMs ?? 5 * 60 * 1000;
    const staleCutoff = new Date(nowMs - staleAfterMs).toISOString();
    const retentionCutoff = new Date(nowMs - TERMINAL_RETENTION_MS).toISOString();
    const now = new Date(nowMs).toISOString();
    const nextRetry = futureIso(60);

    const stalled = this.db.all<WorkflowRunRow>(
      `SELECT * FROM workflow_runs WHERE status = 'running' AND updated_at <= ?`,
      staleCutoff,
    );
    let pausedStalled = 0;
    for (const row of stalled) {
      const outcome = WorkflowMachine.transition(row.status, 'pause', undefined);
      if (!outcome.ok) continue;
      const state = JSON.parse(row.state_json) as WorkflowState<unknown>;
      const updatedState: WorkflowState<unknown> = {
        ...state,
        status: outcome.to,
        updatedAt: now,
      };
      this.db.exec(
        'UPDATE workflow_runs SET status = ?, state_json = ?, next_retry_at = ?, updated_at = ? WHERE id = ?',
        outcome.to,
        JSON.stringify(updatedState),
        nextRetry,
        now,
        row.id,
      );
      pausedStalled += 1;
    }

    const terminalCount =
      this.db.one<{ count: number }>(
        `SELECT COUNT(*) AS count FROM workflow_runs
         WHERE status IN ('completed', 'compensated', 'failed') AND updated_at <= ?`,
        retentionCutoff,
      )?.count ?? 0;

    if (terminalCount > 0) {
      this.db.exec(
        `DELETE FROM workflow_runs
         WHERE status IN ('completed', 'compensated', 'failed') AND updated_at <= ?`,
        retentionCutoff,
      );
    }

    return { pausedStalled, purgedTerminal: terminalCount };
  }

  async ensureRecoveryAlarm(delayMs = DEFAULT_RECOVERY_ALARM_MS): Promise<void> {
    if (!this.storage) return;
    const current = await this.storage.getAlarm();
    if (current === null) {
      await this.storage.setAlarm(Date.now() + Math.max(1_000, delayMs));
    }
  }
}

export function createAccountWorkflowStore(store: AccountStore): SqliteWorkflowStore {
  return new SqliteWorkflowStore(store.db, store.storage);
}

export async function handleSaveWorkflow(store: AccountStore, body: unknown): Promise<Response> {
  const input = (body ?? {}) as {
    workflowType?: string;
    state?: WorkflowState<unknown>;
    nextRetryAt?: string | null;
  };
  if (!input.workflowType || !input.state?.id) {
    return internalError(400, 'invalid_workflow', 'workflowType and state.id are required');
  }
  const wfStore = createAccountWorkflowStore(store);
  const record = wfStore.save(input.workflowType, input.state, input.nextRetryAt ?? null);
  if (!WorkflowMachine.isTerminal(record.status)) {
    await wfStore.ensureRecoveryAlarm();
  }
  return internalJson(record);
}

export function handleListWorkflows(store: AccountStore, url: URL): Response {
  const limit = Number(url.searchParams.get('limit') ?? '50') || 50;
  return internalJson({ items: createAccountWorkflowStore(store).list(limit) });
}
