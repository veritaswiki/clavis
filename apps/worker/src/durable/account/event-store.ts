import {
  ConcurrencyConflictError,
  replayFromSnapshot,
  type DomainEvent,
  type EventProjection,
  type EventSnapshot,
  type EventStorePort,
  type EventUpcasterRegistry,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import type { AccountStore } from './types';

/**
 * Append-only versioned domain event store & snapshot persistence in AccountDO
 * SQLite (#9 Event Sourcing, #15 Schema Versioning).
 */

interface DomainEventRow {
  seq: number;
  id: string;
  aggregate_id: string;
  aggregate_type: string;
  aggregate_seq: number;
  event_type: string;
  schema_version: number;
  payload_json: string;
  metadata_json: string | null;
  timestamp: string;
}

interface SnapshotRow {
  aggregate_id: string;
  projection_name: string;
  schema_version: number;
  last_seq: number;
  state_json: string;
  created_at: string;
}

function rowToDomainEvent(row: DomainEventRow): DomainEvent {
  return {
    id: row.id,
    aggregateId: row.aggregate_id,
    aggregateType: row.aggregate_type,
    type: row.event_type,
    schemaVersion: row.schema_version,
    seq: row.aggregate_seq,
    timestamp: row.timestamp,
    payload: JSON.parse(row.payload_json),
    ...(row.metadata_json ? { metadata: JSON.parse(row.metadata_json) } : {}),
  };
}

export class SqliteEventStore implements EventStorePort {
  constructor(
    private readonly db: DoSql,
    private readonly storage: Pick<DurableObjectStorage, 'transactionSync'>,
  ) {}

  async append(
    aggregateId: string,
    events: readonly Omit<DomainEvent, 'seq'>[],
    expectedVersion?: number,
  ): Promise<readonly DomainEvent[]> {
    return this.db.transactionBatch(this.storage, (tx) => {
      const head = tx.one<{ max_seq: number | null }>(
        'SELECT MAX(aggregate_seq) AS max_seq FROM domain_events WHERE aggregate_id = ?',
        aggregateId,
      );
      const currentVersion = head?.max_seq ?? 0;
      if (expectedVersion !== undefined && expectedVersion !== currentVersion) {
        throw new ConcurrencyConflictError(aggregateId, expectedVersion, currentVersion);
      }

      const appended: DomainEvent[] = [];
      let nextSeq = currentVersion;
      for (const ev of events) {
        nextSeq += 1;
        const id = ev.id || crypto.randomUUID();
        const timestamp = ev.timestamp || nowIso();
        tx.exec(
          `INSERT INTO domain_events (
            id, aggregate_id, aggregate_type, aggregate_seq, event_type,
            schema_version, payload_json, metadata_json, timestamp
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          id,
          aggregateId,
          ev.aggregateType,
          nextSeq,
          ev.type,
          ev.schemaVersion,
          JSON.stringify(ev.payload ?? null),
          ev.metadata ? JSON.stringify(ev.metadata) : null,
          timestamp,
        );
        appended.push({
          ...ev,
          id,
          aggregateId,
          seq: nextSeq,
          timestamp,
        });
      }
      return appended;
    });
  }

  async readStream(aggregateId: string, afterSeq = 0): Promise<readonly DomainEvent[]> {
    const rows = this.db.all<DomainEventRow>(
      `SELECT * FROM domain_events
       WHERE aggregate_id = ? AND aggregate_seq > ?
       ORDER BY aggregate_seq ASC`,
      aggregateId,
      afterSeq,
    );
    return rows.map(rowToDomainEvent);
  }

  async saveSnapshot<TState>(snapshot: EventSnapshot<TState>): Promise<void> {
    this.db.exec(
      `INSERT INTO event_snapshots (
        aggregate_id, projection_name, schema_version, last_seq, state_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(aggregate_id, projection_name) DO UPDATE SET
        schema_version = excluded.schema_version,
        last_seq = excluded.last_seq,
        state_json = excluded.state_json,
        created_at = excluded.created_at`,
      snapshot.aggregateId,
      snapshot.projectionName,
      snapshot.schemaVersion,
      snapshot.lastSeq,
      JSON.stringify(snapshot.state),
      snapshot.createdAt || nowIso(),
    );
  }

  async loadSnapshot<TState>(
    aggregateId: string,
    projectionName: string,
  ): Promise<EventSnapshot<TState> | null> {
    const row = this.db.one<SnapshotRow>(
      'SELECT * FROM event_snapshots WHERE aggregate_id = ? AND projection_name = ?',
      aggregateId,
      projectionName,
    );
    if (!row) return null;
    return {
      aggregateId: row.aggregate_id,
      projectionName: row.projection_name,
      schemaVersion: row.schema_version,
      lastSeq: row.last_seq,
      state: JSON.parse(row.state_json) as TState,
      createdAt: row.created_at,
    };
  }

  async replay<TState>(
    aggregateId: string,
    projection: EventProjection<TState>,
    upcasters?: EventUpcasterRegistry,
  ): Promise<{ state: TState; lastSeq: number; appliedCount: number; usedSnapshot: boolean }> {
    const snapshot = await this.loadSnapshot<TState>(aggregateId, projection.name);
    const afterSeq =
      snapshot && snapshot.schemaVersion === projection.schemaVersion ? snapshot.lastSeq : 0;
    const events = await this.readStream(aggregateId, afterSeq);
    return replayFromSnapshot(snapshot, events, projection, upcasters);
  }
}

export function createAccountEventStore(store: AccountStore): SqliteEventStore {
  return new SqliteEventStore(store.db, store.storage);
}

export async function handleAppendEvents(store: AccountStore, body: unknown): Promise<Response> {
  const input = (body ?? {}) as {
    aggregateId?: string;
    events?: Omit<DomainEvent, 'seq'>[];
    expectedVersion?: number;
  };
  if (!input.aggregateId || !Array.isArray(input.events)) {
    return internalError(400, 'invalid_event_batch', 'aggregateId and events array are required');
  }
  const eventStore = createAccountEventStore(store);
  try {
    const appended = await eventStore.append(
      input.aggregateId,
      input.events,
      input.expectedVersion,
    );
    return internalJson({ events: appended }, 201);
  } catch (err) {
    if (err instanceof ConcurrencyConflictError) {
      return internalError(409, 'concurrency_conflict', err.message, {
        aggregateId: err.aggregateId,
        expectedSeq: err.expectedSeq,
        actualSeq: err.actualSeq,
      });
    }
    throw err;
  }
}

export async function handleReadStream(store: AccountStore, url: URL): Promise<Response> {
  const aggregateId = url.searchParams.get('aggregateId');
  if (!aggregateId) {
    return internalError(400, 'missing_aggregate_id', 'aggregateId query param is required');
  }
  const afterSeq = Number(url.searchParams.get('afterSeq') ?? '0') || 0;
  const events = await createAccountEventStore(store).readStream(aggregateId, afterSeq);
  return internalJson({ events });
}

export async function handleSaveSnapshot(store: AccountStore, body: unknown): Promise<Response> {
  const snapshot = body as EventSnapshot<unknown>;
  if (!snapshot?.aggregateId || !snapshot?.projectionName) {
    return internalError(400, 'invalid_snapshot', 'aggregateId and projectionName are required');
  }
  await createAccountEventStore(store).saveSnapshot(snapshot);
  return internalJson({ ok: true });
}
