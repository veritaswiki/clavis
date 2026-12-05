/**
 * Event sourcing and schema versioning primitives for Clavis:
 * - Versioned `DomainEvent` envelope
 * - `EventUpcasterRegistry` for lossless forward schema migration
 * - Pure `EventProjection` replay & snapshot restoration
 * - `InMemoryEventStore` with optimistic concurrency (`expectedSeq`)
 */

export interface DomainEvent<TType extends string = string, TPayload = unknown> {
  readonly id: string;
  readonly aggregateId: string;
  readonly aggregateType: string;
  readonly type: TType;
  readonly schemaVersion: number;
  readonly seq: number;
  readonly timestamp: string;
  readonly payload: TPayload;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export type UpcasterFn = (event: DomainEvent) => DomainEvent;

interface UpcasterEntry {
  readonly fromVersion: number;
  readonly toVersion: number;
  readonly upcast: UpcasterFn;
}

/**
 * Registry of deterministic version-to-version event upcasters.
 * Chains `v1 -> v2 -> v3 ...` automatically with cycle protection.
 */
export class EventUpcasterRegistry {
  private readonly upcasters = new Map<string, Map<number, UpcasterEntry>>();

  register(
    eventType: string,
    fromVersion: number,
    toVersion: number,
    upcast: UpcasterFn,
  ): this {
    if (!Number.isInteger(fromVersion) || fromVersion < 1) {
      throw new Error(`Invalid fromVersion: ${fromVersion}`);
    }
    if (!Number.isInteger(toVersion) || toVersion <= fromVersion) {
      throw new Error(`toVersion (${toVersion}) must be strictly greater than fromVersion (${fromVersion})`);
    }
    let byVersion = this.upcasters.get(eventType);
    if (!byVersion) {
      byVersion = new Map();
      this.upcasters.set(eventType, byVersion);
    }
    byVersion.set(fromVersion, { fromVersion, toVersion, upcast });
    return this;
  }

  /** Upcast a single event through all registered forward steps until latest. */
  upcast<T extends DomainEvent>(event: T): DomainEvent {
    const byVersion = this.upcasters.get(event.type);
    if (!byVersion) return event;

    let current: DomainEvent = event;
    const visited = new Set<number>([current.schemaVersion]);

    while (true) {
      const entry = byVersion.get(current.schemaVersion);
      if (!entry) break;
      const next = entry.upcast(current);
      if (next.schemaVersion !== entry.toVersion) {
        throw new Error(
          `Upcaster for ${event.type} v${entry.fromVersion}->v${entry.toVersion} returned schemaVersion ${next.schemaVersion}`,
        );
      }
      if (visited.has(next.schemaVersion)) {
        throw new Error(`Upcaster cycle detected for ${event.type} at v${next.schemaVersion}`);
      }
      visited.add(next.schemaVersion);
      current = next;
    }

    return current;
  }

  upcastAll(events: readonly DomainEvent[]): DomainEvent[] {
    return events.map((e) => this.upcast(e));
  }
}

export interface EventProjection<TState> {
  readonly name: string;
  readonly schemaVersion: number;
  readonly initialState: () => TState;
  readonly apply: (state: TState, event: DomainEvent) => TState;
}

export interface EventSnapshot<TState> {
  readonly aggregateId: string;
  readonly projectionName: string;
  readonly schemaVersion: number;
  readonly lastSeq: number;
  readonly state: TState;
  readonly createdAt: string;
}

export function createSnapshot<TState>(
  aggregateId: string,
  projection: Pick<EventProjection<TState>, 'name' | 'schemaVersion'>,
  state: TState,
  lastSeq: number,
  createdAt = new Date().toISOString(),
): EventSnapshot<TState> {
  return {
    aggregateId,
    projectionName: projection.name,
    schemaVersion: projection.schemaVersion,
    lastSeq,
    state,
    createdAt,
  };
}

/** Fold an ordered sequence of domain events into a projection state. */
export function projectEvents<TState>(
  events: readonly DomainEvent[],
  projection: EventProjection<TState>,
  upcasters?: EventUpcasterRegistry,
): { state: TState; lastSeq: number; appliedCount: number } {
  let state = projection.initialState();
  let lastSeq = 0;
  let appliedCount = 0;

  for (const raw of events) {
    const event = upcasters ? upcasters.upcast(raw) : raw;
    state = projection.apply(state, event);
    lastSeq = Math.max(lastSeq, event.seq);
    appliedCount += 1;
  }

  return { state, lastSeq, appliedCount };
}

/**
 * Restore state from an optional snapshot and replay only events with
 * `event.seq > snapshot.lastSeq`. If the snapshot's `schemaVersion` does not
 * match the projection's current `schemaVersion`, replays from `initialState`.
 */
export function replayFromSnapshot<TState>(
  snapshot: EventSnapshot<TState> | null | undefined,
  events: readonly DomainEvent[],
  projection: EventProjection<TState>,
  upcasters?: EventUpcasterRegistry,
): { state: TState; lastSeq: number; appliedCount: number; usedSnapshot: boolean } {
  const usableSnapshot =
    snapshot &&
    snapshot.projectionName === projection.name &&
    snapshot.schemaVersion === projection.schemaVersion
      ? snapshot
      : null;

  let state = usableSnapshot ? usableSnapshot.state : projection.initialState();
  let lastSeq = usableSnapshot ? usableSnapshot.lastSeq : 0;
  let appliedCount = 0;

  for (const raw of events) {
    if (raw.seq <= lastSeq) continue;
    const event = upcasters ? upcasters.upcast(raw) : raw;
    state = projection.apply(state, event);
    lastSeq = event.seq;
    appliedCount += 1;
  }

  return { state, lastSeq, appliedCount, usedSnapshot: usableSnapshot !== null };
}

export class ConcurrencyConflictError extends Error {
  readonly aggregateId: string;
  readonly expectedSeq: number;
  readonly actualSeq: number;

  constructor(aggregateId: string, expectedSeq: number, actualSeq: number) {
    super(
      `Event stream conflict for "${aggregateId}": expected seq ${expectedSeq}, actual ${actualSeq}`,
    );
    this.name = 'ConcurrencyConflictError';
    this.aggregateId = aggregateId;
    this.expectedSeq = expectedSeq;
    this.actualSeq = actualSeq;
  }
}

export interface EventStorePort {
  append(
    aggregateId: string,
    events: readonly Omit<DomainEvent, 'seq'>[],
    expectedSeq?: number,
  ): Promise<readonly DomainEvent[]>;
  readStream(aggregateId: string, afterSeq?: number): Promise<readonly DomainEvent[]>;
  saveSnapshot<TState>(snapshot: EventSnapshot<TState>): Promise<void>;
  loadSnapshot<TState>(
    aggregateId: string,
    projectionName: string,
  ): Promise<EventSnapshot<TState> | null>;
}

/** Pure in-memory EventStore implementation for tests and local-first projections. */
export class InMemoryEventStore implements EventStorePort {
  private readonly streams = new Map<string, DomainEvent[]>();
  private readonly snapshots = new Map<string, EventSnapshot<unknown>>();

  async append(
    aggregateId: string,
    events: readonly Omit<DomainEvent, 'seq'>[],
    expectedSeq?: number,
  ): Promise<readonly DomainEvent[]> {
    const stream = this.streams.get(aggregateId) ?? [];
    const currentSeq = stream.length > 0 ? stream[stream.length - 1]!.seq : 0;
    if (expectedSeq !== undefined && expectedSeq !== currentSeq) {
      throw new ConcurrencyConflictError(aggregateId, expectedSeq, currentSeq);
    }

    const appended: DomainEvent[] = [];
    let nextSeq = currentSeq;
    for (const ev of events) {
      nextSeq += 1;
      const stored: DomainEvent = { ...ev, aggregateId, seq: nextSeq };
      stream.push(stored);
      appended.push(stored);
    }
    this.streams.set(aggregateId, stream);
    return appended;
  }

  async readStream(aggregateId: string, afterSeq = 0): Promise<readonly DomainEvent[]> {
    const stream = this.streams.get(aggregateId) ?? [];
    return stream.filter((e) => e.seq > afterSeq);
  }

  async saveSnapshot<TState>(snapshot: EventSnapshot<TState>): Promise<void> {
    this.snapshots.set(`${snapshot.aggregateId}:${snapshot.projectionName}`, snapshot);
  }

  async loadSnapshot<TState>(
    aggregateId: string,
    projectionName: string,
  ): Promise<EventSnapshot<TState> | null> {
    return (
      (this.snapshots.get(`${aggregateId}:${projectionName}`) as EventSnapshot<TState> | undefined) ??
      null
    );
  }
}
