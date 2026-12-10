export type TrafficPlane = 'control' | 'data';

export type PriorityLane = 'critical' | 'high' | 'normal' | 'low';

export const PRIORITY_WEIGHTS: Readonly<Record<PriorityLane, number>> = Object.freeze({
  critical: 4,
  high: 3,
  normal: 2,
  low: 1,
});

export class BackpressureError extends Error {
  readonly code = 'BACKPRESSURE_SHED' as const;
  readonly retryAfterMs: number;
  readonly plane: TrafficPlane;
  readonly lane: PriorityLane;
  readonly queueDepth: number;
  readonly capacity: number;

  constructor(params: {
    message: string;
    retryAfterMs: number;
    plane: TrafficPlane;
    lane: PriorityLane;
    queueDepth: number;
    capacity: number;
  }) {
    super(params.message);
    this.name = 'BackpressureError';
    this.retryAfterMs = params.retryAfterMs;
    this.plane = params.plane;
    this.lane = params.lane;
    this.queueDepth = params.queueDepth;
    this.capacity = params.capacity;
  }
}

export function effectivePriority(
  lane: PriorityLane,
  enqueuedAtMs: number,
  nowMs: number,
  agingMsPerLevel = 500,
): number {
  const base = PRIORITY_WEIGHTS[lane];
  if (lane === 'critical' || !Number.isFinite(agingMsPerLevel) || agingMsPerLevel <= 0) return base;
  const waited = Math.max(0, nowMs - enqueuedAtMs);
  return Math.min(PRIORITY_WEIGHTS.critical - 0.01, base + waited / agingMsPerLevel);
}

export type QueuePressureState = 'normal' | 'backpressure' | 'full';

export interface BoundedQueueOptions<T = unknown> {
  readonly capacity: number;
  readonly highWatermark?: number;
  readonly lowWatermark?: number;
  readonly agingMsPerLevel?: number;
  readonly baseRetryAfterMs?: number;
  readonly nowMs?: () => number;
  readonly onEvict?: (evicted: T, meta: { plane: TrafficPlane; lane: PriorityLane }) => void;
}

interface QueueEntry<T> {
  readonly item: T;
  readonly plane: TrafficPlane;
  readonly lane: PriorityLane;
  readonly enqueuedAtMs: number;
  readonly seq: number;
}

const finiteOr = (value: number | undefined, fallback: number): number =>
  value !== undefined && Number.isFinite(value) ? value : fallback;

export class BoundedQueue<T> {
  readonly capacity: number;
  readonly highWatermark: number;
  readonly lowWatermark: number;
  private readonly agingMsPerLevel: number;
  private readonly baseRetryAfterMs: number;
  private readonly nowMs: () => number;
  private readonly onEvict?: (evicted: T, meta: { plane: TrafficPlane; lane: PriorityLane }) => void;
  private readonly items: QueueEntry<T>[] = [];
  private seq = 0;
  private pressured = false;
  private shedCount = 0;

  constructor(options: BoundedQueueOptions<T>) {
    if (!Number.isInteger(options.capacity) || options.capacity < 1) {
      throw new Error('BoundedQueue capacity must be a positive integer');
    }
    this.capacity = options.capacity;
    this.highWatermark = Math.min(
      options.capacity,
      Math.max(1, finiteOr(options.highWatermark, Math.ceil(options.capacity * 0.8))),
    );
    this.lowWatermark = Math.min(
      this.highWatermark,
      Math.max(0, finiteOr(options.lowWatermark, Math.floor(options.capacity * 0.5))),
    );
    this.agingMsPerLevel = finiteOr(options.agingMsPerLevel, 500);
    this.baseRetryAfterMs = Math.max(0, finiteOr(options.baseRetryAfterMs, 250));
    this.nowMs = options.nowMs ?? Date.now;
    this.onEvict = options.onEvict;
  }

  get size(): number { return this.items.length; }
  get totalShed(): number { return this.shedCount; }
  get state(): QueuePressureState {
    if (this.items.length >= this.capacity) return 'full';
    return this.pressured ? 'backpressure' : 'normal';
  }

  private updatePressure(): void {
    if (this.items.length >= this.highWatermark) this.pressured = true;
    else if (this.items.length <= this.lowWatermark) this.pressured = false;
  }

  private shed(message: string, retryAfterMs: number, plane: TrafficPlane, lane: PriorityLane): never {
    this.shedCount += 1;
    throw new BackpressureError({
      message,
      retryAfterMs,
      plane,
      lane,
      queueDepth: this.items.length,
      capacity: this.capacity,
    });
  }

  enqueue(item: T, plane: TrafficPlane = 'data', lane: PriorityLane = 'normal'): void {
    if (this.pressured && plane === 'data' && lane === 'low') {
      this.shed('Queue in backpressure: shedding low-priority data traffic', this.baseRetryAfterMs * 2, plane, lane);
    }

    let evictedVictim: QueueEntry<T> | undefined;

    if (this.items.length >= this.capacity) {
      if (plane === 'control' || lane === 'critical') {
        const victimIdx = this.findLowestDataVictimIndex();
        if (victimIdx !== -1) {
          [evictedVictim] = this.items.splice(victimIdx, 1);
          this.shedCount += 1;
        } else {
          this.shed('Queue at capacity for control/critical traffic', this.baseRetryAfterMs, plane, lane);
        }
      } else {
        this.shed(
          `Queue full (${this.items.length}/${this.capacity})`,
          this.baseRetryAfterMs * (lane === 'normal' ? 2 : 1),
          plane,
          lane,
        );
      }
    }

    this.seq += 1;
    this.items.push({ item, plane, lane, enqueuedAtMs: this.nowMs(), seq: this.seq });
    this.updatePressure();

    if (evictedVictim) {
      this.onEvict?.(evictedVictim.item, { plane: evictedVictim.plane, lane: evictedVictim.lane });
    }
  }

  dequeueWhere(predicate: (meta: { plane: TrafficPlane; lane: PriorityLane }) => boolean): T | undefined {
    if (this.items.length === 0) return undefined;
    const now = this.nowMs();
    let bestIdx = -1;
    let bestScore = -Infinity;

    for (let i = 0; i < this.items.length; i += 1) {
      const entry = this.items[i]!;
      if (!predicate({ plane: entry.plane, lane: entry.lane })) continue;
      const score =
        effectivePriority(entry.lane, entry.enqueuedAtMs, now, this.agingMsPerLevel) +
        (entry.plane === 'control' ? 0.5 : 0);
      if (bestIdx === -1 || score > bestScore || (score === bestScore && entry.seq < this.items[bestIdx]!.seq)) {
        bestScore = score;
        bestIdx = i;
      }
    }

    if (bestIdx === -1) return undefined;
    const [chosen] = this.items.splice(bestIdx, 1);
    this.updatePressure();
    return chosen?.item;
  }

  dequeue(): T | undefined { return this.dequeueWhere(() => true); }

  private findLowestDataVictimIndex(): number {
    let victimIdx = -1;
    let lowestWeight = Infinity;
    for (let i = 0; i < this.items.length; i += 1) {
      const entry = this.items[i]!;
      if (entry.plane !== 'data') continue;
      const w = PRIORITY_WEIGHTS[entry.lane];
      if (w < lowestWeight) {
        lowestWeight = w;
        victimIdx = i;
      }
    }
    return victimIdx;
  }
}
