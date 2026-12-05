/**
 * Resilience primitives for Clavis:
 * - Control Plane vs Data Plane classification (`TrafficPlane`)
 * - Priority lanes with anti-starvation aging (`PriorityLane`)
 * - Bounded queue with high/low watermarks & backpressure shedding (`BoundedQueue`)
 * - I/O vs CPU concurrency admission controller (`AdmissionController`)
 * - AIMD latency- and error-rate-driven adaptive rate limiter (`AdaptiveRateLimiter`)
 */

export type TrafficPlane = 'control' | 'data';

export type PriorityLane = 'critical' | 'high' | 'normal' | 'low';

export type WorkloadKind = 'cpu' | 'io';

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

/**
 * Compute effective priority score including anti-starvation aging.
 * Each `agingMsPerLevel` elapsed promotes a waiting task by +1 priority level,
 * capped below `critical` unless the task itself is `critical`.
 */
export function effectivePriority(
  lane: PriorityLane,
  enqueuedAtMs: number,
  nowMs: number,
  agingMsPerLevel = 500,
): number {
  const base = PRIORITY_WEIGHTS[lane];
  if (lane === 'critical' || agingMsPerLevel <= 0) return base;
  const waited = Math.max(0, nowMs - enqueuedAtMs);
  const boost = waited / agingMsPerLevel;
  return Math.min(PRIORITY_WEIGHTS.critical - 0.01, base + boost);
}

// ------------------------------------------------------------ BoundedQueue with Watermarks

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

/**
 * Priority-ordered bounded queue with hysteresis high/low watermarks,
 * anti-starvation aging, and backpressure shedding.
 */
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
      Math.max(1, options.highWatermark ?? Math.ceil(options.capacity * 0.8)),
    );
    this.lowWatermark = Math.min(
      this.highWatermark,
      Math.max(0, options.lowWatermark ?? Math.floor(options.capacity * 0.5)),
    );
    this.agingMsPerLevel = options.agingMsPerLevel ?? 500;
    this.baseRetryAfterMs = options.baseRetryAfterMs ?? 250;
    this.nowMs = options.nowMs ?? Date.now;
    this.onEvict = options.onEvict;
  }

  get size(): number {
    return this.items.length;
  }

  get totalShed(): number {
    return this.shedCount;
  }

  get state(): QueuePressureState {
    if (this.items.length >= this.capacity) return 'full';
    if (this.pressured) return 'backpressure';
    return 'normal';
  }

  private updatePressure(): void {
    if (this.items.length >= this.highWatermark) {
      this.pressured = true;
    } else if (this.items.length <= this.lowWatermark) {
      this.pressured = false;
    }
  }

  enqueue(
    item: T,
    plane: TrafficPlane = 'data',
    lane: PriorityLane = 'normal',
  ): void {
    // Under backpressure, proactively shed low-priority data-plane traffic
    if (this.pressured && plane === 'data' && lane === 'low') {
      this.shedCount += 1;
      throw new BackpressureError({
        message: 'Queue in backpressure: shedding low-priority data traffic',
        retryAfterMs: this.baseRetryAfterMs * 2,
        plane,
        lane,
        queueDepth: this.items.length,
        capacity: this.capacity,
      });
    }

    let evictedVictim: QueueEntry<T> | undefined;

    if (this.items.length >= this.capacity) {
      // Allow control/critical traffic to preempt the lowest-priority data item
      if (plane === 'control' || lane === 'critical') {
        const victimIdx = this.findLowestDataVictimIndex();
        if (victimIdx !== -1) {
          const [victim] = this.items.splice(victimIdx, 1);
          evictedVictim = victim;
          this.shedCount += 1;
        } else {
          this.shedCount += 1;
          throw new BackpressureError({
            message: 'Queue at capacity for control/critical traffic',
            retryAfterMs: this.baseRetryAfterMs,
            plane,
            lane,
            queueDepth: this.items.length,
            capacity: this.capacity,
          });
        }
      } else {
        this.shedCount += 1;
        throw new BackpressureError({
          message: `Queue full (${this.items.length}/${this.capacity})`,
          retryAfterMs: this.baseRetryAfterMs * (lane === 'normal' ? 2 : 1),
          plane,
          lane,
          queueDepth: this.items.length,
          capacity: this.capacity,
        });
      }
    }

    this.seq += 1;
    this.items.push({
      item,
      plane,
      lane,
      enqueuedAtMs: this.nowMs(),
      seq: this.seq,
    });
    this.updatePressure();

    if (evictedVictim) {
      this.onEvict?.(evictedVictim.item, {
        plane: evictedVictim.plane,
        lane: evictedVictim.lane,
      });
    }
  }

  dequeueWhere(
    predicate: (meta: { plane: TrafficPlane; lane: PriorityLane }) => boolean,
  ): T | undefined {
    if (this.items.length === 0) return undefined;
    const now = this.nowMs();
    let bestIdx = -1;
    let bestScore = -Infinity;

    for (let i = 0; i < this.items.length; i += 1) {
      const entry = this.items[i]!;
      if (!predicate({ plane: entry.plane, lane: entry.lane })) continue;
      const planeBonus = entry.plane === 'control' ? 0.5 : 0;
      const score =
        effectivePriority(entry.lane, entry.enqueuedAtMs, now, this.agingMsPerLevel) + planeBonus;
      if (
        bestIdx === -1 ||
        score > bestScore ||
        (score === bestScore && entry.seq < this.items[bestIdx]!.seq)
      ) {
        bestScore = score;
        bestIdx = i;
      }
    }

    if (bestIdx === -1) return undefined;
    const [chosen] = this.items.splice(bestIdx, 1);
    this.updatePressure();
    return chosen?.item;
  }

  dequeue(): T | undefined {
    return this.dequeueWhere(() => true);
  }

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

// -------------------------------------------------- CPU vs I/O AdmissionController (#22,#23)

export interface BulkheadConfig {
  readonly maxConcurrent: number;
  readonly maxQueueDepth: number;
  /** Concurrency slots reserved exclusively for `control` plane traffic. */
  readonly controlReservedSlots?: number;
  readonly agingMsPerLevel?: number;
  readonly baseRetryAfterMs?: number;
}

export interface AdmissionControllerConfig {
  readonly cpu: BulkheadConfig;
  readonly io: BulkheadConfig;
  readonly nowMs?: () => number;
}

export interface BulkheadStats {
  readonly active: number;
  readonly maxConcurrent: number;
  readonly queued: number;
  readonly maxQueueDepth: number;
  readonly queueState: QueuePressureState;
  readonly totalAdmitted: number;
  readonly totalShed: number;
}

interface Waiter {
  readonly plane: TrafficPlane;
  readonly lane: PriorityLane;
  readonly resolve: () => void;
  readonly reject: (err: unknown) => void;
}

class BulkheadPool {
  private active = 0;
  private activeControl = 0;
  private totalAdmitted = 0;
  private readonly reservedControl: number;
  private readonly queue: BoundedQueue<Waiter>;
  readonly maxConcurrent: number;

  constructor(config: BulkheadConfig, nowMs: () => number) {
    this.maxConcurrent = Math.max(1, config.maxConcurrent);
    this.reservedControl = Math.min(
      this.maxConcurrent - 1,
      Math.max(0, config.controlReservedSlots ?? (this.maxConcurrent >= 2 ? 1 : 0)),
    );
    const baseRetryAfterMs = config.baseRetryAfterMs ?? 200;
    this.queue = new BoundedQueue<Waiter>({
      capacity: Math.max(1, config.maxQueueDepth),
      agingMsPerLevel: config.agingMsPerLevel ?? 400,
      baseRetryAfterMs,
      nowMs,
      onEvict: (evicted, meta) => {
        evicted.reject(
          new BackpressureError({
            message: `Preempted from queue by control/critical traffic (${this.queue.size}/${this.queue.capacity})`,
            retryAfterMs: baseRetryAfterMs * (meta.lane === 'low' || meta.lane === 'normal' ? 2 : 1),
            plane: meta.plane,
            lane: meta.lane,
            queueDepth: this.queue.size,
            capacity: this.queue.capacity,
          }),
        );
      },
    });
  }

  private canStartImmediately(plane: TrafficPlane): boolean {
    if (this.active >= this.maxConcurrent) return false;
    if (plane === 'control') return true;
    const dataCap = this.maxConcurrent - this.reservedControl;
    const activeData = this.active - this.activeControl;
    return activeData < dataCap;
  }

  private acquireSlot(plane: TrafficPlane): void {
    this.active += 1;
    if (plane === 'control') this.activeControl += 1;
    this.totalAdmitted += 1;
  }

  async run<T>(plane: TrafficPlane, lane: PriorityLane, fn: () => Promise<T> | T): Promise<T> {
    if (this.canStartImmediately(plane)) {
      this.acquireSlot(plane);
    } else {
      await new Promise<void>((resolve, reject) => {
        try {
          this.queue.enqueue({ plane, lane, resolve, reject }, plane, lane);
        } catch (err) {
          reject(err);
        }
      });
    }

    try {
      return await fn();
    } finally {
      this.active -= 1;
      if (plane === 'control') this.activeControl -= 1;
      this.drainNext();
    }
  }

  private drainNext(): void {
    while (true) {
      const next = this.queue.dequeueWhere(({ plane }) => this.canStartImmediately(plane));
      if (!next) return;
      this.acquireSlot(next.plane);
      next.resolve();
    }
  }

  stats(): BulkheadStats {
    return {
      active: this.active,
      maxConcurrent: this.maxConcurrent,
      queued: this.queue.size,
      maxQueueDepth: this.queue.capacity,
      queueState: this.queue.state,
      totalAdmitted: this.totalAdmitted,
      totalShed: this.queue.totalShed,
    };
  }
}

export class AdmissionController {
  private readonly pools: Record<WorkloadKind, BulkheadPool>;

  constructor(config: AdmissionControllerConfig) {
    const nowMs = config.nowMs ?? Date.now;
    this.pools = {
      cpu: new BulkheadPool(config.cpu, nowMs),
      io: new BulkheadPool(config.io, nowMs),
    };
  }

  admit<T>(
    kind: WorkloadKind,
    plane: TrafficPlane,
    lane: PriorityLane,
    fn: () => Promise<T> | T,
  ): Promise<T> {
    return this.pools[kind].run(plane, lane, fn);
  }

  stats(): Record<WorkloadKind, BulkheadStats> {
    return {
      cpu: this.pools.cpu.stats(),
      io: this.pools.io.stats(),
    };
  }
}

// -------------------------------------------------- AIMD Adaptive Rate Limiter (#25)

export interface AdaptiveRateLimiterConfig {
  readonly initialLimit: number;
  readonly minLimit: number;
  readonly maxLimit: number;
  /** Target latency ceiling in ms; above this triggers multiplicative decrease. */
  readonly targetLatencyMs: number;
  /** Additive increase step on healthy response (default `1`). */
  readonly additiveIncrease?: number;
  /** Multiplicative decrease factor 0..1 on overload/error (default `0.7`). */
  readonly multiplicativeDecrease?: number;
  /** Error rate threshold (0..1) in sliding window that triggers backoff (default `0.15`). */
  readonly errorRateThreshold?: number;
  /** Sliding window size in samples (default `20`). */
  readonly windowSize?: number;
}

export interface AdaptiveRateSnapshot {
  readonly limit: number;
  readonly inFlight: number;
  readonly avgLatencyMs: number;
  readonly errorRate: number;
}

/**
 * AIMD (Additive Increase / Multiplicative Decrease) adaptive concurrency &
 * rate limiter driven by observed latency and error rate.
 */
export class AdaptiveRateLimiter {
  private limit: number;
  private inFlight = 0;
  private readonly minLimit: number;
  private readonly maxLimit: number;
  private readonly targetLatencyMs: number;
  private readonly additiveIncrease: number;
  private readonly multiplicativeDecrease: number;
  private readonly errorRateThreshold: number;
  private readonly windowSize: number;
  private readonly samples: Array<{ latencyMs: number; ok: boolean }> = [];

  constructor(config: AdaptiveRateLimiterConfig) {
    const numericParams: Array<[string, number | undefined]> = [
      ['initialLimit', config.initialLimit],
      ['minLimit', config.minLimit],
      ['maxLimit', config.maxLimit],
      ['targetLatencyMs', config.targetLatencyMs],
      ['additiveIncrease', config.additiveIncrease],
      ['multiplicativeDecrease', config.multiplicativeDecrease],
      ['errorRateThreshold', config.errorRateThreshold],
      ['windowSize', config.windowSize],
    ];
    for (const [name, value] of numericParams) {
      if (value !== undefined && !Number.isFinite(value)) {
        throw new RangeError(`AdaptiveRateLimiter ${name} must be a finite number`);
      }
    }

    this.minLimit = Math.max(1, config.minLimit);
    this.maxLimit = Math.max(this.minLimit, config.maxLimit);
    this.limit = Math.max(this.minLimit, Math.min(this.maxLimit, config.initialLimit));
    this.targetLatencyMs = Math.max(1, config.targetLatencyMs);
    this.additiveIncrease = config.additiveIncrease ?? 1;
    this.multiplicativeDecrease = Math.max(0.1, Math.min(0.95, config.multiplicativeDecrease ?? 0.7));
    this.errorRateThreshold = config.errorRateThreshold ?? 0.15;
    this.windowSize = Math.max(5, config.windowSize ?? 20);
  }

  tryAcquire(): boolean {
    if (this.inFlight >= Math.floor(this.limit)) return false;
    this.inFlight += 1;
    return true;
  }

  recordSuccess(latencyMs: number): void {
    if (!Number.isFinite(latencyMs)) {
      throw new RangeError('latencyMs must be a finite number');
    }
    this.inFlight = Math.max(0, this.inFlight - 1);
    this.pushSample(latencyMs, true);
    this.adjust(latencyMs, true);
  }

  recordError(latencyMs = this.targetLatencyMs): void {
    if (!Number.isFinite(latencyMs)) {
      throw new RangeError('latencyMs must be a finite number');
    }
    this.inFlight = Math.max(0, this.inFlight - 1);
    this.pushSample(latencyMs, false);
    this.adjust(latencyMs, false);
  }

  snapshot(): AdaptiveRateSnapshot {
    const count = this.samples.length;
    const avgLatencyMs =
      count === 0
        ? 0
        : this.samples.reduce((sum, s) => sum + s.latencyMs, 0) / count;
    const errors = this.samples.filter((s) => !s.ok).length;
    return {
      limit: Math.floor(this.limit),
      inFlight: this.inFlight,
      avgLatencyMs: Math.round(avgLatencyMs * 100) / 100,
      errorRate: count === 0 ? 0 : errors / count,
    };
  }

  private pushSample(latencyMs: number, ok: boolean): void {
    this.samples.push({ latencyMs: Math.max(0, latencyMs), ok });
    if (this.samples.length > this.windowSize) {
      this.samples.shift();
    }
  }

  private adjust(latencyMs: number, ok: boolean): void {
    const snap = this.snapshot();
    const overloaded =
      !ok ||
      latencyMs > this.targetLatencyMs ||
      (this.samples.length >= 5 && snap.errorRate >= this.errorRateThreshold);

    if (overloaded) {
      this.limit = Math.max(this.minLimit, this.limit * this.multiplicativeDecrease);
    } else {
      this.limit = Math.min(this.maxLimit, this.limit + this.additiveIncrease);
    }
  }
}
