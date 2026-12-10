import {
  BackpressureError,
  BoundedQueue,
  type PriorityLane,
  type QueuePressureState,
  type TrafficPlane,
} from './bounded-queue';

export type WorkloadKind = 'cpu' | 'io';

export interface BulkheadConfig {
  readonly maxConcurrent: number;
  readonly maxQueueDepth: number;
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

const positiveInt = (value: number, fallback: number): number =>
  Number.isFinite(value) ? Math.max(1, Math.floor(value)) : fallback;

class BulkheadPool {
  private active = 0;
  private activeControl = 0;
  private totalAdmitted = 0;
  private readonly reservedControl: number;
  private readonly queue: BoundedQueue<Waiter>;
  readonly maxConcurrent: number;

  constructor(config: BulkheadConfig, nowMs: () => number) {
    this.maxConcurrent = positiveInt(config.maxConcurrent, 1);
    const defaultReserved = this.maxConcurrent >= 2 ? 1 : 0;
    const rawReserved = config.controlReservedSlots;
    const reserved =
      rawReserved !== undefined && Number.isFinite(rawReserved) ? Math.floor(rawReserved) : defaultReserved;
    this.reservedControl = Math.min(this.maxConcurrent - 1, Math.max(0, reserved));
    const baseRetryAfterMs =
      config.baseRetryAfterMs !== undefined && Number.isFinite(config.baseRetryAfterMs)
        ? Math.max(0, config.baseRetryAfterMs)
        : 200;
    this.queue = new BoundedQueue<Waiter>({
      capacity: positiveInt(config.maxQueueDepth, 1),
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
    return this.active - this.activeControl < this.maxConcurrent - this.reservedControl;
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

  admit<T>(kind: WorkloadKind, plane: TrafficPlane, lane: PriorityLane, fn: () => Promise<T> | T): Promise<T> {
    return this.pools[kind].run(plane, lane, fn);
  }

  stats(): Record<WorkloadKind, BulkheadStats> {
    return { cpu: this.pools.cpu.stats(), io: this.pools.io.stats() };
  }
}
