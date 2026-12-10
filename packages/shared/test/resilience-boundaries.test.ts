import { describe, expect, it } from 'vitest';
import {
  AdaptiveRateLimiter,
  AdmissionController,
  BackpressureError,
  BoundedQueue,
  effectivePriority,
} from '../src/resilience';

describe('resilience boundary & adversarial invariants', () => {
  it('enforces effectivePriority bounds and NaN/non-positive aging guards', () => {
    expect(effectivePriority('critical', 0, 10_000, 100)).toBe(4);
    expect(effectivePriority('low', 1_000, 500, 500)).toBe(1);
    expect(effectivePriority('low', 0, 10_000, 0)).toBe(1);
    expect(effectivePriority('low', 0, 10_000, -50)).toBe(1);
    expect(effectivePriority('low', 0, 10_000, Number.NaN)).toBe(1);
    expect(effectivePriority('low', 0, 1_000_000, 100)).toBeCloseTo(3.99, 5);
  });

  it('enforces BoundedQueue hysteresis watermarks, NaN option fallback, preemption, and FIFO order', () => {
    expect(() => new BoundedQueue({ capacity: 0 })).toThrow();
    expect(() => new BoundedQueue({ capacity: 1.5 })).toThrow();
    expect(() => new BoundedQueue({ capacity: Number.NaN })).toThrow();

    let now = 1_000;
    const evicted: Array<{ item: string; plane: string; lane: string }> = [];
    const q = new BoundedQueue<string>({
      capacity: 4,
      highWatermark: Number.NaN,
      lowWatermark: Number.NaN,
      agingMsPerLevel: Number.NaN,
      baseRetryAfterMs: Number.NaN,
      nowMs: () => now,
      onEvict: (item, meta) => evicted.push({ item, ...meta }),
    });

    expect(q.highWatermark).toBe(4);
    expect(q.lowWatermark).toBe(2);
    expect(q.state).toBe('normal');

    q.enqueue('d1', 'data', 'normal');
    q.enqueue('d2', 'data', 'low');
    q.enqueue('d3', 'data', 'high');
    q.enqueue('d4', 'data', 'normal');
    expect(q.state).toBe('full');

    expect(() => q.enqueue('d5', 'data', 'low')).toThrow(BackpressureError);
    expect(() => q.enqueue('d6', 'data', 'high')).toThrow(BackpressureError);

    q.enqueue('c1', 'control', 'high');
    expect(evicted).toEqual([{ item: 'd2', plane: 'data', lane: 'low' }]);
    expect(q.size).toBe(4);

    expect(q.dequeue()).toBe('c1');
    expect(q.state).toBe('backpressure');
    expect(() => q.enqueue('d7', 'data', 'low')).toThrow(BackpressureError);

    expect(q.dequeue()).toBe('d3');
    expect(q.state).toBe('normal');
    expect(q.dequeue()).toBe('d1');
    expect(q.dequeue()).toBe('d4');
    expect(q.dequeue()).toBeUndefined();
  });

  it('rejects control/critical enqueue when full exclusively of control items', () => {
    const q = new BoundedQueue<string>({ capacity: 2 });
    q.enqueue('c1', 'control', 'normal');
    q.enqueue('c2', 'control', 'normal');
    expect(() => q.enqueue('c3', 'control', 'critical')).toThrow(BackpressureError);
    expect(q.totalShed).toBe(1);
  });

  it('guards AdmissionController non-finite limits, control reservation, and error slot release', async () => {
    const ctrl = new AdmissionController({
      cpu: { maxConcurrent: Number.NaN, maxQueueDepth: Number.NaN },
      io: { maxConcurrent: 2, maxQueueDepth: 1, controlReservedSlots: 1 },
    });

    expect(ctrl.stats().cpu.maxConcurrent).toBe(1);
    expect(ctrl.stats().cpu.maxQueueDepth).toBe(1);

    let releaseFirst!: () => void;
    const first = ctrl.admit('io', 'data', 'normal', () => new Promise<string>((r) => {
      releaseFirst = () => r('first');
    }));

    const controlRes = await ctrl.admit('io', 'control', 'high', () => 'ctrl-ok');
    expect(controlRes).toBe('ctrl-ok');

    const syncFail = ctrl.admit('cpu', 'data', 'normal', () => {
      throw new Error('sync boom');
    });
    await expect(syncFail).rejects.toThrow('sync boom');
    expect(ctrl.stats().cpu.active).toBe(0);

    const asyncFail = ctrl.admit('cpu', 'data', 'normal', async () => {
      throw new Error('async boom');
    });
    await expect(asyncFail).rejects.toThrow('async boom');
    expect(ctrl.stats().cpu.active).toBe(0);

    releaseFirst();
    expect(await first).toBe('first');
    expect(ctrl.stats().io.active).toBe(0);
  });

  it('enforces AdaptiveRateLimiter finite checks, clamping, AIMD backoff, and non-negative inFlight', () => {
    expect(() => new AdaptiveRateLimiter({
      initialLimit: Number.NaN,
      minLimit: 1,
      maxLimit: 10,
      targetLatencyMs: 100,
    })).toThrow(RangeError);

    const limiter = new AdaptiveRateLimiter({
      initialLimit: 5,
      minLimit: 2,
      maxLimit: 8,
      targetLatencyMs: 100,
      additiveIncrease: -5,
      errorRateThreshold: -1,
      multiplicativeDecrease: 0.5,
      windowSize: 6,
    });

    expect(() => limiter.recordSuccess(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => limiter.recordError(Number.NaN)).toThrow(RangeError);

    limiter.recordSuccess(10);
    expect(limiter.snapshot().inFlight).toBe(0);
    expect(limiter.snapshot().limit).toBe(5);

    expect(limiter.tryAcquire()).toBe(true);
    limiter.recordError(50);
    expect(limiter.snapshot().limit).toBe(2);
    expect(limiter.snapshot().inFlight).toBe(0);
    expect(limiter.snapshot().errorRate).toBe(0.5);
  });
});
