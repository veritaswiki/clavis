import { describe, expect, it } from 'vitest';
import {
  AdaptiveRateLimiter,
  AdmissionController,
  AnomalyDetector,
  BackpressureError,
  BoundedQueue,
  CLAVIS_DO_LOCK_ORDER,
  ConcurrencyConflictError,
  DeadlineExceededError,
  EventUpcasterRegistry,
  FencingGuard,
  InMemoryEventStore,
  LockOrderGraph,
  LockOrderViolationError,
  assertNonEmpty,
  createFencingToken,
  createSnapshot,
  evaluateAnomalies,
  haversineDistanceKm,
  nonEmptyEvery,
  nonEmptySome,
  projectEvents,
  replayFromSnapshot,
  withBoundedDeadline,
  type DomainEvent,
  type EventProjection,
} from '../src/index';

describe('resilience primitives (#22-#26)', () => {
  it('enforces BoundedQueue watermarks, shedding, priority ordering, and anti-starvation aging', () => {
    let now = 1_000;
    const q = new BoundedQueue<string>({
      capacity: 4,
      highWatermark: 3,
      lowWatermark: 1,
      agingMsPerLevel: 500,
      nowMs: () => now,
    });

    q.enqueue('low-1', 'data', 'low');
    q.enqueue('norm-1', 'data', 'normal');
    q.enqueue('high-1', 'data', 'high');
    expect(q.state).toBe('backpressure');

    // Low-priority data traffic is shed under backpressure
    expect(() => q.enqueue('low-shed', 'data', 'low')).toThrow(BackpressureError);

    // Control plane traffic is still accepted
    q.enqueue('ctrl-1', 'control', 'critical');
    expect(q.state).toBe('full');
    expect(q.dequeue()).toBe('ctrl-1');

    // Aging promotes long-waiting low-priority item ahead of fresh normal item
    now += 2_000;
    q.enqueue('fresh-norm', 'data', 'normal');
    const order = [q.dequeue(), q.dequeue(), q.dequeue(), q.dequeue()];
    expect(order.indexOf('low-1')).toBeLessThan(order.indexOf('fresh-norm'));
    expect(order[3]).toBe('fresh-norm');
  });

  it('isolates CPU vs I/O bulkheads and reserves control plane slots in AdmissionController', async () => {
    const controller = new AdmissionController({
      cpu: { maxConcurrent: 2, maxQueueDepth: 2, controlReservedSlots: 1 },
      io: { maxConcurrent: 4, maxQueueDepth: 4, controlReservedSlots: 1 },
    });

    let releaseData!: () => void;
    const dataBlock = new Promise<string>((r) => {
      releaseData = () => r('data-done');
    });

    const pData = controller.admit('cpu', 'data', 'normal', () => dataBlock);
    // Control plane runs immediately on its reserved slot even while data slot is occupied
    const ctrlRes = await controller.admit('cpu', 'control', 'critical', async () => 'ctrl-done');
    expect(ctrlRes).toBe('ctrl-done');

    releaseData();
    expect(await pData).toBe('data-done');
    expect(controller.stats().cpu.totalAdmitted).toBe(2);
  });

  it('adapts concurrency limit via AIMD in AdaptiveRateLimiter', () => {
    const limiter = new AdaptiveRateLimiter({
      initialLimit: 10,
      minLimit: 2,
      maxLimit: 20,
      targetLatencyMs: 100,
      additiveIncrease: 1,
      multiplicativeDecrease: 0.5,
    });

    expect(limiter.tryAcquire()).toBe(true);
    limiter.recordSuccess(40);
    expect(limiter.snapshot().limit).toBe(11);

    expect(limiter.tryAcquire()).toBe(true);
    limiter.recordError(250);
    expect(limiter.snapshot().limit).toBe(5);
  });

  it('rejects preempted data waiters promptly with BackpressureError and counts shed once', async () => {
    const controller = new AdmissionController({
      cpu: { maxConcurrent: 2, maxQueueDepth: 2, controlReservedSlots: 1, baseRetryAfterMs: 150 },
      io: { maxConcurrent: 2, maxQueueDepth: 2, controlReservedSlots: 1 },
    });

    let releaseActiveData!: () => void;
    let releaseActiveCtrl!: () => void;
    const activeDataBlock = new Promise<string>((r) => {
      releaseActiveData = () => r('active-data');
    });
    const activeCtrlBlock = new Promise<string>((r) => {
      releaseActiveCtrl = () => r('active-ctrl');
    });

    // Occupy both active slots (1 data + 1 control)
    const pActiveData = controller.admit('cpu', 'data', 'normal', () => activeDataBlock);
    const pActiveCtrl = controller.admit('cpu', 'control', 'high', () => activeCtrlBlock);

    // Fill the 2-slot queue with data tasks (low + normal)
    const pQueuedLow = controller.admit('cpu', 'data', 'low', async () => 'queued-low');
    const pQueuedNormal = controller.admit('cpu', 'data', 'normal', async () => 'queued-normal');
    expect(controller.stats().cpu.queued).toBe(2);

    // Control/critical task preempts the lowest-priority queued data waiter
    const pPreemptingCtrl = controller.admit('cpu', 'control', 'critical', async () => 'preempt-ctrl');

    // Preempted data promise rejects promptly (must not hang) with accurate BackpressureError
    const evictedErr = await pQueuedLow.catch((err: unknown) => err);
    expect(evictedErr).toBeInstanceOf(BackpressureError);
    expect(evictedErr).toMatchObject({
      code: 'BACKPRESSURE_SHED',
      plane: 'data',
      lane: 'low',
      queueDepth: 2,
      capacity: 2,
      retryAfterMs: 300,
    });
    expect(controller.stats().cpu.totalShed).toBe(1);

    releaseActiveCtrl();
    releaseActiveData();
    expect(await pActiveCtrl).toBe('active-ctrl');
    expect(await pActiveData).toBe('active-data');
    expect(await pPreemptingCtrl).toBe('preempt-ctrl');
    expect(await pQueuedNormal).toBe('queued-normal');
    expect(controller.stats().cpu.totalShed).toBe(1);
  });

  it('tracks totalShed with single-source-of-truth across backpressure and queue-full shedding', async () => {
    const controller = new AdmissionController({
      cpu: { maxConcurrent: 1, maxQueueDepth: 5, controlReservedSlots: 0 },
      io: { maxConcurrent: 1, maxQueueDepth: 2, controlReservedSlots: 0 },
    });

    let releaseActive!: () => void;
    const activeBlock = new Promise<string>((r) => {
      releaseActive = () => r('done');
    });

    const admitted: Promise<string>[] = [
      controller.admit('cpu', 'data', 'normal', () => activeBlock),
    ];

    // Fill to highWatermark (ceil(5 * 0.8) = 4) to enter backpressure
    for (let i = 0; i < 4; i += 1) {
      admitted.push(controller.admit('cpu', 'data', 'normal', async () => `q-${i}`));
    }
    expect(controller.stats().cpu.queueState).toBe('backpressure');

    // 1) Backpressure shed of low-priority data traffic
    await expect(
      controller.admit('cpu', 'data', 'low', async () => 'shed-low'),
    ).rejects.toThrow(BackpressureError);
    expect(controller.stats().cpu.totalShed).toBe(1);

    // Fill last queue slot to reach full capacity (5/5)
    admitted.push(controller.admit('cpu', 'data', 'normal', async () => 'q-4'));
    expect(controller.stats().cpu.queueState).toBe('full');

    // 2) Queue-full shed of normal-priority data traffic
    await expect(
      controller.admit('cpu', 'data', 'normal', async () => 'shed-normal'),
    ).rejects.toThrow(BackpressureError);
    expect(controller.stats().cpu.totalShed).toBe(2);

    // 3) Queue-full shed of high-priority data traffic
    await expect(
      controller.admit('cpu', 'data', 'high', async () => 'shed-high'),
    ).rejects.toThrow(BackpressureError);
    expect(controller.stats().cpu.totalShed).toBe(3);

    releaseActive();
    await Promise.all(admitted);
    expect(controller.stats().cpu.totalShed).toBe(3);
    expect(controller.stats().cpu.totalAdmitted).toBe(6);
  });

  it('enforces atomic concurrency handoff and non-blocking control-plane dequeue', async () => {
    // Part A: Atomic slot handoff under synchronous interleaved admit()
    const maxConcurrent = 2;
    const controlReservedSlots = 1;
    const dataCap = maxConcurrent - controlReservedSlots;
    const raceController = new AdmissionController({
      cpu: { maxConcurrent, maxQueueDepth: 4, controlReservedSlots },
      io: { maxConcurrent: 2, maxQueueDepth: 4, controlReservedSlots: 1 },
    });

    let currentActive = 0;
    let currentData = 0;
    let maxObservedActive = 0;
    let maxObservedData = 0;

    const track = async <T>(plane: 'control' | 'data', work: () => Promise<T>): Promise<T> => {
      currentActive += 1;
      if (plane === 'data') currentData += 1;
      maxObservedActive = Math.max(maxObservedActive, currentActive);
      maxObservedData = Math.max(maxObservedData, currentData);
      try {
        return await work();
      } finally {
        currentActive -= 1;
        if (plane === 'data') currentData -= 1;
      }
    };

    let releaseFirst!: () => void;
    const firstBlock = new Promise<void>((r) => {
      releaseFirst = r;
    });

    const p1 = raceController.admit('cpu', 'data', 'normal', () =>
      track('data', async () => {
        await firstBlock;
        return 'd1';
      }),
    );
    const p2 = raceController.admit('cpu', 'data', 'normal', () =>
      track('data', async () => {
        await Promise.resolve();
        return 'd2';
      }),
    );

    // Interleave a synchronous admit() immediately after p1's finally runs drainNext()
    // and before p2's resumed microtask enters its task body.
    let p3!: Promise<string>;
    const raceTrigger = firstBlock.then(() => {
      p3 = raceController.admit('cpu', 'data', 'normal', () =>
        track('data', async () => {
          await Promise.resolve();
          return 'd3';
        }),
      );
    });

    releaseFirst();
    await raceTrigger;
    expect(await Promise.all([p1, p2, p3])).toEqual(['d1', 'd2', 'd3']);
    expect(maxObservedActive).toBeLessThanOrEqual(maxConcurrent);
    expect(maxObservedData).toBeLessThanOrEqual(dataCap);

    // Part B: Freeing a control slot wakes queued control waiter without disturbing aged data waiters
    let now = 1_000;
    const handoffController = new AdmissionController({
      cpu: { maxConcurrent: 2, maxQueueDepth: 4, controlReservedSlots: 1, agingMsPerLevel: 100 },
      io: { maxConcurrent: 2, maxQueueDepth: 4, controlReservedSlots: 1 },
      nowMs: () => now,
    });

    let releaseDataSlot!: () => void;
    let releaseCtrlSlot!: () => void;
    const dataSlotBlock = new Promise<string>((r) => {
      releaseDataSlot = () => r('data-running');
    });
    const ctrlSlotBlock = new Promise<string>((r) => {
      releaseCtrlSlot = () => r('ctrl-running');
    });

    const pRunningData = handoffController.admit('cpu', 'data', 'normal', () => dataSlotBlock);
    const pRunningCtrl = handoffController.admit('cpu', 'control', 'normal', () => ctrlSlotBlock);

    // Queue data waiters and age them so their effectivePriority (3.99) exceeds a fresh control/normal waiter (2.5)
    const completionOrder: string[] = [];
    const pAgedLow = handoffController.admit('cpu', 'data', 'low', async () => {
      completionOrder.push('aged-low');
      return 'aged-low';
    });
    const pAgedNormal = handoffController.admit('cpu', 'data', 'normal', async () => {
      completionOrder.push('aged-normal');
      return 'aged-normal';
    });

    now += 5_000;
    const pQueuedCtrl = handoffController.admit('cpu', 'control', 'normal', async () => {
      completionOrder.push('queued-ctrl');
      return 'queued-ctrl';
    });

    // Free only the control slot while dataCap remains occupied
    releaseCtrlSlot();
    expect(await pRunningCtrl).toBe('ctrl-running');
    expect(await pQueuedCtrl).toBe('queued-ctrl');

    // Aged data waiters must remain queued and unshed
    expect(handoffController.stats().cpu.queued).toBe(2);
    expect(handoffController.stats().cpu.totalShed).toBe(0);

    releaseDataSlot();
    expect(await pRunningData).toBe('data-running');
    expect(await Promise.all([pAgedLow, pAgedNormal])).toEqual(['aged-low', 'aged-normal']);
    expect(completionOrder[0]).toBe('queued-ctrl');
    expect(handoffController.stats().cpu.totalShed).toBe(0);
  });

  it('rejects non-finite latency and config values in AdaptiveRateLimiter without poisoning state', () => {
    const baseConfig = {
      initialLimit: 10,
      minLimit: 2,
      maxLimit: 20,
      targetLatencyMs: 100,
      additiveIncrease: 1,
      multiplicativeDecrease: 0.5,
      errorRateThreshold: 0.15,
      windowSize: 20,
    };

    // Constructor rejects non-finite numeric config parameters
    for (const badValue of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, initialLimit: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, minLimit: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, maxLimit: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, targetLatencyMs: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, additiveIncrease: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, multiplicativeDecrease: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, errorRateThreshold: badValue })).toThrow(RangeError);
      expect(() => new AdaptiveRateLimiter({ ...baseConfig, windowSize: badValue })).toThrow(RangeError);
    }

    const limiter = new AdaptiveRateLimiter(baseConfig);
    expect(limiter.tryAcquire()).toBe(true);
    limiter.recordSuccess(50);
    const before = limiter.snapshot();
    expect(before.limit).toBe(11);
    expect(before.avgLatencyMs).toBe(50);

    expect(limiter.tryAcquire()).toBe(true);
    expect(() => limiter.recordSuccess(Number.NaN)).toThrow(RangeError);
    expect(() => limiter.recordSuccess(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => limiter.recordError(Number.POSITIVE_INFINITY)).toThrow(RangeError);
    expect(() => limiter.recordError(Number.NEGATIVE_INFINITY)).toThrow(RangeError);
    expect(() => limiter.recordError(Number.NaN)).toThrow(RangeError);

    // State must remain unpoisoned and limit must not falsely increase
    const after = limiter.snapshot();
    expect(Number.isFinite(after.avgLatencyMs)).toBe(true);
    expect(after.avgLatencyMs).toBe(50);
    expect(after.limit).toBe(11);
    expect(after.inFlight).toBe(1);
  });
});

describe('event sourcing (#9) & schema versioning (#15)', () => {
  it('upcasts events across versions, replays from snapshots, and enforces optimistic concurrency', async () => {
    const upcasters = new EventUpcasterRegistry()
      .register('ItemAdded', 1, 2, (ev) => ({
        ...ev,
        schemaVersion: 2,
        payload: { ...(ev.payload as Record<string, unknown>), currency: 'USD' },
      }))
      .register('ItemAdded', 2, 3, (ev) => ({
        ...ev,
        schemaVersion: 3,
        payload: { ...(ev.payload as Record<string, unknown>), audited: true },
      }));

    const store = new InMemoryEventStore();
    const appended = await store.append(
      'vault-1',
      [
        {
          id: 'e1',
          aggregateId: 'vault-1',
          aggregateType: 'vault',
          type: 'ItemAdded',
          schemaVersion: 1,
          timestamp: '2026-12-04T00:00:00Z',
          payload: { name: 'github' },
        },
        {
          id: 'e2',
          aggregateId: 'vault-1',
          aggregateType: 'vault',
          type: 'ItemAdded',
          schemaVersion: 3,
          timestamp: '2026-12-04T00:01:00Z',
          payload: { name: 'gemini', currency: 'USD', audited: true },
        },
      ],
      0,
    );
    expect(appended.map((e) => e.seq)).toEqual([1, 2]);

    await expect(store.append('vault-1', [], 0)).rejects.toThrow(ConcurrencyConflictError);

    const projection: EventProjection<string[]> = {
      name: 'item-names',
      schemaVersion: 1,
      initialState: () => [],
      apply: (state, ev: DomainEvent) => {
        const p = ev.payload as { name: string; audited?: boolean };
        return [...state, `${p.name}:${Boolean(p.audited)}`];
      },
    };

    const full = projectEvents(await store.readStream('vault-1'), projection, upcasters);
    expect(full.state).toEqual(['github:true', 'gemini:true']);

    const snap = createSnapshot('vault-1', projection, ['github:true'], 1);
    const replayed = replayFromSnapshot(snap, await store.readStream('vault-1'), projection, upcasters);
    expect(replayed.usedSnapshot).toBe(true);
    expect(replayed.appliedCount).toBe(1);
    expect(replayed.state).toEqual(['github:true', 'gemini:true']);
  });
});

describe('behavioral anomaly detection (#13)', () => {
  it('detects auth failure bursts, token spray, IP/UA drift, and impossible travel', () => {
    const baseMs = 1_700_000_000_000;
    const detector = new AnomalyDetector({ authFailureBurstThreshold: 3, tokenSprayThreshold: 3 });

    // Auth failure burst
    detector.observe({ timestampMs: baseMs, actorId: 'a1', eventType: 'auth.login', outcome: 'failure', ip: '198.51.100.1', tokenId: 't1' });
    detector.observe({ timestampMs: baseMs + 1_000, actorId: 'a1', eventType: 'auth.login', outcome: 'failure', ip: '198.51.100.1', tokenId: 't2' });
    const burst = detector.observe({ timestampMs: baseMs + 2_000, actorId: 'a1', eventType: 'auth.login', outcome: 'failure', ip: '198.51.100.1', tokenId: 't3' });
    expect(burst.anomalous).toBe(true);
    expect(burst.findings.map((f) => f.code)).toContain('auth_failure_burst');
    expect(burst.findings.map((f) => f.code)).toContain('token_spray');

    // Impossible travel (SF -> Tokyo in 30 minutes)
    const dist = haversineDistanceKm(37.7749, -122.4194, 35.6762, 139.6503);
    expect(dist).toBeGreaterThan(8_000);
    const travel = evaluateAnomalies(
      [
        {
          timestampMs: baseMs,
          actorId: 'traveler',
          eventType: 'session.activity',
          outcome: 'success',
          ip: '198.51.100.10',
          userAgent: 'UA-1',
          lat: 37.7749,
          lon: -122.4194,
        },
      ],
      {
        timestampMs: baseMs + 30 * 60_000,
        actorId: 'traveler',
        eventType: 'session.activity',
        outcome: 'success',
        ip: '203.0.113.50',
        userAgent: 'UA-2',
        lat: 35.6762,
        lon: 139.6503,
      },
    );
    expect(travel.anomalous).toBe(true);
    expect(travel.findings.map((f) => f.code)).toContain('impossible_travel');
  });
});

describe('formal correctness invariants (#37-#40)', () => {
  it('blocks vacuous truth, enforces fencing CAS, DAG lock order, and bounded deadlines', async () => {
    // #40 Vacuous truth guards
    expect(nonEmptyEvery([], () => true)).toBe(false);
    expect(nonEmptyEvery([2, 4], (n) => n % 2 === 0)).toBe(true);
    expect(nonEmptySome([], () => true)).toBe(false);
    expect(nonEmptySome([1, 2], (n) => n === 2)).toBe(true);
    expect(() => assertNonEmpty([], 'items')).toThrow();

    // #39 Linearizability FencingGuard
    const guard = new FencingGuard('vault:1');
    const t0 = guard.current();
    expect(guard.commit(t0).ok).toBe(true);
    // Replaying stale revision fails
    expect(guard.commit(t0)).toMatchObject({ ok: false, reason: 'revision_conflict' });
    const nextEpoch = guard.nextEpoch();
    expect(guard.commit(createFencingToken('vault:1', 1, 1))).toMatchObject({
      ok: false,
      reason: 'stale_epoch',
    });
    expect(guard.commit(nextEpoch).ok).toBe(true);
    expect(guard.satisfiesWatermark(2)).toBe(true);

    // #38 Deadlock-free LockOrderGraph
    const graph = new LockOrderGraph(CLAVIS_DO_LOCK_ORDER);
    expect(graph.isAcyclic()).toBe(true);
    expect(() => graph.addEdge('RealtimeDO', 'AccountDO')).toThrow(LockOrderViolationError);

    const scope = graph.createGuard();
    await scope.withLock('AccountDO', async () => {
      await scope.withLock('VaultDO', async () => {
        expect(scope.currentHeld()).toEqual(['AccountDO', 'VaultDO']);
        // Re-entrancy denied
        expect(() => scope.acquire('VaultDO')).toThrow(LockOrderViolationError);
        // Out-of-order acquisition denied
        expect(() => scope.acquire('IdentityDO')).toThrow(LockOrderViolationError);
      });
    });
    expect(scope.currentHeld()).toEqual([]);

    // #37 Liveness watchdog
    await expect(
      withBoundedDeadline(() => new Promise((r) => setTimeout(r, 200)), 20, 'watchdog-test'),
    ).rejects.toThrow(DeadlineExceededError);
  });
});
