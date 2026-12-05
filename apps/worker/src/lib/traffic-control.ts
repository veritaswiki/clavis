import type { MiddlewareHandler } from 'hono';
import {
  AdaptiveRateLimiter,
  AdmissionController,
  BackpressureError,
  type AdaptiveRateLimiterConfig,
  type AdaptiveRateSnapshot,
  type AdmissionControllerConfig,
  type BulkheadStats,
  type PriorityLane,
  type TrafficPlane,
  type WorkloadKind,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { errorBody } from './http';
import { classifyTraffic } from './request-context';

/**
 * Worker Traffic Control (#22 Control/Data Plane, #23 I/O vs CPU Admission,
 * #24 Backpressure, #25 Adaptive AIMD Rate Limiting, #26 Priority Lanes).
 */

export interface TrafficControlConfig {
  readonly admission?: AdmissionControllerConfig;
  readonly controlRateLimiter?: AdaptiveRateLimiterConfig;
  readonly dataRateLimiter?: AdaptiveRateLimiterConfig;
}

export interface TrafficControlSnapshot {
  readonly admission: Record<WorkloadKind, BulkheadStats>;
  readonly adaptiveRate: {
    readonly control: AdaptiveRateSnapshot;
    readonly data: AdaptiveRateSnapshot;
  };
  readonly totalRateLimited: number;
  readonly totalBackpressureShed: number;
}

const DEFAULT_ADMISSION_CONFIG: AdmissionControllerConfig = {
  cpu: { maxConcurrent: 16, maxQueueDepth: 64, controlReservedSlots: 4, baseRetryAfterMs: 200 },
  io: { maxConcurrent: 64, maxQueueDepth: 256, controlReservedSlots: 16, baseRetryAfterMs: 150 },
};

const DEFAULT_CONTROL_RATE_CONFIG: AdaptiveRateLimiterConfig = {
  initialLimit: 64,
  minLimit: 8,
  maxLimit: 256,
  targetLatencyMs: 500,
  additiveIncrease: 2,
  multiplicativeDecrease: 0.75,
};

const DEFAULT_DATA_RATE_CONFIG: AdaptiveRateLimiterConfig = {
  initialLimit: 64,
  minLimit: 4,
  maxLimit: 256,
  targetLatencyMs: 400,
  additiveIncrease: 1,
  multiplicativeDecrease: 0.7,
};

export class WorkerTrafficController {
  readonly admission: AdmissionController;
  readonly controlLimiter: AdaptiveRateLimiter;
  readonly dataLimiter: AdaptiveRateLimiter;
  private rateLimitedCount = 0;
  private backpressureShedCount = 0;

  constructor(config: TrafficControlConfig = {}) {
    this.admission = new AdmissionController(config.admission ?? DEFAULT_ADMISSION_CONFIG);
    this.controlLimiter = new AdaptiveRateLimiter(
      config.controlRateLimiter ?? DEFAULT_CONTROL_RATE_CONFIG,
    );
    this.dataLimiter = new AdaptiveRateLimiter(config.dataRateLimiter ?? DEFAULT_DATA_RATE_CONFIG);
  }

  limiterFor(plane: TrafficPlane): AdaptiveRateLimiter {
    return plane === 'control' ? this.controlLimiter : this.dataLimiter;
  }

  recordRateLimited(): void {
    this.rateLimitedCount += 1;
  }

  recordBackpressureShed(): void {
    this.backpressureShedCount += 1;
  }

  snapshot(): TrafficControlSnapshot {
    return {
      admission: this.admission.stats(),
      adaptiveRate: {
        control: this.controlLimiter.snapshot(),
        data: this.dataLimiter.snapshot(),
      },
      totalRateLimited: this.rateLimitedCount,
      totalBackpressureShed: this.backpressureShedCount,
    };
  }
}

export const defaultTrafficController = new WorkerTrafficController();

export function getTrafficControlSnapshot(): TrafficControlSnapshot {
  return defaultTrafficController.snapshot();
}

export function createTrafficControlMiddleware(
  controller: WorkerTrafficController = defaultTrafficController,
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    // WebSocket upgrades bypass HTTP bulkhead wrapping so the socket can hibernate.
    if (c.req.header('upgrade')?.toLowerCase() === 'websocket') {
      await next();
      return;
    }

    const reqCtx = c.get('requestContext');
    const path = new URL(c.req.url).pathname;
    const { plane, priority, workload } = reqCtx
      ? { plane: reqCtx.plane, priority: reqCtx.priority, workload: reqCtx.workload }
      : classifyTraffic(c.req.method, path);

    const adaptiveEnabled = reqCtx ? reqCtx.flags.isEnabled('adaptive_rate_limit') : true;
    const limiter = controller.limiterFor(plane);

    if (adaptiveEnabled && !limiter.tryAcquire()) {
      controller.recordRateLimited();
      const retryAfterSec = plane === 'control' ? 1 : 2;
      c.header('Retry-After', String(retryAfterSec));
      return c.json(
        errorBody('rate_limited', 'Adaptive concurrency limit reached; retry shortly', {
          plane,
          priority,
          retryAfterSeconds: retryAfterSec,
        }),
        429,
      );
    }

    const startedAt = Date.now();
    try {
      await controller.admission.admit(workload, plane, priority, async () => {
        await next();
      });
      if (adaptiveEnabled) {
        const latencyMs = Date.now() - startedAt;
        if (c.res.status >= 500) {
          limiter.recordError(latencyMs);
        } else {
          limiter.recordSuccess(latencyMs);
        }
      }
    } catch (err) {
      if (adaptiveEnabled) {
        limiter.recordError(Date.now() - startedAt);
      }
      if (err instanceof BackpressureError) {
        controller.recordBackpressureShed();
        const retryAfterSec = Math.max(1, Math.ceil(err.retryAfterMs / 1000));
        c.header('Retry-After', String(retryAfterSec));
        return c.json(
          errorBody('backpressure_shed', err.message, {
            plane: err.plane,
            lane: err.lane,
            queueDepth: err.queueDepth,
            capacity: err.capacity,
            retryAfterMs: err.retryAfterMs,
          }),
          503,
        );
      }
      throw err;
    }
  };
}

export const trafficControlMiddleware = createTrafficControlMiddleware(defaultTrafficController);

export type { PriorityLane, TrafficPlane, WorkloadKind };
