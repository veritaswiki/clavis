export interface AdaptiveRateLimiterConfig {
  readonly initialLimit: number;
  readonly minLimit: number;
  readonly maxLimit: number;
  readonly targetLatencyMs: number;
  readonly additiveIncrease?: number;
  readonly multiplicativeDecrease?: number;
  readonly errorRateThreshold?: number;
  readonly windowSize?: number;
}

export interface AdaptiveRateSnapshot {
  readonly limit: number;
  readonly inFlight: number;
  readonly avgLatencyMs: number;
  readonly errorRate: number;
}

export class AdaptiveRateLimiter {
  private limit: number;
  private inFlight = 0;
  private errorCount = 0;
  private latencySum = 0;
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
    this.additiveIncrease = Math.max(0, config.additiveIncrease ?? 1);
    this.multiplicativeDecrease = Math.max(0.1, Math.min(0.95, config.multiplicativeDecrease ?? 0.7));
    this.errorRateThreshold = Math.max(0, Math.min(1, config.errorRateThreshold ?? 0.15));
    this.windowSize = Math.max(5, Math.floor(config.windowSize ?? 20));
  }

  tryAcquire(): boolean {
    if (this.inFlight >= Math.floor(this.limit)) return false;
    this.inFlight += 1;
    return true;
  }

  recordSuccess(latencyMs: number): void {
    this.record(latencyMs, true);
  }

  recordError(latencyMs = this.targetLatencyMs): void {
    this.record(latencyMs, false);
  }

  snapshot(): AdaptiveRateSnapshot {
    const count = this.samples.length;
    return {
      limit: Math.floor(this.limit),
      inFlight: this.inFlight,
      avgLatencyMs: count === 0 ? 0 : Math.round((this.latencySum / count) * 100) / 100,
      errorRate: count === 0 ? 0 : this.errorCount / count,
    };
  }

  private record(latencyMs: number, ok: boolean): void {
    if (!Number.isFinite(latencyMs)) {
      throw new RangeError('latencyMs must be a finite number');
    }
    this.inFlight = Math.max(0, this.inFlight - 1);
    const clamped = Math.max(0, latencyMs);
    this.samples.push({ latencyMs: clamped, ok });
    this.latencySum += clamped;
    if (!ok) this.errorCount += 1;
    if (this.samples.length > this.windowSize) {
      const removed = this.samples.shift()!;
      this.latencySum -= removed.latencyMs;
      if (!removed.ok) this.errorCount -= 1;
    }
    const count = this.samples.length;
    const overloaded =
      !ok ||
      latencyMs > this.targetLatencyMs ||
      (count >= 5 && this.errorCount / count >= this.errorRateThreshold);
    this.limit = overloaded
      ? Math.max(this.minLimit, this.limit * this.multiplicativeDecrease)
      : Math.min(this.maxLimit, this.limit + this.additiveIncrease);
  }
}
