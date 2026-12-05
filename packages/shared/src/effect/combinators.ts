import { Duration, Effect, Schedule, Semaphore } from 'effect';
import {
  CircuitBreakerMachine,
  type CircuitBreakerState,
} from '../state-machine';
import {
  ClavisBackpressureError,
  ClavisCircuitOpenError,
  ClavisTimeoutError,
  ClavisWorkflowError,
} from './errors';

/**
 * Composable Effect-TS resilience & workflow combinators:
 * - Bounded timeout (`withBoundedTimeout`)
 * - Retry with exponential backoff + jitter (`withRetryBackoff`)
 * - Stateful circuit breaker (`makeEffectCircuitBreaker`)
 * - Concurrency bulkhead using Effect Semaphore (`makeEffectBulkhead`)
 * - LIFO compensation Saga runner (`runEffectSaga`)
 */

/**
 * Enforce a strict upper bound on an Effect's execution time, failing with
 * `ClavisTimeoutError` if the deadline is exceeded.
 */
export function withBoundedTimeout<A, E, R>(
  timeoutMs: number,
  label = 'effect',
): (effect: Effect.Effect<A, E, R>) => Effect.Effect<A, E | ClavisTimeoutError, R> {
  return (effect) =>
    Effect.timeoutOrElse(effect, {
      duration: Duration.millis(Math.max(1, timeoutMs)),
      orElse: () =>
        Effect.fail(
          new ClavisTimeoutError({
            label,
            timeoutMs,
            message: `Effect "${label}" timed out after ${timeoutMs}ms`,
          }),
        ),
    });
}

export interface RetryBackoffOptions<E> {
  readonly maxRetries: number;
  readonly baseDelayMs: number;
  readonly maxDelayMs?: number;
  readonly jitter?: boolean;
  readonly while?: (error: E) => boolean;
}

/**
 * Retry an Effect with exponential backoff, optional cap, optional jitter,
 * and optional error predicate.
 */
export function withRetryBackoff<A, E, R>(
  options: RetryBackoffOptions<E>,
): (effect: Effect.Effect<A, E, R>) => Effect.Effect<A, E, R> {
  let schedule: Schedule.Schedule<any, any, any> = Schedule.exponential(
    Duration.millis(Math.max(1, options.baseDelayMs)),
  );
  if (options.maxDelayMs !== undefined) {
    const cap = Duration.millis(Math.max(1, options.maxDelayMs));
    schedule = Schedule.modifyDelay(schedule, ({ duration }) =>
      Effect.succeed(Duration.isGreaterThan(duration, cap) ? cap : duration),
    );
  }
  if (options.jitter !== false) {
    schedule = Schedule.jittered(schedule);
  }

  return (effect) =>
    Effect.retry(effect, {
      schedule,
      times: Math.max(0, options.maxRetries),
      ...(options.while ? { while: options.while } : {}),
    });
}

// ------------------------------------------------------------------ Circuit Breaker

export interface EffectCircuitBreakerOptions {
  readonly name: string;
  readonly failureThreshold: number;
  readonly cooldownMs: number;
  readonly nowMs?: () => number;
}

export interface EffectCircuitBreaker {
  readonly name: string;
  readonly state: () => CircuitBreakerState;
  readonly reset: () => void;
  readonly execute: <A, E, R>(
    effect: Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E | ClavisCircuitOpenError, R>;
}

/**
 * Circuit breaker backed by `CircuitBreakerMachine` for Effect programs.
 */
export function makeEffectCircuitBreaker(
  options: EffectCircuitBreakerOptions,
): EffectCircuitBreaker {
  const nowMs = options.nowMs ?? Date.now;
  const threshold = Math.max(1, options.failureThreshold);
  const cooldownMs = Math.max(1, options.cooldownMs);

  let state: CircuitBreakerState = CircuitBreakerMachine.initial;
  let failureCount = 0;
  let openedAtMs = 0;

  const maybeAdvanceFromOpen = (): void => {
    if (state === 'open' && nowMs() - openedAtMs >= cooldownMs) {
      const next = CircuitBreakerMachine.transition(state, 'cooldown_elapsed', {
        failureCount,
        failureThreshold: threshold,
      });
      if (next.ok) state = next.to;
    }
  };

  return {
    name: options.name,
    state: () => {
      maybeAdvanceFromOpen();
      return state;
    },
    reset: () => {
      state = 'closed';
      failureCount = 0;
      openedAtMs = 0;
    },
    execute: <A, E, R>(effect: Effect.Effect<A, E, R>) =>
      Effect.suspend((): Effect.Effect<A, E | ClavisCircuitOpenError, R> => {
        maybeAdvanceFromOpen();
        if (state === 'open') {
          const retryAfterMs = Math.max(1, cooldownMs - (nowMs() - openedAtMs));
          return Effect.fail(
            new ClavisCircuitOpenError({
              breaker: options.name,
              retryAfterMs,
              message: `Circuit breaker "${options.name}" is open; retry after ${retryAfterMs}ms`,
            }),
          );
        }

        return Effect.tapError(
          Effect.tap(effect, () =>
            Effect.sync(() => {
              if (state === 'half_open') {
                const next = CircuitBreakerMachine.transition(state, 'probe_success', {
                  failureCount,
                  failureThreshold: threshold,
                });
                if (next.ok) {
                  state = next.to;
                  failureCount = next.context.failureCount;
                }
              } else {
                failureCount = 0;
              }
            }),
          ),
          () =>
            Effect.sync(() => {
              failureCount += 1;
              if (state === 'half_open') {
                const next = CircuitBreakerMachine.transition(state, 'probe_failure', {
                  failureCount,
                  failureThreshold: threshold,
                });
                if (next.ok) {
                  state = next.to;
                  openedAtMs = nowMs();
                }
              } else if (failureCount >= threshold) {
                const next = CircuitBreakerMachine.transition(state, 'trip', {
                  failureCount,
                  failureThreshold: threshold,
                });
                if (next.ok) {
                  state = next.to;
                  openedAtMs = nowMs();
                }
              }
            }),
        );
      }),
  };
}

// ------------------------------------------------------------------ Concurrency Bulkhead

export interface EffectBulkhead {
  readonly maxConcurrent: number;
  readonly maxWaiting: number;
  readonly activeCount: () => number;
  readonly waitingCount: () => number;
  readonly execute: <A, E, R>(
    effect: Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E | ClavisBackpressureError, R>;
}

/**
 * Effect Semaphore-backed concurrency bulkhead with bounded waiting queue.
 */
export function makeEffectBulkhead(
  maxConcurrent: number,
  maxWaiting = 32,
): EffectBulkhead {
  const cap = Math.max(1, maxConcurrent);
  const waitCap = Math.max(0, maxWaiting);
  const semaphore = Semaphore.makeUnsafe(cap);
  let active = 0;
  let waiting = 0;

  return {
    maxConcurrent: cap,
    maxWaiting: waitCap,
    activeCount: () => active,
    waitingCount: () => waiting,
    execute: <A, E, R>(effect: Effect.Effect<A, E, R>) =>
      Effect.suspend((): Effect.Effect<A, E | ClavisBackpressureError, R> => {
        if (active >= cap && waiting >= waitCap) {
          return Effect.fail(
            new ClavisBackpressureError({
              message: `Bulkhead saturated (active=${active}/${cap}, waiting=${waiting}/${waitCap})`,
              retryAfterMs: 250,
              queueDepth: waiting,
              capacity: waitCap,
            }),
          );
        }
        waiting += 1;
        return semaphore.withPermit(
          Effect.acquireUseRelease(
            Effect.sync(() => {
              waiting = Math.max(0, waiting - 1);
              active += 1;
            }),
            () => effect,
            () =>
              Effect.sync(() => {
                active = Math.max(0, active - 1);
              }),
          ),
        );
      }),
  };
}

// ------------------------------------------------------------------ Effect Saga

export interface EffectSagaStep<A = unknown, E = unknown, R = never> {
  readonly name: string;
  readonly run: Effect.Effect<A, E, R>;
  readonly compensate?: (result: A) => Effect.Effect<void, unknown, R>;
}

export interface EffectSagaResult {
  readonly workflowId: string;
  readonly completedSteps: readonly string[];
  readonly results: Readonly<Record<string, unknown>>;
}

/**
 * Execute an ordered list of Effect steps. If any step fails, run registered
 * `compensate` effects for all previously completed steps in strict LIFO order
 * before failing with `ClavisWorkflowError`.
 */
export function runEffectSaga<R = never>(
  workflowId: string,
  steps: readonly EffectSagaStep<any, any, R>[],
): Effect.Effect<EffectSagaResult, ClavisWorkflowError, R> {
  return Effect.gen(function* () {
    const completed: Array<{ step: EffectSagaStep<any, any, R>; value: unknown }> = [];
    const results: Record<string, unknown> = {};

    for (const step of steps) {
      const exit = yield* Effect.exit(step.run);
      if (exit._tag === 'Success') {
        completed.push({ step, value: exit.value });
        results[step.name] = exit.value;
      } else {
        let allCompensated = true;
        for (let i = completed.length - 1; i >= 0; i -= 1) {
          const item = completed[i]!;
          if (item.step.compensate) {
            const compExit = yield* Effect.exit(item.step.compensate(item.value));
            if (compExit._tag === 'Failure') {
              allCompensated = false;
            }
          }
        }
        return yield* Effect.fail(
          new ClavisWorkflowError({
            workflowId,
            step: step.name,
            compensated: allCompensated,
            message: `Saga "${workflowId}" failed at step "${step.name}"`,
            cause: exit.cause,
          }),
        );
      }
    }

    return {
      workflowId,
      completedSteps: completed.map((c) => c.step.name),
      results,
    };
  });
}
