import { Context, Effect, Layer } from 'effect';
import {
  InMemoryEventStore,
  type DomainEvent,
  type EventSnapshot,
  type EventStorePort,
} from '../event-sourcing';
import {
  createFeatureFlagEvaluator,
  type FeatureFlagEvaluation,
  type FeatureFlagEvaluationContext,
  type FeatureFlagKey,
  type FeatureFlagOverrides,
} from '../feature-flags';
import {
  redactHeaders,
  redactJson,
  redactObject,
  redactString,
  type RedactOptions,
} from '../redaction';
import {
  AdmissionController,
  BackpressureError,
  type AdmissionControllerConfig,
  type BulkheadStats,
  type PriorityLane,
  type TrafficPlane,
  type WorkloadKind,
} from '../resilience';
import { ClavisAuthZError, ClavisBackpressureError, ClavisStorageError } from './errors';

/**
 * Effect-TS Context.Service DI tags and composable Layers for Clavis core
 * services: Clock, Logger, Redactor, FeatureFlags, AdmissionControl,
 * AuthZPolicy, AuditSink, and EventStore.
 */

// ------------------------------------------------------------------ 1. Clock

export interface ClavisClockShape {
  readonly nowMs: () => Effect.Effect<number>;
  readonly nowIso: () => Effect.Effect<string>;
}

export class ClavisClock extends Context.Service<ClavisClock, ClavisClockShape>()(
  '@clavis/Clock',
) {}

export const ClavisClockLive = Layer.succeed(ClavisClock, {
  nowMs: () => Effect.sync(() => Date.now()),
  nowIso: () => Effect.sync(() => new Date().toISOString()),
});

export function makeTestClockLayer(initialMs: number): {
  layer: Layer.Layer<ClavisClock>;
  advance: (deltaMs: number) => void;
  set: (ms: number) => void;
} {
  let current = initialMs;
  const layer = Layer.succeed(ClavisClock, {
    nowMs: () => Effect.sync(() => current),
    nowIso: () => Effect.sync(() => new Date(current).toISOString()),
  });
  return {
    layer,
    advance: (deltaMs) => {
      current += deltaMs;
    },
    set: (ms) => {
      current = ms;
    },
  };
}

// ------------------------------------------------------------------ 2. Redactor

export interface ClavisRedactorShape {
  readonly redactString: (input: string, options?: RedactOptions) => string;
  readonly redactObject: <T>(value: T, options?: RedactOptions) => T;
  readonly redactJson: (rawJson: string, options?: RedactOptions) => string;
  readonly redactHeaders: (
    headers: Readonly<Record<string, string>>,
    options?: RedactOptions,
  ) => Record<string, string>;
}

export class ClavisRedactor extends Context.Service<ClavisRedactor, ClavisRedactorShape>()(
  '@clavis/Redactor',
) {}

export const ClavisRedactorLive = Layer.succeed(ClavisRedactor, {
  redactString,
  redactObject,
  redactJson,
  redactHeaders,
});

// ------------------------------------------------------------------ 3. Logger

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface StructuredLogEntry {
  readonly level: LogLevel;
  readonly message: string;
  readonly timestamp: string;
  readonly fields?: Readonly<Record<string, unknown>>;
}

export interface ClavisLoggerShape {
  readonly log: (
    level: LogLevel,
    message: string,
    fields?: Readonly<Record<string, unknown>>,
  ) => Effect.Effect<void>;
  readonly debug: (message: string, fields?: Readonly<Record<string, unknown>>) => Effect.Effect<void>;
  readonly info: (message: string, fields?: Readonly<Record<string, unknown>>) => Effect.Effect<void>;
  readonly warn: (message: string, fields?: Readonly<Record<string, unknown>>) => Effect.Effect<void>;
  readonly error: (message: string, fields?: Readonly<Record<string, unknown>>) => Effect.Effect<void>;
}

export class ClavisLogger extends Context.Service<ClavisLogger, ClavisLoggerShape>()(
  '@clavis/Logger',
) {}

export function makeLoggerLayer(
  sink: (entry: StructuredLogEntry) => void,
  redactOptions?: RedactOptions,
): Layer.Layer<ClavisLogger> {
  const emit = (
    level: LogLevel,
    message: string,
    fields?: Readonly<Record<string, unknown>>,
  ): Effect.Effect<void> =>
    Effect.sync(() => {
      sink({
        level,
        message: redactString(message, redactOptions),
        timestamp: new Date().toISOString(),
        ...(fields ? { fields: redactObject(fields, redactOptions) } : {}),
      });
    });

  return Layer.succeed(ClavisLogger, {
    log: emit,
    debug: (m, f) => emit('debug', m, f),
    info: (m, f) => emit('info', m, f),
    warn: (m, f) => emit('warn', m, f),
    error: (m, f) => emit('error', m, f),
  });
}

// ------------------------------------------------------------------ 4. FeatureFlags

export interface ClavisFeatureFlagsShape {
  readonly isEnabled: (
    key: FeatureFlagKey,
    context?: FeatureFlagEvaluationContext,
  ) => Effect.Effect<boolean>;
  readonly evaluate: (
    key: FeatureFlagKey,
    context?: FeatureFlagEvaluationContext,
  ) => Effect.Effect<FeatureFlagEvaluation>;
  readonly snapshot: (
    context?: FeatureFlagEvaluationContext,
  ) => Effect.Effect<Record<FeatureFlagKey, boolean>>;
}

export class ClavisFeatureFlags extends Context.Service<
  ClavisFeatureFlags,
  ClavisFeatureFlagsShape
>()('@clavis/FeatureFlags') {}

export function makeFeatureFlagsLayer(
  overrides?: FeatureFlagOverrides,
): Layer.Layer<ClavisFeatureFlags> {
  const evaluator = createFeatureFlagEvaluator(overrides);
  return Layer.succeed(ClavisFeatureFlags, {
    isEnabled: (key, ctx) => Effect.sync(() => evaluator.isEnabled(key, ctx)),
    evaluate: (key, ctx) => Effect.sync(() => evaluator.evaluate(key, ctx)),
    snapshot: (ctx) => Effect.sync(() => evaluator.snapshot(ctx)),
  });
}

// ------------------------------------------------------------------ 5. AdmissionControl

export interface ClavisAdmissionControlShape {
  readonly admit: <A, E, R>(
    kind: WorkloadKind,
    plane: TrafficPlane,
    lane: PriorityLane,
    effect: Effect.Effect<A, E, R>,
  ) => Effect.Effect<A, E | ClavisBackpressureError, R>;
  readonly stats: () => Effect.Effect<Record<WorkloadKind, BulkheadStats>>;
}

export class ClavisAdmissionControl extends Context.Service<
  ClavisAdmissionControl,
  ClavisAdmissionControlShape
>()('@clavis/AdmissionControl') {}

const DEFAULT_ADMISSION_CONFIG: AdmissionControllerConfig = {
  cpu: { maxConcurrent: 4, maxQueueDepth: 32, controlReservedSlots: 1 },
  io: { maxConcurrent: 32, maxQueueDepth: 128, controlReservedSlots: 4 },
};

export function makeAdmissionControlLayer(
  config: AdmissionControllerConfig = DEFAULT_ADMISSION_CONFIG,
): Layer.Layer<ClavisAdmissionControl> {
  const controller = new AdmissionController(config);
  return Layer.succeed(ClavisAdmissionControl, {
    admit: (kind, plane, lane, effect) =>
      Effect.flatMap(Effect.context<any>(), (ctx) =>
        Effect.tryPromise({
          try: () =>
            controller.admit(kind, plane, lane, () =>
              Effect.runPromise(Effect.provide(effect as Effect.Effect<any, any, never>, ctx)),
            ),
          catch: (err) => {
            if (err instanceof BackpressureError) {
              return new ClavisBackpressureError({
                message: err.message,
                retryAfterMs: err.retryAfterMs,
                queueDepth: err.queueDepth,
                capacity: err.capacity,
              });
            }
            return err as any;
          },
        }),
      ),
    stats: () => Effect.sync(() => controller.stats()),
  });
}

// ------------------------------------------------------------------ 6. AuthZPolicy

export interface AuthZRequest {
  readonly principalId: string;
  readonly roles: readonly string[];
  readonly action: string;
  readonly resource: string;
}

export interface AuthZDecision {
  readonly allowed: boolean;
  readonly reason: string;
}

export interface ClavisAuthZPolicyShape {
  readonly check: (request: AuthZRequest) => Effect.Effect<AuthZDecision>;
  readonly require: (request: AuthZRequest) => Effect.Effect<void, ClavisAuthZError>;
}

export class ClavisAuthZPolicy extends Context.Service<
  ClavisAuthZPolicy,
  ClavisAuthZPolicyShape
>()('@clavis/AuthZPolicy') {}

export function makeAuthZPolicyLayer(
  evaluator: (request: AuthZRequest) => AuthZDecision,
): Layer.Layer<ClavisAuthZPolicy> {
  return Layer.succeed(ClavisAuthZPolicy, {
    check: (req) => Effect.sync(() => evaluator(req)),
    require: (req) =>
      Effect.suspend(() => {
        const decision = evaluator(req);
        if (decision.allowed) return Effect.void;
        return Effect.fail(
          new ClavisAuthZError({
            message: `Access denied for "${req.action}" on "${req.resource}": ${decision.reason}`,
            action: req.action,
            resource: req.resource,
            reason: decision.reason,
          }),
        );
      }),
  });
}

// ------------------------------------------------------------------ 7. AuditSink

export interface AuditRecordInput {
  readonly event: string;
  readonly actor: string;
  readonly detail?: Readonly<Record<string, unknown>>;
  readonly traceId?: string;
}

export interface ClavisAuditSinkShape {
  readonly record: (entry: AuditRecordInput) => Effect.Effect<void, ClavisStorageError>;
}

export class ClavisAuditSink extends Context.Service<ClavisAuditSink, ClavisAuditSinkShape>()(
  '@clavis/AuditSink',
) {}

export function makeAuditSinkLayer(
  writer: (sanitized: AuditRecordInput) => Promise<void> | void,
): Layer.Layer<ClavisAuditSink> {
  return Layer.succeed(ClavisAuditSink, {
    record: (entry) =>
      Effect.tryPromise({
        try: async () => {
          const sanitized: AuditRecordInput = {
            ...entry,
            ...(entry.detail ? { detail: redactObject(entry.detail) } : {}),
          };
          await writer(sanitized);
        },
        catch: (cause) =>
          new ClavisStorageError({
            store: 'audit_sink',
            message: cause instanceof Error ? cause.message : String(cause),
            cause,
          }),
      }),
  });
}

// ------------------------------------------------------------------ 8. EventStore

export interface ClavisEventStoreShape {
  readonly append: (
    aggregateId: string,
    events: readonly Omit<DomainEvent, 'seq'>[],
    expectedSeq?: number,
  ) => Effect.Effect<readonly DomainEvent[], ClavisStorageError>;
  readonly readStream: (
    aggregateId: string,
    afterSeq?: number,
  ) => Effect.Effect<readonly DomainEvent[], ClavisStorageError>;
  readonly saveSnapshot: <TState>(
    snapshot: EventSnapshot<TState>,
  ) => Effect.Effect<void, ClavisStorageError>;
  readonly loadSnapshot: <TState>(
    aggregateId: string,
    projectionName: string,
  ) => Effect.Effect<EventSnapshot<TState> | null, ClavisStorageError>;
}

export class ClavisEventStore extends Context.Service<ClavisEventStore, ClavisEventStoreShape>()(
  '@clavis/EventStore',
) {}

export function makeEventStoreLayer(
  port: EventStorePort = new InMemoryEventStore(),
): Layer.Layer<ClavisEventStore> {
  const wrap = <A>(fn: () => Promise<A>): Effect.Effect<A, ClavisStorageError> =>
    Effect.tryPromise({
      try: fn,
      catch: (cause) =>
        new ClavisStorageError({
          store: 'event_store',
          message: cause instanceof Error ? cause.message : String(cause),
          cause,
        }),
    });

  return Layer.succeed(ClavisEventStore, {
    append: (aggId, events, expectedSeq) => wrap(() => port.append(aggId, events, expectedSeq)),
    readStream: (aggId, afterSeq) => wrap(() => port.readStream(aggId, afterSeq)),
    saveSnapshot: (snap) => wrap(() => port.saveSnapshot(snap)),
    loadSnapshot: (aggId, name) => wrap(() => port.loadSnapshot(aggId, name)),
  });
}

// ------------------------------------------------------------------ Composite Default Layer

export interface DefaultClavisLayerOptions {
  readonly flagOverrides?: FeatureFlagOverrides;
  readonly admissionConfig?: AdmissionControllerConfig;
  readonly logSink?: (entry: StructuredLogEntry) => void;
  readonly auditWriter?: (entry: AuditRecordInput) => Promise<void> | void;
  readonly authZ?: (request: AuthZRequest) => AuthZDecision;
  readonly eventStore?: EventStorePort;
}

export function makeDefaultClavisLayer(options: DefaultClavisLayerOptions = {}) {
  return Layer.mergeAll(
    ClavisClockLive,
    ClavisRedactorLive,
    makeLoggerLayer(options.logSink ?? (() => {})),
    makeFeatureFlagsLayer(options.flagOverrides),
    makeAdmissionControlLayer(options.admissionConfig),
    makeAuthZPolicyLayer(
      options.authZ ??
        ((req) =>
          req.roles.includes('owner') || req.roles.includes('admin')
            ? { allowed: true, reason: 'role_granted' }
            : { allowed: false, reason: 'missing_required_role' }),
    ),
    makeAuditSinkLayer(options.auditWriter ?? (() => {})),
    makeEventStoreLayer(options.eventStore),
  );
}
