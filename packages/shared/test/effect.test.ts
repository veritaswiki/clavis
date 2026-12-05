import { Effect, Exit, Layer } from 'effect';
import { describe, expect, it } from 'vitest';
import {
  ClavisAdmissionControl,
  ClavisAuditSink,
  ClavisAuthZPolicy,
  ClavisClock,
  ClavisEventStore,
  ClavisFeatureFlags,
  ClavisLogger,
  ClavisRedactor,
  ClavisUpstreamError,
  makeDefaultClavisLayer,
  makeEffectBulkhead,
  makeEffectCircuitBreaker,
  makeTestClockLayer,
  runEffectSaga,
  withBoundedTimeout,
  withRetryBackoff,
  type AuditRecordInput,
  type StructuredLogEntry,
} from '../src/effect';

describe('@clavis/shared/effect DI services and composable combinators', () => {
  it('wires Clock, Redactor, Logger, FeatureFlags, AuthZPolicy, AuditSink, AdmissionControl, and EventStore via Layers', async () => {
    const logs: StructuredLogEntry[] = [];
    const audits: AuditRecordInput[] = [];
    const testClock = makeTestClockLayer(1_700_000_000_000);

    const appLayer = Layer.merge(
      makeDefaultClavisLayer({
        flagOverrides: { chaos_fault_injection: true, cnsa2_strict: { killSwitch: true } },
        logSink: (entry) => logs.push(entry),
        auditWriter: (entry) => {
          audits.push(entry);
        },
      }),
      testClock.layer,
    );

    const program = Effect.gen(function* () {
      const clock = yield* ClavisClock;
      const logger = yield* ClavisLogger;
      const redactor = yield* ClavisRedactor;
      const flags = yield* ClavisFeatureFlags;
      const authz = yield* ClavisAuthZPolicy;
      const audit = yield* ClavisAuditSink;
      const admission = yield* ClavisAdmissionControl;
      const store = yield* ClavisEventStore;

      const t0 = yield* clock.nowMs();
      testClock.advance(500);
      const t1 = yield* clock.nowMs();

      yield* logger.info('Login for alice@example.com with Bearer secret-token-12345', {
        password: 'super-secret-password',
        safe: 'ok',
      });

      const chaosOn = yield* flags.isEnabled('chaos_fault_injection');
      const cnsaOn = yield* flags.isEnabled('cnsa2_strict');

      yield* authz.require({
        principalId: 'u1',
        roles: ['owner'],
        action: 'vault.read',
        resource: 'vault:default',
      });

      yield* audit.record({
        event: 'vault.read',
        actor: 'owner',
        detail: { apiKey: 'sk-proj-abcdefghijklmnopqrstuvwxyz1234', itemCount: 2 },
      });

      const admitted = yield* admission.admit(
        'io',
        'control',
        'critical',
        Effect.succeed('admitted-ok'),
      );

      yield* store.append('agg-1', [
        {
          id: 'ev-1',
          aggregateId: 'agg-1',
          aggregateType: 'vault',
          type: 'VaultCreated',
          schemaVersion: 1,
          timestamp: yield* clock.nowIso(),
          payload: { name: 'primary' },
        },
      ]);
      const stream = yield* store.readStream('agg-1');

      return {
        deltaMs: t1 - t0,
        chaosOn,
        cnsaOn,
        admitted,
        streamLen: stream.length,
        redacted: redactor.redactString('contact bob@clavis.dev'),
      };
    });

    const res = await Effect.runPromise(Effect.provide(program, appLayer));
    expect(res.deltaMs).toBe(500);
    expect(res.chaosOn).toBe(true);
    expect(res.cnsaOn).toBe(false);
    expect(res.admitted).toBe('admitted-ok');
    expect(res.streamLen).toBe(1);
    expect(res.redacted).toBe('contact [REDACTED]');

    // Logger & AuditSink auto-redact PII & secrets
    expect(logs[0]?.message).not.toContain('alice@example.com');
    expect(logs[0]?.message).not.toContain('secret-token-12345');
    expect(logs[0]?.fields?.password).toBe('[REDACTED]');
    expect(audits[0]?.detail?.apiKey).toBe('[REDACTED]');
    expect(audits[0]?.detail?.itemCount).toBe(2);
  });

  it('rejects unauthorized requests with tagged ClavisAuthZError', async () => {
    const layer = makeDefaultClavisLayer();
    const prog = Effect.gen(function* () {
      const authz = yield* ClavisAuthZPolicy;
      return yield* authz.require({
        principalId: 'guest',
        roles: ['viewer'],
        action: 'gateway.kill',
        resource: 'gateway',
      });
    });

    const exit = await Effect.runPromiseExit(Effect.provide(prog, layer));
    expect(Exit.isFailure(exit)).toBe(true);
  });

  it('enforces bounded timeout and retry backoff combinators', async () => {
    const slow = Effect.sleep('200 millis').pipe(withBoundedTimeout(25, 'slow-op'));
    const slowExit = await Effect.runPromiseExit(slow);
    expect(Exit.isFailure(slowExit)).toBe(true);

    let attempts = 0;
    const flaky = Effect.suspend(() => {
      attempts += 1;
      if (attempts < 3) {
        return Effect.fail(
          new ClavisUpstreamError({ service: 'gemini', status: 503, message: 'transient' }),
        );
      }
      return Effect.succeed('recovered');
    }).pipe(withRetryBackoff({ maxRetries: 3, baseDelayMs: 5, maxDelayMs: 20, jitter: false }));

    const recovered = await Effect.runPromise(flaky);
    expect(recovered).toBe('recovered');
    expect(attempts).toBe(3);
  });

  it('opens circuit breaker after threshold and recovers via half_open probe', async () => {
    let now = 1_000;
    const breaker = makeEffectCircuitBreaker({
      name: 'upstream-api',
      failureThreshold: 2,
      cooldownMs: 500,
      nowMs: () => now,
    });

    const failFx = Effect.fail(new ClavisUpstreamError({ service: 'x', message: 'boom' }));
    await Effect.runPromiseExit(breaker.execute(failFx));
    expect(breaker.state()).toBe('closed');
    await Effect.runPromiseExit(breaker.execute(failFx));
    expect(breaker.state()).toBe('open');

    // Calls while open fail fast with ClavisCircuitOpenError
    const openExit = await Effect.runPromiseExit(breaker.execute(Effect.succeed('nope')));
    expect(Exit.isFailure(openExit)).toBe(true);

    // After cooldown, half_open probe succeeds and closes circuit
    now += 600;
    expect(breaker.state()).toBe('half_open');
    const ok = await Effect.runPromise(breaker.execute(Effect.succeed('healthy')));
    expect(ok).toBe('healthy');
    expect(breaker.state()).toBe('closed');
  });

  it('enforces bulkhead concurrency cap and runs LIFO saga compensation on failure', async () => {
    const bulkhead = makeEffectBulkhead(1, 0);
    let releaseFirst!: () => void;
    const blocker = new Promise<string>((r) => {
      releaseFirst = () => r('first');
    });

    const p1 = Effect.runPromise(bulkhead.execute(Effect.promise(() => blocker)));
    // Wait a microtask so p1 acquires the permit
    await Promise.resolve();
    const p2Exit = await Effect.runPromiseExit(bulkhead.execute(Effect.succeed('second')));
    expect(Exit.isFailure(p2Exit)).toBe(true);
    releaseFirst();
    expect(await p1).toBe('first');

    const compensated: string[] = [];
    const sagaExit = await Effect.runPromiseExit(
      runEffectSaga('provision-1', [
        {
          name: 'step-a',
          run: Effect.succeed('res-a'),
          compensate: (v) => Effect.sync(() => { compensated.push(`undo:${v}`); }),
        },
        {
          name: 'step-b',
          run: Effect.succeed('res-b'),
          compensate: (v) => Effect.sync(() => { compensated.push(`undo:${v}`); }),
        },
        {
          name: 'step-c',
          run: Effect.fail(new Error('step-c-boom')),
        },
      ]),
    );
    expect(Exit.isFailure(sagaExit)).toBe(true);
    expect(compensated).toEqual(['undo:res-b', 'undo:res-a']);
  });
});
