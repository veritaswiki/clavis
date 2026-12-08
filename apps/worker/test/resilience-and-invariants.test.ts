import { runInDurableObject } from 'cloudflare:test';
import { Hono } from 'hono';
import { beforeEach, describe, expect, it } from 'vitest';
import { LockOrderViolationError } from '@clavis/shared';
import {
  CNSA2_SIG_ALGORITHM,
  generateHybridAuditSigningKeypair,
  PQ_HYBRID_SIG_ALGORITHM,
  verifyHybridAuditPayload,
} from '@clavis/shared/pq';
import type { AppEnv } from '../src/env';
import { ApprovalService } from '../src/durable/gateway/approvals';
import { evaluateWorkerAuthZ, makeWorkerAuthZLayer } from '../src/lib/authz-pdp';
import { createDoLockGuard, DOError, doRawFetch, withDoLock } from '../src/lib/do';
import { DoSql } from '../src/lib/do-sql';
import { EnvelopeWrapManager } from '../src/lib/kek-wrap';
import { classifyTraffic, requestContextMiddleware } from '../src/lib/request-context';
import {
  createTrafficControlMiddleware,
  WorkerTrafficController,
} from '../src/lib/traffic-control';
import { utf8 } from '@clavis/shared';
import { api, env, readJson, resetState, seedOwner, TEST_ORIGIN } from './helpers';

describe('Resilience (#22-#26), Invariants (#37-#40), AuthZ PDP (#10), FSM (#18), Anomaly (#13), & CNSA 2.0 (#17)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('exposes structured observability, planes, CNSA 2.0, admission stats, and flags on /api/v1/health', async () => {
    const res = await api('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.headers.get('x-clavis-plane')).toBe('control');
    expect(res.headers.get('traceparent')).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
    expect(res.headers.get('x-request-id')).toBeTruthy();

    const body = await readJson<{
      ok: boolean;
      traceId: string;
      planes: { current: string; supported: string[] };
      cnsa2: { suite: string; kemAlgorithm: string; sigAlgorithm: string };
      admission: { cpu: { maxConcurrent: number }; io: { maxConcurrent: number } };
      flags: Record<string, boolean>;
    }>(res);
    expect(body.ok).toBe(true);
    expect(body.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(body.planes).toEqual({ current: 'control', supported: ['control', 'data'] });
    expect(body.cnsa2.suite).toBe('NSA-CNSA-2.0');
    expect(body.cnsa2.kemAlgorithm).toBe('ECDH-P384+ML-KEM-1024');
    expect(body.cnsa2.sigAlgorithm).toBe('ECDSA-P384+ML-DSA-87');
    expect(body.admission.cpu.maxConcurrent).toBeGreaterThan(0);
    expect(body.admission.io.maxConcurrent).toBeGreaterThan(0);
    expect(body.flags.cnsa2_strict).toBe(true);
    expect(body.flags.chaos_fault_injection).toBeUndefined();
  });

  it('classifies control vs data plane, priority lanes, and CPU vs IO workloads accurately', () => {
    expect(classifyTraffic('POST', '/api/v1/auth/login')).toEqual({
      plane: 'control',
      priority: 'critical',
      workload: 'cpu',
    });
    expect(classifyTraffic('POST', '/api/v1/gateway/kill-switch')).toEqual({
      plane: 'control',
      priority: 'critical',
      workload: 'io',
    });
    expect(classifyTraffic('POST', '/api/v1/gateway/invoke')).toEqual({
      plane: 'data',
      priority: 'normal',
      workload: 'io',
    });
    expect(classifyTraffic('GET', '/api/sync')).toEqual({
      plane: 'data',
      priority: 'low',
      workload: 'io',
    });
  });

  it('sheds saturated data-plane traffic with 503/429 + Retry-After while reserving control-plane slots', async () => {
    const controller = new WorkerTrafficController({
      admission: {
        cpu: { maxConcurrent: 2, maxQueueDepth: 1, controlReservedSlots: 1 },
        io: { maxConcurrent: 2, maxQueueDepth: 1, controlReservedSlots: 1 },
      },
      controlRateLimiter: { initialLimit: 10, minLimit: 2, maxLimit: 10, targetLatencyMs: 500 },
      dataRateLimiter: { initialLimit: 10, minLimit: 1, maxLimit: 10, targetLatencyMs: 500 },
    });

    let releaseData!: () => void;
    const dataGate = new Promise<void>((resolve) => {
      releaseData = resolve;
    });

    const mini = new Hono<AppEnv>();
    mini.use('*', requestContextMiddleware);
    mini.use('*', createTrafficControlMiddleware(controller));
    mini.get('/api/v1/gateway/invoke', async (c) => {
      await dataGate;
      return c.json({ ok: true });
    });
    mini.get('/api/v1/security/posture', (c) => c.json({ ok: true, plane: 'control' }));

    // 1. Occupy the 1 data-plane slot + 1 queue slot
    const inFlight1 = mini.fetch(new Request(`${TEST_ORIGIN}/api/v1/gateway/invoke`), env);
    const inFlight2 = mini.fetch(new Request(`${TEST_ORIGIN}/api/v1/gateway/invoke`), env);
    // 2. Third data-plane request overflows bounded queue -> 503 + Retry-After
    const shedRes = await mini.fetch(new Request(`${TEST_ORIGIN}/api/v1/gateway/invoke`), env);
    expect(shedRes.status).toBe(503);
    expect(Number(shedRes.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);

    // 3. Control-plane request still succeeds immediately via reserved control slot!
    const controlRes = await mini.fetch(new Request(`${TEST_ORIGIN}/api/v1/security/posture`), env);
    expect(controlRes.status).toBe(200);

    releaseData();
    const [r1, r2] = await Promise.all([inFlight1, inFlight2]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);

    // 4. Adaptive rate limit triggers 429 + Retry-After when limit is 1
    const strictLimiter = new WorkerTrafficController({
      dataRateLimiter: { initialLimit: 1, minLimit: 1, maxLimit: 1, targetLatencyMs: 50 },
    });
    expect(strictLimiter.dataLimiter.tryAcquire()).toBe(true);
    const rateMini = new Hono<AppEnv>();
    rateMini.use('*', requestContextMiddleware);
    rateMini.use('*', createTrafficControlMiddleware(strictLimiter));
    rateMini.get('/api/v1/gateway/invoke', (c) => c.json({ ok: true }));
    const limitedRes = await rateMini.fetch(new Request(`${TEST_ORIGIN}/api/v1/gateway/invoke`), env);
    expect(limitedRes.status).toBe(429);
    expect(limitedRes.headers.get('retry-after')).toBeTruthy();
  });

  it('enforces CLAVIS_DO_LOCK_ORDER (deadlock freedom #38) and bounded DO deadlines (liveness #37)', async () => {
    const guard = createDoLockGuard();
    // Valid DAG order: AccountDO -> IdentityDO -> RealtimeDO
    const val = await withDoLock(guard, 'AccountDO', () =>
      withDoLock(guard, 'IdentityDO', () => withDoLock(guard, 'RealtimeDO', () => 'ok')),
    );
    expect(val).toBe('ok');

    // Invalid reverse order: GatewayDO -> AccountDO throws LockOrderViolationError
    await expect(
      withDoLock(guard, 'GatewayDO', () => withDoLock(guard, 'AccountDO', () => 'bad')),
    ).rejects.toThrow(LockOrderViolationError);

    // Re-entrant acquisition: AccountDO -> AccountDO throws LockOrderViolationError
    await expect(
      withDoLock(guard, 'AccountDO', () => withDoLock(guard, 'AccountDO', () => 'bad')),
    ).rejects.toThrow(LockOrderViolationError);

    // Bounded liveness timeout on hanging DO stub -> DOError(504, 'do_timeout')
    const hangingStub = {
      fetch: () => new Promise<Response>(() => {}),
    } as unknown as DurableObjectStub;
    await expect(doRawFetch(hangingStub, '/hang', { timeoutMs: 25 })).rejects.toMatchObject({
      name: 'DOError',
      status: 504,
      code: 'do_timeout',
    } satisfies Partial<DOError>);
  });

  it('enforces non-vacuous AuthZ PDP rules (#10, #40)', () => {
    expect(makeWorkerAuthZLayer()).toBeTruthy();
    // Empty roles must NEVER vacuously pass
    expect(
      evaluateWorkerAuthZ({
        principalId: 'web:tok-1',
        roles: [],
        action: 'flags:read',
        resource: 'flags',
      }),
    ).toEqual({ allowed: false, reason: 'empty_roles' });

    // Extension role denied on owner-only flags:write with structured reason
    expect(
      evaluateWorkerAuthZ({
        principalId: 'extension:tok-2',
        roles: ['extension'],
        action: 'flags:write',
        resource: 'flags',
      }),
    ).toEqual({ allowed: false, reason: 'web_scope_required' });

    // Owner allowed on flags:write
    expect(
      evaluateWorkerAuthZ({
        principalId: 'web:tok-1',
        roles: ['owner'],
        action: 'flags:write',
        resource: 'flags',
      }),
    ).toEqual({ allowed: true, reason: 'policy_granted' });

    // Empty requiredRoles in custom rule must NEVER vacuously pass
    expect(
      evaluateWorkerAuthZ(
        { principalId: 'web:tok-1', roles: ['owner'], action: 'custom:act', resource: 'custom' },
        [{ action: 'custom:act', resourcePrefix: 'custom', requiredRoles: [] }],
      ).allowed,
    ).toBe(false);
  });

  it('rejects illegal approval state transitions via ApprovalMachine (#18)', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_inst, state) => {
      const sql = new DoSql(state.storage.sql);
      const svc = new ApprovalService(sql, env, state.storage);
      const approvalId = crypto.randomUUID();
      const now = new Date().toISOString();
      const future = new Date(Date.now() + 60_000).toISOString();
      sql.exec(
        `INSERT INTO approval_requests (
          id, agent_id, agent_name, credential_id, service, tool_name,
          scope_summary, scope_digest, challenge, status,
          trust_window_minutes, verified_with_biometric, created_at, expires_at, resolved_at, consumed_at
        ) VALUES (?, 'agent-1', 'Agent', 'cred-1', 'stripe', 'http_request', 'GET /v1', NULL, 'ch-1', 'pending', NULL, 0, ?, ?, NULL, NULL)`,
        approvalId,
        now,
        future,
      );

      // Legal transition: pending -> refused (denied)
      const first = await svc.resolveApproval(approvalId, { decision: 'refuse' });
      expect(first.status).toBe(200);

      // Illegal transition: refused (terminal) -> approve must fail with 409
      const second = await svc.resolveApproval(approvalId, { decision: 'approve' });
      expect(second.status).toBe(409);
      const body = (await second.json()) as { error: { code: string; message: string } };
      expect(body.error.code).toBe('approval_already_resolved');
      expect(body.error.message).toContain('terminal state');
    });
  });

  it('detects auth-failure bursts via AccountAnomalyGuard (#13) and logs redacted anomaly audits', async () => {
    await seedOwner();
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));

    type AssessmentDto = { anomalous: boolean; score: number; findings: Array<{ code: string }> };
    let lastAssessment: AssessmentDto | null = null;
    for (let i = 0; i < 6; i += 1) {
      const res = await accountStub.fetch('https://clavis.internal/anomaly/observe', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          actorId: 'attacker-1',
          eventType: 'auth.login',
          outcome: 'failure',
          ip: '203.0.113.99',
          timestampMs: Date.now() + i * 100,
          config: { authFailureBurstThreshold: 5, alertThreshold: 30 },
        }),
      });
      expect(res.status).toBe(200);
      lastAssessment = (await res.json()) as AssessmentDto;
    }

    expect(lastAssessment?.anomalous).toBe(true);
    expect(lastAssessment?.findings.some((f) => f.code === 'auth_failure_burst')).toBe(true);

    // Verify redacted anomaly audit entry was recorded in audit_log
    const auditRows = await runInDurableObject(accountStub, (_inst, state) =>
      new DoSql(state.storage.sql).all<{ event: string; detail_json: string }>(
        "SELECT event, detail_json FROM audit_log WHERE event = 'security.anomaly_detected'",
      ),
    );
    expect(auditRows.length).toBeGreaterThanOrEqual(1);
    expect(auditRows[0]!.detail_json).not.toContain('203.0.113.99');
  });

  it('maintains backward compatibility with persisted v1 ML-DSA-65 audit keys alongside CNSA 2.0 (#17)', async () => {
    const { cookie } = await seedOwner();
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));

    // Seed a legacy v1 ECDSA-P256+ML-DSA-65 keypair into AccountDO.meta
    const legacyKp = await generateHybridAuditSigningKeypair();
    await runInDurableObject(accountStub, async (_inst, state) => {
      const db = new DoSql(state.storage.sql);
      const wrap = new EnvelopeWrapManager({
        metaTable: 'meta',
        managedMetaKey: 'audit_pq_signing_wrap_key_v1',
        domainSep: 'clavis:audit-pq-signing:v1',
        sql: db,
        storage: state.storage,
        label: 'audit PQ signing key',
        managedLabel: 'audit PQ signing',
      });
      const wrappedPriv = await wrap.wrapCombined(
        utf8(JSON.stringify(legacyKp.privateKey)),
        utf8(`clavis:audit-pq-signing-priv:v1:${legacyKp.keyId}`),
        env,
      );
      db.setMeta('meta', 'audit_pq_signing_pub_v1', JSON.stringify(legacyKp.publicKey));
      db.setMeta('meta', 'audit_pq_signing_key_v1', wrappedPriv);
    });

    // /api/v1/audit/verify still signs & verifies cleanly with the legacy v1 key
    const verifyRes = await api('/api/v1/audit/verify', { cookie });
    expect(verifyRes.status).toBe(200);
    const verified = await readJson<{
      verified: boolean;
      signatureAlgorithm: string;
      checkpoint: any;
      signature: any;
      publicKey: any;
    }>(verifyRes);
    expect(verified.verified).toBe(true);
    expect(verified.signatureAlgorithm).toBe(PQ_HYBRID_SIG_ALGORITHM);
    expect(verified.signatureAlgorithm).not.toBe(CNSA2_SIG_ALGORITHM);
    expect(
      await verifyHybridAuditPayload(verified.checkpoint, verified.signature, verified.publicKey),
    ).toBe(true);
  });
});
