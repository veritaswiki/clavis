import { beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../src/app';
import { parseChaosDirective } from '../src/lib/chaos';
import type { Env } from '../src/env';
import { TEST_ORIGIN, env, resetState } from './helpers';

describe('Chaos Engineering (#12), W3C Trace Context (#7), & PII Error Redaction (#14)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('parses JSON and shorthand X-Clavis-Chaos directives safely', () => {
    expect(parseChaosDirective('latency:120')).toEqual({
      kind: 'latency',
      delayMs: 120,
      rate: 1,
    });
    expect(parseChaosDirective('error:502')).toEqual({
      kind: 'error',
      status: 502,
      rate: 1,
    });
    expect(parseChaosDirective('storage_failure')).toEqual({
      kind: 'storage_failure',
      rate: 1,
    });
    expect(parseChaosDirective('{"kind":"partial_write","pathPrefix":"/api/v1/"}')).toMatchObject({
      kind: 'partial_write',
      pathPrefix: '/api/v1/',
      rate: 1,
    });
    expect(parseChaosDirective('invalid-directive')).toBeNull();
  });

  it('strictly disables chaos fault injection by default and fails closed in production', async () => {
    const app = createApp();

    // 1. Default env (flag off): chaos header is ignored
    const defaultRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: { 'x-clavis-chaos': 'error:503' },
      }),
      env,
    );
    expect(defaultRes.status).toBe(200);
    expect(defaultRes.headers.get('x-clavis-chaos-injected')).toBeNull();

    // 2. Production env with flag enabled: STILL fails closed!
    const prodEnv: Env = {
      ...env,
      ENVIRONMENT: 'production',
      CLAVIS_FEATURE_FLAGS: JSON.stringify({ chaos_fault_injection: true }),
    };
    const prodRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: { 'x-clavis-chaos': 'error:503' },
      }),
      prodEnv,
    );
    expect(prodRes.status).toBe(200);
    expect(prodRes.headers.get('x-clavis-chaos-injected')).toBeNull();
  });

  it('injects latency, error, storage_failure, and partial_write faults when gated flag is enabled in dev/test', async () => {
    const app = createApp();
    const chaosEnv: Env = {
      ...env,
      ENVIRONMENT: 'test',
      CLAVIS_FEATURE_FLAGS: JSON.stringify({ chaos_fault_injection: true }),
    };

    // 1. Latency injection + W3C traceparent propagation
    const incomingTraceId = '4bf92f3577b34da6a3ce929d0e0e4736';
    const latencyRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: {
          'x-clavis-chaos': 'latency:15',
          traceparent: `00-${incomingTraceId}-00f067aa0ba902b7-01`,
          'x-request-id': 'req-chaos-latency-1',
        },
      }),
      chaosEnv,
    );
    expect(latencyRes.status).toBe(200);
    expect(latencyRes.headers.get('x-clavis-chaos-injected')).toBe('latency:15');
    expect(latencyRes.headers.get('x-request-id')).toBe('req-chaos-latency-1');
    expect(latencyRes.headers.get('traceparent')).toMatch(new RegExp(`^00-${incomingTraceId}-[0-9a-f]{16}-01$`));

    // 2. Error injection
    const errRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: { 'x-clavis-chaos': JSON.stringify({ kind: 'error', status: 502, code: 'chaos_502' }) },
      }),
      chaosEnv,
    );
    expect(errRes.status).toBe(502);
    expect(errRes.headers.get('x-clavis-chaos-injected')).toBe('error:502');
    const errBody = (await errRes.json()) as { error: { code: string } };
    expect(errBody.error.code).toBe('chaos_502');

    // 3. Storage failure injection -> DOError handled by app.onError with traceId + redaction
    const syntheticApiKey = ['sk', 'live', '1234567890abcdef1234567890'].join('_');
    const storageRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: {
          'x-clavis-chaos': JSON.stringify({
            kind: 'storage_failure',
            status: 503,
            message: `DO failed for Bearer ${syntheticApiKey}`,
          }),
        },
      }),
      chaosEnv,
    );
    expect(storageRes.status).toBe(503);
    const storageText = await storageRes.text();
    expect(storageText).not.toContain(syntheticApiKey);
    const storageBody = JSON.parse(storageText) as {
      error: { code: string; details?: { traceId?: string } };
    };
    expect(storageBody.error.code).toBe('chaos_storage_failure');
    expect(storageBody.error.details?.traceId).toMatch(/^[0-9a-f]{32}$/);

    // 4. Partial write injection -> caught by app.onError as 500 internal_error with traceId
    const partialRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/health`, {
        headers: { 'x-clavis-chaos': 'partial_write' },
      }),
      chaosEnv,
    );
    expect(partialRes.status).toBe(500);
    const partialBody = (await partialRes.json()) as {
      error: { code: string; details?: { traceId?: string } };
    };
    expect(partialBody.error.code).toBe('internal_error');
    expect(partialBody.error.details?.traceId).toMatch(/^[0-9a-f]{32}$/);
  });
});
