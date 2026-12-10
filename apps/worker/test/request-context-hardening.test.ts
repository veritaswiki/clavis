import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import {
  API_PREFIX,
  createFeatureFlagEvaluator,
  parseFeatureFlagOverrides,
  type FeatureFlagOverrides,
} from '@clavis/shared';
import type { StructuredLogEntry } from '@clavis/shared/effect';
import type { AppEnv } from '../src/env';
import {
  classifyTraffic,
  createRedactedLogger,
  createWorkerRequestContext,
  parseOrCreateTraceContext,
  requestContextMiddleware,
} from '../src/lib/request-context';

vi.mock('@clavis/shared', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@clavis/shared')>();
  return {
    ...actual,
    parseFeatureFlagOverrides: vi.fn(actual.parseFeatureFlagOverrides),
    createFeatureFlagEvaluator: vi.fn(actual.createFeatureFlagEvaluator),
  };
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX16_RE = /^[0-9a-f]{16}$/;

describe('parseOrCreateTraceContext', () => {
  it('parses valid uppercase traceparent, normalizes to lowercase, and preserves flags', () => {
    const traceIdUpper = '4BF92F3577B34DA6A3CE929D0E0E4736';
    const parentSpanUpper = '00F067AA0BA902B7';
    const result = parseOrCreateTraceContext(` 00-${traceIdUpper}-${parentSpanUpper}-0A `);

    expect(result.traceId).toBe(traceIdUpper.toLowerCase());
    expect(result.parentSpanId).toBe(parentSpanUpper.toLowerCase());
    expect(result.spanId).toMatch(HEX16_RE);
    expect(result.spanId).not.toBe(result.parentSpanId);
    expect(result.traceparent).toBe(`00-${traceIdUpper.toLowerCase()}-${result.spanId}-0a`);
  });

  it.each([
    ['all-zero traceId', `00-${'0'.repeat(32)}-00f067aa0ba902b7-01`],
    ['all-zero parentSpanId', `00-4bf92f3577b34da6a3ce929d0e0e4736-${'0'.repeat(16)}-01`],
    ['invalid version 01', '01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'],
    ['non-hex characters', '00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01'],
    ['trailing CRLF', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n'],
    ['control char prefix', '\x0000-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'],
    ['truncated string', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7'],
    ['oversized string', '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra'],
    ['malformed string', 'not-a-traceparent'],
    ['null', null],
    ['undefined', undefined],
  ])('generates a fresh trace context when given %s', (_label, input) => {
    const result = parseOrCreateTraceContext(input);

    expect(result.traceId).toMatch(HEX32_RE);
    expect(result.traceId).not.toBe('0'.repeat(32));
    expect(result.spanId).toMatch(HEX16_RE);
    expect(result.spanId).not.toBe('0'.repeat(16));
    expect(result.parentSpanId).toBeNull();
    expect(result.traceparent).toBe(`00-${result.traceId}-${result.spanId}-01`);
  });
});

describe('classifyTraffic', () => {
  it.each([
    ['GET', '/healthz', { plane: 'control', priority: 'critical', workload: 'io' }],
    ['POST', `${API_PREFIX}/auth/login`, { plane: 'control', priority: 'critical', workload: 'cpu' }],
    ['POST', `${API_PREFIX}/gateway/kill-switch`, { plane: 'control', priority: 'critical', workload: 'io' }],
    ['PATCH', `${API_PREFIX}/settings/otp-forwarding`, { plane: 'control', priority: 'high', workload: 'io' }],
    ['GET', `${API_PREFIX}/vault`, { plane: 'data', priority: 'high', workload: 'io' }],
    ['GET', `${API_PREFIX}/mail`, { plane: 'data', priority: 'high', workload: 'io' }],
    ['POST', `${API_PREFIX}/gateway/invoke`, { plane: 'data', priority: 'normal', workload: 'io' }],
    ['GET', '/notifications/x', { plane: 'data', priority: 'low', workload: 'io' }],
    ['GET', '/api/sync', { plane: 'data', priority: 'low', workload: 'io' }],
    ['GET', '/assets/app.js', { plane: 'data', priority: 'low', workload: 'io' }],
    ['POST', '/assets/app.js', { plane: 'data', priority: 'normal', workload: 'io' }],
    ['POST', '/identity/connect/token', { plane: 'data', priority: 'normal', workload: 'cpu' }],
    ['POST', '/oauth/token', { plane: 'data', priority: 'normal', workload: 'cpu' }],
  ] as const)('classifies %s %s accurately', (method, path, expected) => {
    expect(classifyTraffic(method, path)).toEqual(expected);
  });
});

describe('createRedactedLogger', () => {
  const authoritativeMeta = {
    traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
    spanId: '00f067aa0ba902b7',
    requestId: 'req-authoritative-1',
    plane: 'control' as const,
  };

  it('redacts secrets in message and fields while preventing trace metadata spoofing', () => {
    const entries: StructuredLogEntry[] = [];
    const logger = createRedactedLogger(authoritativeMeta, (entry) => entries.push(entry));

    const syntheticCredential = ['example', 'cred', '0123456789abcdef0123456789abcdef'].join('_');
    const authScheme = ['Bear', 'er'].join('');
    logger.info(`Authorization: ${authScheme} ${syntheticCredential}`, {
      traceId: 'spoofed-trace',
      spanId: 'spoofed-span',
      requestId: 'spoofed-req',
      plane: 'data',
      password: 'super-secret-password-value',
      token: 'tok_secret_value_9876543210',
      safe: 'retained',
    });

    expect(entries).toHaveLength(1);
    const entry = entries[0]!;
    expect(entry.message).not.toContain(syntheticCredential);
    expect(JSON.stringify(entry.fields)).not.toContain('super-secret-password-value');
    expect(JSON.stringify(entry.fields)).not.toContain('tok_secret_value_9876543210');
    expect(entry.fields).toMatchObject({
      traceId: authoritativeMeta.traceId,
      spanId: authoritativeMeta.spanId,
      requestId: authoritativeMeta.requestId,
      plane: authoritativeMeta.plane,
      safe: 'retained',
    });
  });

  it('invokes all four log levels', () => {
    const entries: StructuredLogEntry[] = [];
    const logger = createRedactedLogger(authoritativeMeta, (entry) => entries.push(entry));

    logger.debug('d');
    logger.info('i');
    logger.warn('w');
    logger.error('e');

    expect(entries.map((entry) => entry.level)).toEqual(['debug', 'info', 'warn', 'error']);
  });
});

describe('createWorkerRequestContext & requestContextMiddleware', () => {
  it('strips CRLF and control characters from requestIdHeader and falls back to UUID when empty', () => {
    const stripped = createWorkerRequestContext({
      method: 'GET',
      path: '/healthz',
      requestIdHeader: '  req-42\r\nX-Injected: evil\x00\x1f\x7f  ',
    });
    expect(stripped.requestId).toBe('req-42X-Injected: evil');
    expect(stripped.requestId).not.toMatch(/[\r\n\x00-\x1f\x7f]/);

    const fallback = createWorkerRequestContext({
      method: 'GET',
      path: '/healthz',
      requestIdHeader: '\r\n\x00\x1f\x7f   ',
    });
    expect(fallback.requestId).toMatch(UUID_RE);
  });

  it('truncates valid X-Request-Id to 128 characters', () => {
    const longId = 'a'.repeat(200);
    const ctx = createWorkerRequestContext({
      method: 'GET',
      path: '/healthz',
      requestIdHeader: longId,
    });
    expect(ctx.requestId).toHaveLength(128);
    expect(ctx.requestId).toBe('a'.repeat(128));
  });

  it('gives extraFlagOverrides precedence over envFlagsRaw', () => {
    const envParsed = { envOnlyFlag: true, sharedFlag: false } as unknown as FeatureFlagOverrides;
    const extraOverrides = { sharedFlag: true } as unknown as FeatureFlagOverrides;

    vi.mocked(parseFeatureFlagOverrides).mockReturnValueOnce(envParsed);
    vi.mocked(createFeatureFlagEvaluator).mockClear();

    createWorkerRequestContext({
      method: 'GET',
      path: '/healthz',
      envFlagsRaw: 'envOnlyFlag=true,sharedFlag=false',
      extraFlagOverrides: extraOverrides,
    });

    expect(parseFeatureFlagOverrides).toHaveBeenCalledWith('envOnlyFlag=true,sharedFlag=false');
    expect(createFeatureFlagEvaluator).toHaveBeenCalledWith(
      expect.objectContaining({ envOnlyFlag: true, sharedFlag: true }),
    );
  });

  it('sets correlation response headers on HTTP requests and skips them for websocket upgrades', async () => {
    const app = new Hono<AppEnv>();
    app.use('*', requestContextMiddleware);
    app.get(`${API_PREFIX}/vault`, (c) => {
      const reqCtx = c.get('requestContext');
      return c.json({ requestId: reqCtx.requestId, traceparent: reqCtx.traceparent, plane: reqCtx.plane });
    });

    const oversizedId = 'b'.repeat(160);
    const httpRes = await app.request(`https://example.com${API_PREFIX}/vault`, {
      headers: { 'x-request-id': oversizedId },
    });
    expect(httpRes.status).toBe(200);
    expect(httpRes.headers.get('X-Request-Id')).toBe('b'.repeat(128));
    expect(httpRes.headers.get('traceparent')).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
    expect(httpRes.headers.get('X-Clavis-Plane')).toBe('data');

    const wsRes = await app.request(`https://example.com${API_PREFIX}/vault`, {
      headers: { upgrade: 'WebSocket', 'x-request-id': 'ws-req-1' },
    });
    expect(wsRes.status).toBe(200);
    expect(wsRes.headers.get('X-Request-Id')).toBeNull();
    expect(wsRes.headers.get('traceparent')).toBeNull();
    expect(wsRes.headers.get('X-Clavis-Plane')).toBeNull();
  });
});
