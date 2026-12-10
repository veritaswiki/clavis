import type { MiddlewareHandler } from 'hono';
import {
  API_PREFIX,
  bytesToHex,
  createFeatureFlagEvaluator,
  parseFeatureFlagOverrides,
  randomBytes,
  redactObject,
  redactString,
  type FeatureFlagOverrides,
  type PriorityLane,
  type TrafficPlane,
  type WorkloadKind,
} from '@clavis/shared';
import { makeDefaultClavisLayer, type StructuredLogEntry } from '@clavis/shared/effect';
import type { AppEnv, StructuredLogger, WorkerRequestContext } from '../env';

const TRACEPARENT_LEN = 55;
const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const ALL_ZERO_TRACE = '0'.repeat(32);
const ALL_ZERO_SPAN = '0'.repeat(16);
const CONTROL_CHARS_RE = /[\r\n\x00-\x1f\x7f]/g;
const MAX_REQUEST_ID_LEN = 128;

const CONTROL_API_SUFFIXES = [
  '/health', '/auth', '/setup', '/security', '/audit', '/settings',
  '/cloudflare', '/oidc', '/bitwarden', '/alias-keys',
  '/gateway/kill-switch', '/gateway/approvals', '/gateway/webauthn',
  '/gateway/agents', '/gateway/credentials', '/gateway/policies',
  '/gateway/quotas', '/gateway/trust-windows',
] as const;

const CRITICAL_API_SUFFIXES = [
  '/health', '/auth', '/setup', '/security', '/gateway/kill-switch',
] as const;

const HIGH_DATA_API_SUFFIXES = ['/vault', '/identities', '/mail'] as const;

const CPU_API_SUFFIXES = [
  '/setup', '/auth/login', '/auth/change-password', '/auth/passkey',
  '/audit/verify', '/security/posture', '/mail/send',
] as const;

const hasApiPrefix = (path: string, suffixes: readonly string[]): boolean =>
  path.startsWith(API_PREFIX) && suffixes.some((s) => path.startsWith(s, API_PREFIX.length));

const sanitizeRequestId = (headerValue: string | undefined | null): string => {
  const cleaned = headerValue
    ? headerValue.replace(CONTROL_CHARS_RE, '').trim().slice(0, MAX_REQUEST_ID_LEN)
    : '';
  return cleaned.length > 0 ? cleaned : crypto.randomUUID();
};

const defaultLogSink = (entry: StructuredLogEntry): void => {
  if (entry.level === 'error') {
    console.error(JSON.stringify(entry));
  } else if (entry.level === 'warn') {
    console.warn(JSON.stringify(entry));
  }
};

export interface ParsedTraceContext {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId: string | null;
  readonly traceparent: string;
}

export function parseOrCreateTraceContext(headerValue: string | undefined | null): ParsedTraceContext {
  const spanId = bytesToHex(randomBytes(8));
  if (headerValue && !CONTROL_CHARS_RE.test(headerValue)) {
    const trimmed = headerValue.trim();
    if (trimmed.length === TRACEPARENT_LEN) {
      const match = TRACEPARENT_RE.exec(trimmed);
      if (match) {
        const traceId = match[1]!.toLowerCase();
        const parentSpanId = match[2]!.toLowerCase();
        const flags = match[3]!.toLowerCase();
        if (traceId !== ALL_ZERO_TRACE && parentSpanId !== ALL_ZERO_SPAN) {
          return { traceId, spanId, parentSpanId, traceparent: `00-${traceId}-${spanId}-${flags}` };
        }
      }
    }
  }
  const traceId = bytesToHex(randomBytes(16));
  return { traceId, spanId, parentSpanId: null, traceparent: `00-${traceId}-${spanId}-01` };
}

export interface TrafficClassification {
  readonly plane: TrafficPlane;
  readonly priority: PriorityLane;
  readonly workload: WorkloadKind;
}

export function classifyTraffic(method: string, path: string): TrafficClassification {
  const isHealthz = path === '/healthz';
  const isControl = isHealthz || hasApiPrefix(path, CONTROL_API_SUFFIXES);
  const plane: TrafficPlane = isControl ? 'control' : 'data';

  let priority: PriorityLane = 'normal';
  if (isHealthz || hasApiPrefix(path, CRITICAL_API_SUFFIXES)) {
    priority = 'critical';
  } else if (isControl || hasApiPrefix(path, HIGH_DATA_API_SUFFIXES)) {
    priority = 'high';
  } else if (
    path.startsWith('/notifications') ||
    path.startsWith('/api/sync') ||
    (method === 'GET' && path.startsWith('/assets/'))
  ) {
    priority = 'low';
  }

  const workload: WorkloadKind =
    hasApiPrefix(path, CPU_API_SUFFIXES) ||
    path === '/identity/connect/token' ||
    path === '/oauth/token'
      ? 'cpu'
      : 'io';

  return { plane, priority, workload };
}

export function createRedactedLogger(
  meta: { traceId: string; spanId: string; requestId: string; plane: TrafficPlane },
  sink: (entry: StructuredLogEntry) => void = defaultLogSink,
): StructuredLogger {
  const emit = (level: StructuredLogEntry['level'], message: string, fields?: Record<string, unknown>) => {
    const redactedFields = fields ? redactObject(fields) : {};
    sink({
      level,
      message: redactString(message),
      timestamp: new Date().toISOString(),
      fields: {
        ...redactedFields,
        traceId: meta.traceId,
        spanId: meta.spanId,
        requestId: meta.requestId,
        plane: meta.plane,
      },
    });
  };
  return {
    debug: (m, f) => emit('debug', m, f),
    info: (m, f) => emit('info', m, f),
    warn: (m, f) => emit('warn', m, f),
    error: (m, f) => emit('error', m, f),
  };
}

export function createWorkerRequestContext(options: {
  method: string;
  path: string;
  traceparentHeader?: string | null;
  requestIdHeader?: string | null;
  envFlagsRaw?: string;
  extraFlagOverrides?: FeatureFlagOverrides;
  logSink?: (entry: StructuredLogEntry) => void;
}): WorkerRequestContext {
  const trace = parseOrCreateTraceContext(options.traceparentHeader);
  const requestId = sanitizeRequestId(options.requestIdHeader);
  const { plane, priority, workload } = classifyTraffic(options.method, options.path);
  const mergedOverrides: FeatureFlagOverrides = {
    ...parseFeatureFlagOverrides(options.envFlagsRaw),
    ...(options.extraFlagOverrides ?? {}),
  };

  return {
    traceId: trace.traceId,
    spanId: trace.spanId,
    requestId,
    traceparent: trace.traceparent,
    plane,
    priority,
    workload,
    startedAtMs: Date.now(),
    logger: createRedactedLogger(
      { traceId: trace.traceId, spanId: trace.spanId, requestId, plane },
      options.logSink,
    ),
    flags: createFeatureFlagEvaluator(mergedOverrides),
    effectLayer: makeDefaultClavisLayer({
      flagOverrides: mergedOverrides,
      logSink: options.logSink,
    }),
  };
}

export const requestContextMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const reqCtx = createWorkerRequestContext({
    method: c.req.method,
    path: new URL(c.req.url).pathname,
    traceparentHeader: c.req.header('traceparent'),
    requestIdHeader: c.req.header('x-request-id'),
    envFlagsRaw: c.env?.CLAVIS_FEATURE_FLAGS,
  });
  c.set('requestContext', reqCtx);

  await next();

  if (c.req.header('upgrade')?.toLowerCase() !== 'websocket') {
    c.header('X-Request-Id', reqCtx.requestId);
    c.header('traceparent', reqCtx.traceparent);
    c.header('X-Clavis-Plane', reqCtx.plane);
  }
};
