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

/**
 * Request Context, W3C Trace Context (`traceparent`), PII-redacted structured
 * JSON logging, traffic classification, feature flag evaluator, and Effect-TS
 * DI Layer middleware for Clavis Worker.
 */

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const ALL_ZERO_TRACE = '0'.repeat(32);
const ALL_ZERO_SPAN = '0'.repeat(16);

export interface ParsedTraceContext {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId: string | null;
  readonly traceparent: string;
}

export function parseOrCreateTraceContext(headerValue: string | undefined | null): ParsedTraceContext {
  const spanId = bytesToHex(randomBytes(8));
  if (headerValue) {
    const match = TRACEPARENT_RE.exec(headerValue.trim());
    if (match) {
      const traceId = match[1]!.toLowerCase();
      const parentSpanId = match[2]!.toLowerCase();
      const flags = match[3]!.toLowerCase();
      if (traceId !== ALL_ZERO_TRACE && parentSpanId !== ALL_ZERO_SPAN) {
        return {
          traceId,
          spanId,
          parentSpanId,
          traceparent: `00-${traceId}-${spanId}-${flags}`,
        };
      }
    }
  }
  const traceId = bytesToHex(randomBytes(16));
  return {
    traceId,
    spanId,
    parentSpanId: null,
    traceparent: `00-${traceId}-${spanId}-01`,
  };
}

export interface TrafficClassification {
  readonly plane: TrafficPlane;
  readonly priority: PriorityLane;
  readonly workload: WorkloadKind;
}

const CONTROL_API_PREFIXES = [
  `${API_PREFIX}/health`,
  `${API_PREFIX}/auth`,
  `${API_PREFIX}/setup`,
  `${API_PREFIX}/security`,
  `${API_PREFIX}/audit`,
  `${API_PREFIX}/settings`,
  `${API_PREFIX}/cloudflare`,
  `${API_PREFIX}/oidc`,
  `${API_PREFIX}/bitwarden`,
  `${API_PREFIX}/alias-keys`,
  `${API_PREFIX}/gateway/kill-switch`,
  `${API_PREFIX}/gateway/approvals`,
  `${API_PREFIX}/gateway/webauthn`,
  `${API_PREFIX}/gateway/agents`,
  `${API_PREFIX}/gateway/credentials`,
  `${API_PREFIX}/gateway/policies`,
  `${API_PREFIX}/gateway/quotas`,
  `${API_PREFIX}/gateway/trust-windows`,
] as const;

const CRITICAL_API_PREFIXES = [
  `${API_PREFIX}/health`,
  `${API_PREFIX}/auth`,
  `${API_PREFIX}/setup`,
  `${API_PREFIX}/security`,
  `${API_PREFIX}/gateway/kill-switch`,
] as const;

const HIGH_DATA_API_PREFIXES = [
  `${API_PREFIX}/vault`,
  `${API_PREFIX}/identities`,
  `${API_PREFIX}/mail`,
] as const;

const CPU_API_PREFIXES = [
  `${API_PREFIX}/setup`,
  `${API_PREFIX}/auth/login`,
  `${API_PREFIX}/auth/change-password`,
  `${API_PREFIX}/auth/passkey`,
  `${API_PREFIX}/audit/verify`,
  `${API_PREFIX}/security/posture`,
  `${API_PREFIX}/mail/send`,
] as const;

/**
 * Classify incoming HTTP requests into Control vs Data plane, Priority lane,
 * and CPU vs I/O workload kind.
 */
export function classifyTraffic(method: string, path: string): TrafficClassification {
  const isControl =
    path === '/healthz' || CONTROL_API_PREFIXES.some((prefix) => path.startsWith(prefix));

  const plane: TrafficPlane = isControl ? 'control' : 'data';

  let priority: PriorityLane = 'normal';
  if (path === '/healthz' || CRITICAL_API_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    priority = 'critical';
  } else if (isControl || HIGH_DATA_API_PREFIXES.some((prefix) => path.startsWith(prefix))) {
    priority = 'high';
  } else if (
    path.startsWith('/notifications') ||
    path.startsWith('/api/sync') ||
    (method === 'GET' && path.startsWith('/assets/'))
  ) {
    priority = 'low';
  }

  const isCpu =
    CPU_API_PREFIXES.some((prefix) => path.startsWith(prefix)) ||
    path === '/identity/connect/token' ||
    path === '/oauth/token';

  const workload: WorkloadKind = isCpu ? 'cpu' : 'io';

  return { plane, priority, workload };
}

export function createRedactedLogger(
  meta: { traceId: string; spanId: string; requestId: string; plane: TrafficPlane },
  sink: (entry: StructuredLogEntry) => void = (entry) => {
    if (entry.level === 'error') {
      console.error(JSON.stringify(entry));
    } else if (entry.level === 'warn') {
      console.warn(JSON.stringify(entry));
    }
  },
): StructuredLogger {
  const emit = (level: StructuredLogEntry['level'], message: string, fields?: Record<string, unknown>) => {
    const redactedFields = fields ? redactObject(fields) : {};
    sink({
      level,
      message: redactString(message),
      timestamp: new Date().toISOString(),
      fields: {
        traceId: meta.traceId,
        spanId: meta.spanId,
        requestId: meta.requestId,
        plane: meta.plane,
        ...redactedFields,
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
  const requestId =
    options.requestIdHeader && options.requestIdHeader.trim().length > 0
      ? options.requestIdHeader.trim().slice(0, 128)
      : crypto.randomUUID();
  const classification = classifyTraffic(options.method, options.path);
  const envOverrides = parseFeatureFlagOverrides(options.envFlagsRaw);
  const mergedOverrides: FeatureFlagOverrides = {
    ...envOverrides,
    ...(options.extraFlagOverrides ?? {}),
  };
  const flags = createFeatureFlagEvaluator(mergedOverrides);
  const logger = createRedactedLogger(
    {
      traceId: trace.traceId,
      spanId: trace.spanId,
      requestId,
      plane: classification.plane,
    },
    options.logSink,
  );
  const effectLayer = makeDefaultClavisLayer({
    flagOverrides: mergedOverrides,
    logSink: options.logSink,
  });

  return {
    traceId: trace.traceId,
    spanId: trace.spanId,
    requestId,
    traceparent: trace.traceparent,
    plane: classification.plane,
    priority: classification.priority,
    workload: classification.workload,
    startedAtMs: Date.now(),
    logger,
    flags,
    effectLayer,
  };
}

/**
 * Hono middleware initializing W3C `traceparent`, `X-Request-Id`, redacted
 * structured logger, traffic classification, feature flag evaluator, and
 * Effect-TS DI Layer on every request.
 */
export const requestContextMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const path = new URL(c.req.url).pathname;
  const reqCtx = createWorkerRequestContext({
    method: c.req.method,
    path,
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
