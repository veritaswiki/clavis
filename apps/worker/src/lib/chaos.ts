import type { MiddlewareHandler } from 'hono';
import type { AppEnv, Env } from '../env';
import { DOError } from './do';
import { errorBody } from './http';

/**
 * Gated Chaos Engineering fault injection layer (#12).
 *
 * Safety invariant: fault injection is STRICTLY disabled unless:
 * 1. `chaos_fault_injection` feature flag is explicitly enabled, AND
 * 2. `env.ENVIRONMENT !== 'production'` (fail-closed in production).
 */

export type ChaosFaultKind = 'latency' | 'error' | 'storage_failure' | 'partial_write';

export interface ChaosDirective {
  readonly kind: ChaosFaultKind;
  readonly delayMs?: number;
  readonly status?: number;
  readonly code?: string;
  readonly message?: string;
  readonly pathPrefix?: string;
  /** Probability 0..1 of injecting the fault (default `1`). */
  readonly rate?: number;
}

export class ChaosPartialWriteError extends Error {
  readonly code = 'chaos_partial_write' as const;
  constructor(message = 'Injected chaos partial write failure') {
    super(message);
    this.name = 'ChaosPartialWriteError';
  }
}

export function isChaosAllowed(
  env: Pick<Env, 'ENVIRONMENT'> | undefined,
  flagEnabled: boolean,
): boolean {
  if (!flagEnabled) return false;
  if (env?.ENVIRONMENT === 'production') return false;
  return true;
}

/**
 * Parse a `X-Clavis-Chaos` header value (JSON object or `kind:param` shorthand).
 * Example: `{"kind":"error","status":503}` or `latency:150` or `error:502`.
 */
export function parseChaosDirective(raw: string | undefined | null): ChaosDirective | null {
  if (!raw || !raw.trim()) return null;
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const kind = parsed.kind;
      if (
        kind !== 'latency' &&
        kind !== 'error' &&
        kind !== 'storage_failure' &&
        kind !== 'partial_write'
      ) {
        return null;
      }
      return {
        kind,
        delayMs: typeof parsed.delayMs === 'number' ? Math.max(0, Math.min(10_000, parsed.delayMs)) : undefined,
        status: typeof parsed.status === 'number' ? Math.max(400, Math.min(599, parsed.status)) : undefined,
        code: typeof parsed.code === 'string' ? parsed.code.slice(0, 64) : undefined,
        message: typeof parsed.message === 'string' ? parsed.message.slice(0, 200) : undefined,
        pathPrefix: typeof parsed.pathPrefix === 'string' ? parsed.pathPrefix : undefined,
        rate: typeof parsed.rate === 'number' ? Math.max(0, Math.min(1, parsed.rate)) : 1,
      };
    } catch {
      return null;
    }
  }

  const [kindPart, paramPart] = trimmed.split(':');
  if (kindPart === 'latency') {
    const ms = Number(paramPart ?? 50);
    return { kind: 'latency', delayMs: Number.isFinite(ms) ? Math.max(0, Math.min(10_000, ms)) : 50, rate: 1 };
  }
  if (kindPart === 'error') {
    const status = Number(paramPart ?? 503);
    return { kind: 'error', status: Number.isFinite(status) ? Math.max(400, Math.min(599, status)) : 503, rate: 1 };
  }
  if (kindPart === 'storage_failure' || kindPart === 'partial_write') {
    return { kind: kindPart, rate: 1 };
  }
  return null;
}

export interface ChaosControllerOptions {
  readonly directive?: ChaosDirective | null;
  readonly random?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function createChaosMiddleware(
  options: ChaosControllerOptions = {},
): MiddlewareHandler<AppEnv> {
  const random = options.random ?? Math.random;
  const sleep = options.sleep ?? defaultSleep;

  return async (c, next) => {
    const reqCtx = c.get('requestContext');
    const flagEnabled = reqCtx ? reqCtx.flags.isEnabled('chaos_fault_injection') : false;
    if (!isChaosAllowed(c.env, flagEnabled)) {
      await next();
      return;
    }

    const directive = options.directive ?? parseChaosDirective(c.req.header('x-clavis-chaos'));
    if (!directive) {
      await next();
      return;
    }

    const path = new URL(c.req.url).pathname;
    if (directive.pathPrefix && !path.startsWith(directive.pathPrefix)) {
      await next();
      return;
    }

    const rate = directive.rate ?? 1;
    if (rate < 1 && random() > rate) {
      await next();
      return;
    }

    reqCtx?.logger.warn('chaos.fault_injected', {
      kind: directive.kind,
      path,
      delayMs: directive.delayMs,
      status: directive.status,
    });

    if (directive.kind === 'latency') {
      const ms = directive.delayMs ?? 50;
      if (ms > 0) await sleep(ms);
      c.header('X-Clavis-Chaos-Injected', `latency:${ms}`);
      await next();
      return;
    }

    if (directive.kind === 'error') {
      const status = (directive.status ?? 503) as 503;
      c.header('X-Clavis-Chaos-Injected', `error:${status}`);
      return c.json(
        errorBody(
          directive.code ?? 'chaos_injected_error',
          directive.message ?? 'Chaos fault injected',
          { chaos: true, kind: directive.kind },
        ),
        status,
      );
    }

    if (directive.kind === 'storage_failure') {
      throw new DOError(
        directive.status ?? 503,
        directive.code ?? 'chaos_storage_failure',
        directive.message ?? 'Injected Durable Object storage failure',
        { chaos: true },
      );
    }

    if (directive.kind === 'partial_write') {
      await next();
      throw new ChaosPartialWriteError(
        directive.message ?? 'Injected partial write failure after handler execution',
      );
    }

    await next();
  };
}

export const chaosMiddleware = createChaosMiddleware();
