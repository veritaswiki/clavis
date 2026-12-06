import {
  CLAVIS_DO_LOCK_ORDER,
  DeadlineExceededError,
  LockOrderGraph,
  withBoundedDeadline,
  type LockScopeGuard,
} from '@clavis/shared';

export type Binding = string | number | null;
export type DoResourceName = (typeof CLAVIS_DO_LOCK_ORDER)[number];

const DO_INTERNAL_ORIGIN = 'https://clavis.internal';

/** Default bounded liveness deadline for internal Durable Object RPC calls (ms). */
export const DEFAULT_DO_TIMEOUT_MS = 15_000;

/** Canonical DAG lock-order graph preventing cross-DO circular waits (deadlocks). */
export const CLAVIS_DO_LOCK_GRAPH = new LockOrderGraph(CLAVIS_DO_LOCK_ORDER);

/** Create a per-request/per-saga lock scope guard enforcing `CLAVIS_DO_LOCK_ORDER`. */
export function createDoLockGuard(): LockScopeGuard {
  return CLAVIS_DO_LOCK_GRAPH.createGuard();
}

/** Run a cross-DO operation under strict DAG lock-ordering and non-reentrancy checks. */
export async function withDoLock<T>(
  guard: LockScopeGuard,
  resource: DoResourceName,
  fn: () => Promise<T> | T,
): Promise<T> {
  return guard.withLock(resource, fn);
}

export interface DoFetchOptions extends RequestInit {
  /** Optional bounded timeout in ms (defaults to `DEFAULT_DO_TIMEOUT_MS`). */
  timeoutMs?: number;
}

export class DOError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'DOError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/** Any Durable Object stub (typed RPC or legacy untyped) that supports `fetch()`. */
export type AnyDurableObjectStub = Pick<DurableObjectStub, 'fetch'>;

export interface RpcJsonResult {
  ok: boolean;
  status: number;
  dataJson?: string;
  code?: string;
  error?: string;
  detailsJson?: string;
}

export function parseRpcJsonObject(
  payloadJson: unknown,
  errorMessage = 'Invalid JSON object payload',
): { ok: true; value: Record<string, unknown> } | { ok: false; result: RpcJsonResult } {
  if (typeof payloadJson !== 'string') {
    return { ok: false, result: { ok: false, status: 400, code: 'invalid_json', error: errorMessage } };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadJson);
  } catch {
    return { ok: false, result: { ok: false, status: 400, code: 'invalid_json', error: errorMessage } };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, result: { ok: false, status: 400, code: 'invalid_json', error: errorMessage } };
  }
  return { ok: true, value: parsed as Record<string, unknown> };
}

export async function responseToRpcJson(response: Response): Promise<RpcJsonResult> {
  const rawText = await response.text();
  if (response.ok) {
    return { ok: true, status: response.status, dataJson: rawText };
  }
  let parsed: { error?: Record<string, unknown> } | null = null;
  try {
    parsed = JSON.parse(rawText) as { error?: Record<string, unknown> } | null;
  } catch {
    parsed = null;
  }
  const errObj = parsed?.error;
  const code = typeof errObj?.code === 'string' ? errObj.code : 'internal_error';
  const error = typeof errObj?.message === 'string' ? errObj.message : 'Internal storage error';
  let details: unknown = errObj?.details;
  if (details === undefined && errObj) {
    const extra: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(errObj)) {
      if (key !== 'code' && key !== 'message' && key !== 'details' && value !== undefined) {
        extra[key] = value;
      }
    }
    if (Object.keys(extra).length > 0) details = extra;
  }
  return {
    ok: false,
    status: response.status,
    code,
    error,
    ...(details !== undefined ? { detailsJson: JSON.stringify(details) } : {}),
  };
}

export async function doRpcJson<T>(
  label: string,
  fn: () => Promise<RpcJsonResult>,
  timeoutMs = DEFAULT_DO_TIMEOUT_MS,
): Promise<T> {
  const res = await doRpc(label, fn, timeoutMs);
  if (!res.ok) {
    let details: unknown;
    if (res.detailsJson) {
      try {
        details = JSON.parse(res.detailsJson);
      } catch {
        details = undefined;
      }
    }
    throw new DOError(
      res.status || 500,
      res.code ?? 'internal_error',
      res.error ?? 'Internal storage error',
      details,
    );
  }
  return (res.dataJson ? JSON.parse(res.dataJson) : null) as T;
}

export async function doRpc<T>(
  label: string,
  fn: () => Promise<T>,
  timeoutMs = DEFAULT_DO_TIMEOUT_MS,
): Promise<T> {
  try {
    return await withBoundedDeadline(fn, timeoutMs, `do.rpc:${label}`);
  } catch (err) {
    if (err instanceof DeadlineExceededError) {
      throw new DOError(504, 'do_timeout', err.message, {
        rpc: label,
        timeoutMs: err.timeoutMs,
      });
    }
    throw err;
  }
}

export async function doRawFetch(
  stub: AnyDurableObjectStub,
  path: string,
  init: DoFetchOptions = {},
): Promise<Response> {
  const { timeoutMs = DEFAULT_DO_TIMEOUT_MS, ...fetchInit } = init;
  try {
    return await withBoundedDeadline(
      () => stub.fetch(`${DO_INTERNAL_ORIGIN}${path}`, fetchInit),
      timeoutMs,
      `do.fetch:${path}`,
    );
  } catch (err) {
    if (err instanceof DeadlineExceededError) {
      throw new DOError(504, 'do_timeout', err.message, {
        path,
        timeoutMs: err.timeoutMs,
      });
    }
    throw err;
  }
}

export async function doUpgrade(
  stub: AnyDurableObjectStub,
  path: string,
  headers: HeadersInit,
): Promise<Response> {
  return stub.fetch(new Request(`${DO_INTERNAL_ORIGIN}${path}`, { headers }));
}

export async function doJson<T>(
  stub: AnyDurableObjectStub,
  path: string,
  init: DoFetchOptions = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  const response = await doRawFetch(stub, path, { ...init, headers });
  const body = (await response.json().catch(() => null)) as
    | { error?: Record<string, unknown> }
    | null;
  if (!response.ok) {
    const errObj = body?.error;
    const code = typeof errObj?.code === 'string' ? errObj.code : 'internal_error';
    const message =
      typeof errObj?.message === 'string' ? errObj.message : 'Internal storage error';
    let details: unknown = errObj?.details;
    if (details === undefined && errObj) {
      const extra: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(errObj)) {
        if (key !== 'code' && key !== 'message' && key !== 'details' && value !== undefined) {
          extra[key] = value;
        }
      }
      if (Object.keys(extra).length > 0) details = extra;
    }
    throw new DOError(response.status, code, message, details);
  }
  return body as T;
}

export async function doPost<T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init: Omit<RequestInit, 'method' | 'body'> = {},
): Promise<T> {
  return doJson<T>(stub, path, {
    ...init,
    method: 'POST',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export async function doPut<T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init: Omit<RequestInit, 'method' | 'body'> = {},
): Promise<T> {
  return doJson<T>(stub, path, {
    ...init,
    method: 'PUT',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export async function doPatch<T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init: Omit<RequestInit, 'method' | 'body'> = {},
): Promise<T> {
  return doJson<T>(stub, path, {
    ...init,
    method: 'PATCH',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export async function doDelete<T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init: Omit<RequestInit, 'method' | 'body'> = {},
): Promise<T> {
  return doJson<T>(stub, path, {
    ...init,
    method: 'DELETE',
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export function internalJson(data: unknown, status = 200): Response {
  return Response.json(data, { status });
}

export function internalError(
  status: number,
  code: string,
  message: string,
  details?: unknown,
): Response {
  return Response.json(
    { error: { code, message, ...(details === undefined ? {} : { details }) } },
    { status },
  );
}
