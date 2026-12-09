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

export const DEFAULT_DO_TIMEOUT_MS = 15_000;
export const MAX_DO_TIMEOUT_MS = 120_000;
export const CLAVIS_DO_LOCK_GRAPH = new LockOrderGraph(CLAVIS_DO_LOCK_ORDER);

export function createDoLockGuard(): LockScopeGuard {
  return CLAVIS_DO_LOCK_GRAPH.createGuard();
}

export async function withDoLock<T>(
  guard: LockScopeGuard,
  resource: DoResourceName,
  fn: () => Promise<T> | T,
): Promise<T> {
  return guard.withLock(resource, fn);
}

export interface DoFetchOptions extends RequestInit {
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

export type AnyDurableObjectStub = Pick<DurableObjectStub, 'fetch'>;

export interface RpcJsonResult {
  ok: boolean;
  status: number;
  dataJson?: string;
  code?: string;
  error?: string;
  detailsJson?: string;
}

function resolveDoTimeoutMs(timeoutMs?: number): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return DEFAULT_DO_TIMEOUT_MS;
  }
  return Math.min(MAX_DO_TIMEOUT_MS, Math.max(1, Math.trunc(timeoutMs)));
}

function extractDoErrorFields(errObj: Record<string, unknown> | undefined): {
  code: string;
  message: string;
  details: unknown;
} {
  const code = typeof errObj?.code === 'string' ? errObj.code : 'internal_error';
  const message = typeof errObj?.message === 'string' ? errObj.message : 'Internal storage error';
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
  return { code, message, details };
}

async function runWithDoDeadline<T>(
  operation: string,
  fn: () => Promise<T>,
  timeoutMs: number | undefined,
  detailKey: 'rpc' | 'path',
  detailValue: string,
): Promise<T> {
  try {
    return await withBoundedDeadline(fn, resolveDoTimeoutMs(timeoutMs), operation);
  } catch (err) {
    if (err instanceof DeadlineExceededError) {
      throw new DOError(504, 'do_timeout', err.message, {
        [detailKey]: detailValue,
        timeoutMs: err.timeoutMs,
      });
    }
    throw err;
  }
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
  const { code, message, details } = extractDoErrorFields(parsed?.error);
  return {
    ok: false,
    status: response.status,
    code,
    error: message,
    ...(details !== undefined ? { detailsJson: JSON.stringify(details) } : {}),
  };
}

export async function dispatchRpcJson<
  T extends Record<string, unknown> = Record<string, unknown>,
>(
  payloadJson: unknown,
  errorMessage: string,
  handler: (body: T) => Promise<Response> | Response,
): Promise<RpcJsonResult> {
  const parsed = parseRpcJsonObject(payloadJson, errorMessage);
  if (!parsed.ok) return parsed.result;
  return responseToRpcJson(await handler(parsed.value as T));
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
  if (!res.dataJson) return null as T;
  try {
    return JSON.parse(res.dataJson) as T;
  } catch {
    throw new DOError(502, 'invalid_do_json', 'Durable Object returned malformed JSON');
  }
}

export function doRpc<T>(
  label: string,
  fn: () => Promise<T>,
  timeoutMs = DEFAULT_DO_TIMEOUT_MS,
): Promise<T> {
  return runWithDoDeadline(`do.rpc:${label}`, fn, timeoutMs, 'rpc', label);
}

export function doRawFetch(
  stub: AnyDurableObjectStub,
  path: string,
  init: DoFetchOptions = {},
): Promise<Response> {
  const { timeoutMs, ...fetchInit } = init;
  return runWithDoDeadline(
    `do.fetch:${path}`,
    () => stub.fetch(`${DO_INTERNAL_ORIGIN}${path}`, fetchInit),
    timeoutMs,
    'path',
    path,
  );
}

export function doUpgrade(
  stub: AnyDurableObjectStub,
  path: string,
  headers: HeadersInit,
  timeoutMs = DEFAULT_DO_TIMEOUT_MS,
): Promise<Response> {
  return runWithDoDeadline(
    `do.upgrade:${path}`,
    () => stub.fetch(new Request(`${DO_INTERNAL_ORIGIN}${path}`, { headers })),
    timeoutMs,
    'path',
    path,
  );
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
    const { code, message, details } = extractDoErrorFields(body?.error);
    throw new DOError(response.status, code, message, details);
  }
  return body as T;
}

type DoBodyInit = Omit<RequestInit, 'method' | 'body'>;

function doJsonWithBody<T>(
  method: 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init: DoBodyInit = {},
): Promise<T> {
  return doJson<T>(stub, path, {
    ...init,
    method,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

export const doPost = <T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init?: DoBodyInit,
): Promise<T> => doJsonWithBody<T>('POST', stub, path, body, init);

export const doPut = <T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init?: DoBodyInit,
): Promise<T> => doJsonWithBody<T>('PUT', stub, path, body, init);

export const doPatch = <T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init?: DoBodyInit,
): Promise<T> => doJsonWithBody<T>('PATCH', stub, path, body, init);

export const doDelete = <T = unknown>(
  stub: AnyDurableObjectStub,
  path: string,
  body?: unknown,
  init?: DoBodyInit,
): Promise<T> => doJsonWithBody<T>('DELETE', stub, path, body, init);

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
