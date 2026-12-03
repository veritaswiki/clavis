export type Binding = string | number | null;

const DO_INTERNAL_ORIGIN = 'https://clavis.internal';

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

export async function doRawFetch(
  stub: DurableObjectStub,
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  return stub.fetch(`${DO_INTERNAL_ORIGIN}${path}`, init);
}

export async function doUpgrade(
  stub: DurableObjectStub,
  path: string,
  headers: HeadersInit,
): Promise<Response> {
  return stub.fetch(new Request(`${DO_INTERNAL_ORIGIN}${path}`, { headers }));
}

export async function doJson<T>(
  stub: DurableObjectStub,
  path: string,
  init: RequestInit = {},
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
  stub: DurableObjectStub,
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
  stub: DurableObjectStub,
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
  stub: DurableObjectStub,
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
  stub: DurableObjectStub,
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
