import { concatBytes } from '@clavis/shared';

export const DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS = 20_000;
export const MAX_OUTBOUND_FETCH_TIMEOUT_MS = 120_000;

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface FetchWithTimeoutInit extends RequestInit {
  timeoutMs?: number;
  fetchImpl?: FetchLike;
}

export function resolveBoundedTimeoutMs(timeoutMs?: number): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS;
  }
  return Math.min(MAX_OUTBOUND_FETCH_TIMEOUT_MS, Math.max(1, Math.trunc(timeoutMs)));
}

export function isAbortOrTimeoutError(error: unknown): boolean {
  return (
    error instanceof Error &&
    (error.name === 'AbortError' || error.name === 'TimeoutError')
  );
}

export async function cancelResponseBody(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

export async function readBoundedBytes(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  if (!stream) {
    return { bytes: new Uint8Array(new ArrayBuffer(0)), truncated: false };
  }
  const limit = Number.isFinite(maxBytes) ? Math.max(0, Math.trunc(maxBytes)) : 0;
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = limit - total;
      if (value.byteLength > remaining) {
        if (remaining > 0) chunks.push(value.subarray(0, remaining));
        total = limit;
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes: merged, truncated };
}

export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  truncateMarker = '',
): Promise<{ text: string; truncated: boolean }> {
  const { bytes, truncated } = await readBoundedBytes(response.body, maxBytes);
  const decoded = new TextDecoder().decode(bytes);
  return {
    text: truncated && truncateMarker ? `${decoded}${truncateMarker}` : decoded,
    truncated,
  };
}

export async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: FetchWithTimeoutInit = {},
): Promise<Response> {
  const {
    timeoutMs,
    fetchImpl,
    signal: callerSignal,
    ...restInit
  } = init;
  const resolvedTimeoutMs = resolveBoundedTimeoutMs(timeoutMs);
  const doFetch: FetchLike = fetchImpl ?? ((req, opts) => globalThis.fetch(req, opts));

  const supportsTimeoutSignal =
    typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function';

  if (!callerSignal && supportsTimeoutSignal) {
    return doFetch(input, {
      ...restInit,
      signal: AbortSignal.timeout(resolvedTimeoutMs),
    });
  }

  if (callerSignal && supportsTimeoutSignal && typeof AbortSignal.any === 'function') {
    return doFetch(input, {
      ...restInit,
      signal: AbortSignal.any([callerSignal, AbortSignal.timeout(resolvedTimeoutMs)]),
    });
  }

  const controller = new AbortController();
  const onCallerAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), resolvedTimeoutMs);
  try {
    return await doFetch(input, {
      ...restInit,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener('abort', onCallerAbort);
  }
}

export async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  if (maxBytes <= 0) {
    await response.body?.cancel().catch(() => undefined);
    return '';
  }
  if (!response.body) {
    return (await response.text().catch(() => '')).slice(0, maxBytes);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let streamDone = false;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) {
        streamDone = true;
        break;
      }
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    streamDone = false;
  } finally {
    if (!streamDone) {
      await reader.cancel().catch(() => undefined);
    }
    reader.releaseLock();
  }
  if (chunks.length === 0) return '';
  return new TextDecoder().decode(concatBytes(...chunks));
}
