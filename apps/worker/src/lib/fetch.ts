import { concatBytes } from '@clavis/shared';

export const DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS = 20_000;

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface FetchWithTimeoutInit extends RequestInit {
  timeoutMs?: number;
  fetchImpl?: FetchLike;
}

export function isAbortOrTimeoutError(error: unknown): boolean {
  return (
    error instanceof Error &&
    (error.name === 'AbortError' || error.name === 'TimeoutError')
  );
}

export async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: FetchWithTimeoutInit = {},
): Promise<Response> {
  const {
    timeoutMs = DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS,
    fetchImpl,
    signal: callerSignal,
    ...restInit
  } = init;
  const doFetch: FetchLike = fetchImpl ?? ((req, opts) => globalThis.fetch(req, opts));

  const supportsTimeoutSignal =
    typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function';

  if (!callerSignal && supportsTimeoutSignal) {
    return doFetch(input, {
      ...restInit,
      signal: AbortSignal.timeout(timeoutMs),
    });
  }

  if (callerSignal && supportsTimeoutSignal && typeof AbortSignal.any === 'function') {
    return doFetch(input, {
      ...restInit,
      signal: AbortSignal.any([callerSignal, AbortSignal.timeout(timeoutMs)]),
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
  const timer = setTimeout(() => controller.abort(), timeoutMs);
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
