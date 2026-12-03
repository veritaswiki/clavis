import { errorMessage } from '@clavis/shared/format';
import type {
  ExtensionRequest,
  ExtensionRequestMap,
  ExtensionResponse,
} from './messages';

export { errorMessage };

/**
 * Canonical throwing client for Popup, Options, and Content Overlay -> Service Worker RPC.
 * Response types are inferred directly from `ExtensionRequestMap`.
 */
export async function send<TReq extends ExtensionRequest>(
  request: TReq,
): Promise<ExtensionRequestMap[TReq['type']]['response']> {
  const response = (await chrome.runtime.sendMessage(request)) as
    | ExtensionResponse<ExtensionRequestMap[TReq['type']]['response']>
    | undefined;
  if (!response) throw new Error('The Clavis extension worker did not respond.');
  if (!response.ok) {
    const error = new Error(response.error.message) as Error & { code?: string };
    error.code = response.error.code;
    throw error;
  }
  return response.data;
}

/**
 * Non-throwing SW RPC wrapper returning the typed `ExtensionResponse<T>` union.
 */
export async function sendSafe<TReq extends ExtensionRequest>(
  request: TReq,
): Promise<ExtensionResponse<ExtensionRequestMap[TReq['type']]['response']>> {
  try {
    const data = await send(request);
    return { ok: true, data };
  } catch (error) {
    return {
      ok: false,
      error: {
        code: errorCode(error) ?? 'runtime_error',
        message: errorMessage(error, 'Extension unavailable'),
      },
    };
  }
}

export function errorCode(error: unknown): string | null {
  return error && typeof error === 'object' && 'code' in error
    ? String((error as { code?: unknown }).code)
    : null;
}
