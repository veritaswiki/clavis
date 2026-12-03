import { errorMessage } from '@clavis/shared';
import type { ExtensionRequest, ExtensionResponse } from './messages';

export { errorMessage };

/**
 * Canonical throwing client for Popup, Options, and Content Overlay -> Service Worker RPC.
 */
export async function send<T>(request: ExtensionRequest): Promise<T> {
  const response = (await chrome.runtime.sendMessage(request)) as
    | ExtensionResponse<T>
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
export async function sendSafe<T>(request: ExtensionRequest): Promise<ExtensionResponse<T>> {
  try {
    const data = await send<T>(request);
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
