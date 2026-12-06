import type { MiddlewareHandler } from 'hono';
import { bytesToHex, utf8 } from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub } from './account';
import { doRpc } from './do';
import { apiError } from './http';

/**
 * Idempotency-Key HTTP middleware (#27).
 *
 * When a client sends `Idempotency-Key` on a state-changing request
 * (`POST`, `PUT`, `PATCH`, `DELETE`):
 * - Computes a SHA-256 request fingerprint (`method + path + body`).
 * - Reserves the key atomically in `AccountDO` (`idempotency_keys` table).
 *   - In-flight duplicate -> `409 Conflict` (`idempotency_in_flight`).
 *   - Completed duplicate with different payload -> `422 Unprocessable Entity`.
 *   - Completed duplicate with same payload -> replays cached response with
 *     `Idempotency-Replayed: true`.
 * - On handler completion (< 500), persists the response with a 24h TTL.
 * - On 5xx or thrown error, aborts the in-flight reservation so retries work.
 */

const IDEMPOTENCY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const MAX_KEY_LENGTH = 128;
const DEFAULT_TTL_SECONDS = 24 * 60 * 60;

export interface IdempotencyBeginResult {
  readonly state: 'acquired' | 'in_flight' | 'replay' | 'fingerprint_mismatch';
  readonly responseStatus?: number;
  readonly responseBody?: string;
  readonly responseContentType?: string;
}

export async function computeRequestFingerprint(
  method: string,
  path: string,
  bodyText: string,
): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    utf8(`${method.toUpperCase()}\n${path}\n${bodyText}`),
  );
  return bytesToHex(new Uint8Array(digest));
}

export const idempotencyMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (!IDEMPOTENCY_METHODS.has(c.req.method)) {
    await next();
    return;
  }

  const rawKey = c.req.header('idempotency-key')?.trim();
  if (!rawKey) {
    await next();
    return;
  }

  if (rawKey.length > MAX_KEY_LENGTH || /[\r\n\u0000]/.test(rawKey)) {
    return apiError(c, 400, 'invalid_idempotency_key', 'Idempotency-Key header is invalid');
  }

  const path = new URL(c.req.url).pathname;
  let bodyText = '';
  try {
    bodyText = await c.req.raw.clone().text();
  } catch {
    bodyText = '';
  }

  const fingerprint = await computeRequestFingerprint(c.req.method, path, bodyText);
  const scopedKey = `${c.req.method}:${path}:${rawKey}`;
  const accountStub = getAccountStub(c.env);

  const begin = await doRpc('account.beginIdempotency', () =>
    accountStub.beginIdempotencyRpc({
      key: scopedKey,
      fingerprint,
      ttlSeconds: DEFAULT_TTL_SECONDS,
    }),
  );

  if (begin.state === 'in_flight') {
    return apiError(
      c,
      409,
      'idempotency_in_flight',
      'A request with this Idempotency-Key is currently in progress',
    );
  }

  if (begin.state === 'fingerprint_mismatch') {
    return apiError(
      c,
      422,
      'idempotency_payload_mismatch',
      'Idempotency-Key was already used with a different request payload',
    );
  }

  if (begin.state === 'replay') {
    const headers = new Headers();
    headers.set('content-type', begin.responseContentType ?? 'application/json; charset=utf-8');
    headers.set('Idempotency-Replayed', 'true');
    headers.set('Idempotency-Key', rawKey);
    return new Response(begin.responseBody ?? '', {
      status: begin.responseStatus ?? 200,
      headers,
    });
  }

  try {
    await next();
  } catch (err) {
    await doRpc('account.abortIdempotency', () =>
      accountStub.abortIdempotencyRpc(scopedKey),
    ).catch(() => undefined);
    throw err;
  }

  if (c.res.status >= 500) {
    await doRpc('account.abortIdempotency', () =>
      accountStub.abortIdempotencyRpc(scopedKey),
    ).catch(() => undefined);
    return;
  }

  let responseBody = '';
  try {
    responseBody = await c.res.clone().text();
  } catch {
    responseBody = '';
  }
  const responseContentType = c.res.headers.get('content-type') ?? 'application/json; charset=utf-8';
  c.header('Idempotency-Key', rawKey);

  await doRpc('account.completeIdempotency', () =>
    accountStub.completeIdempotencyRpc({
      key: scopedKey,
      fingerprint,
      responseStatus: c.res.status,
      responseBody,
      responseContentType,
      ttlSeconds: DEFAULT_TTL_SECONDS,
    }),
  ).catch(() => undefined);
};
