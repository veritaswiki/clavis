import { internalError, internalJson } from '../../lib/do';
import { futureIso, nowIso } from '../../lib/ids';
import type { IdempotencyBeginRpcResult } from '../rpc-contracts';
import type { AccountStore } from './types';

/**
 * Durable Object SQLite store for HTTP `Idempotency-Key` records (#27).
 */

interface IdempotencyRow {
  key: string;
  fingerprint: string;
  status: 'in_flight' | 'completed';
  response_status: number | null;
  response_body: string | null;
  response_content_type: string | null;
  created_at: string;
  expires_at: string;
}

const DEFAULT_TTL_SECONDS = 24 * 60 * 60;

export function beginIdempotencyResult(
  store: AccountStore,
  body: unknown,
): IdempotencyBeginRpcResult {
  const input = (body && typeof body === 'object' ? body : {}) as {
    key?: unknown;
    fingerprint?: unknown;
    ttlSeconds?: unknown;
  };
  const key = typeof input.key === 'string' ? input.key.trim() : '';
  const fingerprint = typeof input.fingerprint === 'string' ? input.fingerprint.trim() : '';
  if (!key || !fingerprint) {
    return { ok: false, error: 'key and fingerprint are required' };
  }
  const now = nowIso();
  const rawTtl = typeof input.ttlSeconds === 'number' && Number.isFinite(input.ttlSeconds)
    ? input.ttlSeconds
    : DEFAULT_TTL_SECONDS;
  const ttlSeconds = Math.max(60, Math.min(7 * 24 * 3600, rawTtl));

  const result = store.db.transactionBatch(store.storage, (tx) => {
    tx.exec('DELETE FROM idempotency_keys WHERE expires_at <= ?', now);
    const existing = tx.one<IdempotencyRow>(
      'SELECT * FROM idempotency_keys WHERE key = ?',
      key,
    );
    if (existing) {
      if (existing.status === 'in_flight') {
        return { ok: true, state: 'in_flight' as const };
      }
      if (existing.fingerprint !== fingerprint) {
        return { ok: true, state: 'fingerprint_mismatch' as const };
      }
      return {
        ok: true,
        state: 'replay' as const,
        responseStatus: existing.response_status ?? 200,
        responseBody: existing.response_body ?? '',
        responseContentType: existing.response_content_type ?? 'application/json; charset=utf-8',
      };
    }

    tx.exec(
      `INSERT INTO idempotency_keys (
        key, fingerprint, status, response_status, response_body,
        response_content_type, created_at, expires_at
      ) VALUES (?, ?, 'in_flight', NULL, NULL, NULL, ?, ?)`,
      key,
      fingerprint,
      now,
      futureIso(ttlSeconds),
    );
    return { ok: true, state: 'acquired' as const };
  });

  return result;
}

export function beginIdempotency(store: AccountStore, body: unknown): Response {
  const result = beginIdempotencyResult(store, body);
  if (!result.ok) {
    return internalError(400, 'invalid_idempotency', result.error ?? 'key and fingerprint are required');
  }
  const { ok: _ok, ...payload } = result;
  return internalJson(payload);
}

export function completeIdempotencyResult(
  store: AccountStore,
  body: unknown,
): { ok: boolean } {
  const input = (body && typeof body === 'object' ? body : {}) as {
    key?: unknown;
    fingerprint?: unknown;
    responseStatus?: unknown;
    responseBody?: unknown;
    responseContentType?: unknown;
    ttlSeconds?: unknown;
  };
  const key = typeof input.key === 'string' ? input.key.trim() : '';
  const fingerprint = typeof input.fingerprint === 'string' ? input.fingerprint.trim() : '';
  if (!key || !fingerprint) return { ok: false };
  const rawTtl = typeof input.ttlSeconds === 'number' && Number.isFinite(input.ttlSeconds)
    ? input.ttlSeconds
    : DEFAULT_TTL_SECONDS;
  const ttlSeconds = Math.max(60, Math.min(7 * 24 * 3600, rawTtl));
  const now = nowIso();
  return store.db.transactionBatch(store.storage, (tx) => {
    const existing = tx.one<{ fingerprint: string; expires_at: string }>(
      'SELECT fingerprint, expires_at FROM idempotency_keys WHERE key = ?',
      key,
    );
    if (existing && existing.expires_at > now && existing.fingerprint !== fingerprint) {
      return { ok: false };
    }
    tx.exec(
      `INSERT INTO idempotency_keys (
        key, fingerprint, status, response_status, response_body,
        response_content_type, created_at, expires_at
      ) VALUES (?, ?, 'completed', ?, ?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET
        fingerprint = excluded.fingerprint,
        status = 'completed',
        response_status = excluded.response_status,
        response_body = excluded.response_body,
        response_content_type = excluded.response_content_type,
        expires_at = excluded.expires_at`,
      key,
      fingerprint,
      typeof input.responseStatus === 'number' ? input.responseStatus : 200,
      typeof input.responseBody === 'string' ? input.responseBody : '',
      typeof input.responseContentType === 'string'
        ? input.responseContentType
        : 'application/json; charset=utf-8',
      now,
      futureIso(ttlSeconds),
    );
    return { ok: true };
  });
}

export function completeIdempotency(store: AccountStore, body: unknown): Response {
  const result = completeIdempotencyResult(store, body);
  if (!result.ok) {
    return internalError(400, 'invalid_idempotency', 'key and fingerprint are required');
  }
  return internalJson(result);
}

export function abortIdempotencyResult(store: AccountStore, rawKey: unknown): { ok: boolean } {
  const key = typeof rawKey === 'string' ? rawKey.trim() : '';
  if (!key) return { ok: false };
  store.db.exec(
    "DELETE FROM idempotency_keys WHERE key = ? AND status = 'in_flight'",
    key,
  );
  return { ok: true };
}

export function abortIdempotency(store: AccountStore, body: unknown): Response {
  const input = (body && typeof body === 'object' ? body : {}) as { key?: unknown };
  const result = abortIdempotencyResult(store, input.key);
  if (!result.ok) {
    return internalError(400, 'invalid_idempotency', 'key is required');
  }
  return internalJson(result);
}

export function purgeExpiredIdempotencyKeys(store: AccountStore, now = nowIso()): number {
  const count =
    store.db.one<{ count: number }>(
      'SELECT COUNT(*) AS count FROM idempotency_keys WHERE expires_at <= ?',
      now,
    )?.count ?? 0;
  if (count > 0) {
    store.db.exec('DELETE FROM idempotency_keys WHERE expires_at <= ?', now);
  }
  return count;
}
