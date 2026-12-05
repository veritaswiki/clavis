import { internalError, internalJson } from '../../lib/do';
import { futureIso, nowIso } from '../../lib/ids';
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

export function beginIdempotency(store: AccountStore, body: unknown): Response {
  const input = (body ?? {}) as {
    key?: string;
    fingerprint?: string;
    ttlSeconds?: number;
  };
  if (!input.key || !input.fingerprint) {
    return internalError(400, 'invalid_idempotency', 'key and fingerprint are required');
  }
  const now = nowIso();
  const ttlSeconds = Math.max(60, Math.min(7 * 24 * 3600, input.ttlSeconds ?? DEFAULT_TTL_SECONDS));

  const result = store.db.transactionBatch(store.storage, (tx) => {
    tx.exec('DELETE FROM idempotency_keys WHERE expires_at <= ?', now);
    const existing = tx.one<IdempotencyRow>(
      'SELECT * FROM idempotency_keys WHERE key = ?',
      input.key!,
    );
    if (existing) {
      if (existing.status === 'in_flight') {
        return { state: 'in_flight' as const };
      }
      if (existing.fingerprint !== input.fingerprint) {
        return { state: 'fingerprint_mismatch' as const };
      }
      return {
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
      input.key!,
      input.fingerprint!,
      now,
      futureIso(ttlSeconds),
    );
    return { state: 'acquired' as const };
  });

  return internalJson(result);
}

export function completeIdempotency(store: AccountStore, body: unknown): Response {
  const input = (body ?? {}) as {
    key?: string;
    fingerprint?: string;
    responseStatus?: number;
    responseBody?: string;
    responseContentType?: string;
    ttlSeconds?: number;
  };
  if (!input.key || !input.fingerprint) {
    return internalError(400, 'invalid_idempotency', 'key and fingerprint are required');
  }
  const ttlSeconds = Math.max(60, Math.min(7 * 24 * 3600, input.ttlSeconds ?? DEFAULT_TTL_SECONDS));
  const now = nowIso();
  store.db.exec(
    `INSERT INTO idempotency_keys (
      key, fingerprint, status, response_status, response_body,
      response_content_type, created_at, expires_at
    ) VALUES (?, ?, 'completed', ?, ?, ?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
      status = 'completed',
      response_status = excluded.response_status,
      response_body = excluded.response_body,
      response_content_type = excluded.response_content_type,
      expires_at = excluded.expires_at`,
    input.key,
    input.fingerprint,
    input.responseStatus ?? 200,
    input.responseBody ?? '',
    input.responseContentType ?? 'application/json; charset=utf-8',
    now,
    futureIso(ttlSeconds),
  );
  return internalJson({ ok: true });
}

export function abortIdempotency(store: AccountStore, body: unknown): Response {
  const input = (body ?? {}) as { key?: string };
  if (!input.key) {
    return internalError(400, 'invalid_idempotency', 'key is required');
  }
  store.db.exec(
    "DELETE FROM idempotency_keys WHERE key = ? AND status = 'in_flight'",
    input.key,
  );
  return internalJson({ ok: true });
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
