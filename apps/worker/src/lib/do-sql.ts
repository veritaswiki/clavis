import type { Binding } from './do';
import { futureIso, nowIso } from './ids';

/**
 * Shared Durable Object SQLite query & metadata helper.
 * Eliminates divergent `rows`/`exec`/`one`/`all`/`getMeta`/`setMeta` copies across DOs.
 */
export class DoSql {
  constructor(readonly raw: SqlStorage) {}

  all<T>(query: string, ...bindings: Binding[]): T[] {
    return this.raw.exec(query, ...bindings).toArray() as T[];
  }

  one<T>(query: string, ...bindings: Binding[]): T | null {
    return (this.raw.exec(query, ...bindings).toArray()[0] as T | undefined) ?? null;
  }

  exec(query: string, ...bindings: Binding[]): void {
    this.raw.exec(query, ...bindings);
  }

  getMeta(table: string, key: string): string | null {
    return this.one<{ value: string }>(`SELECT value FROM ${table} WHERE key = ?`, key)?.value ?? null;
  }

  setMeta(table: string, key: string, value: string): void {
    this.exec(
      `INSERT INTO ${table} (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      key,
      value,
    );
  }

  deleteMeta(table: string, key: string): void {
    this.exec(`DELETE FROM ${table} WHERE key = ?`, key);
  }
}

interface RateLimitRow {
  key: string;
  count: number;
  window_start: string;
  locked_until: string | null;
  strikes?: number | null;
}

/** Progressive exponential backoff schedule: 60s -> 5m -> 15m -> 60m (capped at 1h). */
export const DEFAULT_BACKOFF_SECONDS = [60, 300, 900, 3600] as const;
const DEFAULT_STRIKE_DECAY_MS = 2 * 60 * 60 * 1000;

/**
 * Shared SQLite sliding-window rate limiter with progressive exponential backoff
 * used by both AccountDO (`rate_limits`) and VaultDO (`bw_rate_limits`).
 */
export class SlidingWindowRateLimiter {
  private readonly sql: DoSql;
  private readonly table: string;
  private readonly windowMs: number;
  private readonly backoffSeconds: readonly number[];
  private readonly strikeDecayMs: number;

  constructor(
    sql: SqlStorage | DoSql,
    table: 'rate_limits' | 'bw_rate_limits',
    options: {
      windowMs?: number;
      lockMs?: number;
      backoffSeconds?: readonly number[];
      strikeDecayMs?: number;
    } = {},
  ) {
    this.sql = sql instanceof DoSql ? sql : new DoSql(sql);
    this.table = table;
    this.windowMs = options.windowMs ?? 15 * 60 * 1000;
    this.backoffSeconds =
      options.backoffSeconds && options.backoffSeconds.length > 0
        ? options.backoffSeconds
        : DEFAULT_BACKOFF_SECONDS;
    this.strikeDecayMs = options.strikeDecayMs ?? DEFAULT_STRIKE_DECAY_MS;
  }

  private lockSecondsForStrikes(strikes: number): number {
    const idx = Math.min(Math.max(0, strikes - 1), this.backoffSeconds.length - 1);
    return this.backoffSeconds[idx]!;
  }

  check(key: string, limit: number): { allowed: boolean; retryAfter: number } {
    const now = Date.now();
    const row = this.sql.one<RateLimitRow>(`SELECT * FROM ${this.table} WHERE key = ?`, key);
    if (!row) return { allowed: true, retryAfter: 0 };

    const strikes = Number(row.strikes ?? 0);
    if (row.locked_until) {
      const lockedMs = Date.parse(row.locked_until);
      if (lockedMs > now) {
        return { allowed: false, retryAfter: Math.max(1, Math.ceil((lockedMs - now) / 1000)) };
      }
      if (now - lockedMs >= this.strikeDecayMs) {
        this.sql.exec(`DELETE FROM ${this.table} WHERE key = ?`, key);
        return { allowed: true, retryAfter: 0 };
      }
      // Lockout elapsed: allow a fresh attempt while keeping strike history for backoff escalation.
      this.sql.exec(`UPDATE ${this.table} SET locked_until = NULL WHERE key = ?`, key);
      return { allowed: true, retryAfter: 0 };
    }

    if (strikes === 0 && Date.parse(row.window_start) < now - this.windowMs) {
      this.sql.exec(
        `UPDATE ${this.table} SET count = 0, window_start = ?, locked_until = NULL, strikes = 0 WHERE key = ?`,
        nowIso(),
        key,
      );
      return { allowed: true, retryAfter: 0 };
    }

    if (strikes === 0 && row.count >= limit) {
      const lockSec = this.lockSecondsForStrikes(1);
      const lockedUntil = futureIso(lockSec);
      this.sql.exec(
        `UPDATE ${this.table} SET strikes = 1, locked_until = ? WHERE key = ?`,
        lockedUntil,
        key,
      );
      return { allowed: false, retryAfter: lockSec };
    }

    return { allowed: true, retryAfter: 0 };
  }

  recordFailure(key: string, limit: number): void {
    const row = this.sql.one<RateLimitRow>(`SELECT * FROM ${this.table} WHERE key = ?`, key);
    const nowMs = Date.now();
    const now = nowIso();
    if (!row) {
      const trigger = 1 >= limit;
      const strikes = trigger ? 1 : 0;
      const lockedUntil = trigger ? futureIso(this.lockSecondsForStrikes(1)) : null;
      this.sql.exec(
        `INSERT INTO ${this.table} (key, count, window_start, locked_until, strikes) VALUES (?, 1, ?, ?, ?)`,
        key,
        now,
        lockedUntil,
        strikes,
      );
      return;
    }

    const strikes = Number(row.strikes ?? 0);
    if (strikes === 0 && Date.parse(row.window_start) < nowMs - this.windowMs) {
      const trigger = 1 >= limit;
      const nextStrikes = trigger ? 1 : 0;
      const lockedUntil = trigger ? futureIso(this.lockSecondsForStrikes(1)) : null;
      this.sql.exec(
        `UPDATE ${this.table} SET count = 1, window_start = ?, locked_until = ?, strikes = ? WHERE key = ?`,
        now,
        lockedUntil,
        nextStrikes,
        key,
      );
      return;
    }

    const nextCount = row.count + 1;
    if (strikes > 0 || nextCount >= limit) {
      const nextStrikes = strikes + 1;
      const lockedUntil = futureIso(this.lockSecondsForStrikes(nextStrikes));
      this.sql.exec(
        `UPDATE ${this.table} SET count = ?, locked_until = ?, strikes = ? WHERE key = ?`,
        nextCount,
        lockedUntil,
        nextStrikes,
        key,
      );
      return;
    }

    this.sql.exec(`UPDATE ${this.table} SET count = ? WHERE key = ?`, nextCount, key);
  }

  consume(key: string, limit: number): { allowed: boolean; retryAfter: number } {
    const status = this.check(key, limit);
    if (!status.allowed) return status;
    this.recordFailure(key, limit);
    return status;
  }

  clear(key: string): void {
    this.sql.exec(`DELETE FROM ${this.table} WHERE key = ?`, key);
  }
}
