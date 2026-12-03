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
}

/**
 * Shared SQLite sliding-window rate limiter used by both AccountDO (`rate_limits`)
 * and VaultDO (`bw_rate_limits`).
 */
export class SlidingWindowRateLimiter {
  private readonly sql: DoSql;
  private readonly table: string;
  private readonly windowMs: number;
  private readonly lockMs: number;

  constructor(
    sql: SqlStorage | DoSql,
    table: 'rate_limits' | 'bw_rate_limits',
    options: { windowMs?: number; lockMs?: number } = {},
  ) {
    this.sql = sql instanceof DoSql ? sql : new DoSql(sql);
    this.table = table;
    this.windowMs = options.windowMs ?? 15 * 60 * 1000;
    this.lockMs = options.lockMs ?? 15 * 60 * 1000;
  }

  check(key: string, limit: number): { allowed: boolean; retryAfter: number } {
    const now = Date.now();
    const row = this.sql.one<RateLimitRow>(`SELECT * FROM ${this.table} WHERE key = ?`, key);
    if (!row) return { allowed: true, retryAfter: 0 };
    if (row.locked_until && Date.parse(row.locked_until) > now) {
      return { allowed: false, retryAfter: Math.ceil((Date.parse(row.locked_until) - now) / 1000) };
    }
    if (Date.parse(row.window_start) < now - this.windowMs) {
      this.sql.exec(
        `UPDATE ${this.table} SET count = 0, window_start = ?, locked_until = NULL WHERE key = ?`,
        nowIso(),
        key,
      );
      return { allowed: true, retryAfter: 0 };
    }
    if (row.count >= limit) {
      const lockedUntil = futureIso(this.lockMs / 1000);
      this.sql.exec(`UPDATE ${this.table} SET locked_until = ? WHERE key = ?`, lockedUntil, key);
      return { allowed: false, retryAfter: this.lockMs / 1000 };
    }
    return { allowed: true, retryAfter: 0 };
  }

  recordFailure(key: string, limit: number): void {
    const row = this.sql.one<RateLimitRow>(`SELECT * FROM ${this.table} WHERE key = ?`, key);
    const now = nowIso();
    if (!row) {
      this.sql.exec(
        `INSERT INTO ${this.table} (key, count, window_start) VALUES (?, 1, ?)`,
        key,
        now,
      );
      return;
    }
    const count = row.count + 1;
    const lockedUntil = count >= limit ? futureIso(this.lockMs / 1000) : null;
    this.sql.exec(
      `UPDATE ${this.table} SET count = ?, locked_until = COALESCE(?, locked_until) WHERE key = ?`,
      count,
      lockedUntil,
      key,
    );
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
