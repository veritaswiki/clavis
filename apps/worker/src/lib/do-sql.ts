import type { Binding } from './do';
import { futureIso, nowIso } from './ids';

export interface SqlStatement {
  readonly query: string;
  readonly bindings?: readonly Binding[];
}

export interface SchemaMigration {
  readonly version: number;
  readonly name: string;
  readonly checksum: string;
  readonly up: (db: DoSql) => void;
}

export interface SchemaMigrationReport {
  readonly currentVersion: number;
  readonly applied: readonly number[];
  readonly skipped: readonly number[];
}

export interface QueryBatcher<K, V> {
  load(key: K): Promise<V | undefined>;
  loadMany(keys: readonly K[]): Promise<Map<K, V>>;
  prime(key: K, value: V): void;
  clear(key?: K): void;
}

/**
 * Shared Durable Object SQLite query, batching, migration & metadata helper.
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

  /** Execute multiple SQL statements sequentially in a single helper call. */
  batch(statements: readonly SqlStatement[]): void {
    for (const stmt of statements) {
      if (stmt.bindings && stmt.bindings.length > 0) {
        this.raw.exec(stmt.query, ...stmt.bindings);
      } else {
        this.raw.exec(stmt.query);
      }
    }
  }

  /** Execute a synchronous batch of SQL operations atomically inside `storage.transactionSync`. */
  transactionBatch<T>(
    storage: Pick<DurableObjectStorage, 'transactionSync'>,
    fn: (tx: DoSql) => T,
  ): T {
    return storage.transactionSync(() => fn(this));
  }

  /**
   * Ordered, checksummed SQLite schema migration runner (`schema_migrations`).
   * Rejects duplicate versions, non-monotonic order, or checksum drift on already-applied versions.
   */
  runSchemaMigrations(migrations: readonly SchemaMigration[]): SchemaMigrationReport {
    this.exec(
      `CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_at TEXT NOT NULL
      )`,
    );

    const ordered = [...migrations].sort((a, b) => a.version - b.version);
    const seen = new Set<number>();
    for (const m of ordered) {
      if (!Number.isInteger(m.version) || m.version < 1) {
        throw new Error(`Invalid schema migration version: ${m.version}`);
      }
      if (seen.has(m.version)) {
        throw new Error(`Duplicate schema migration version: ${m.version}`);
      }
      seen.add(m.version);
    }

    const existingRows = this.all<{ version: number; name: string; checksum: string }>(
      'SELECT version, name, checksum FROM schema_migrations ORDER BY version ASC',
    );
    const existingByVersion = new Map(existingRows.map((r) => [r.version, r]));

    const applied: number[] = [];
    const skipped: number[] = [];
    let currentVersion = existingRows.length > 0 ? existingRows[existingRows.length - 1]!.version : 0;

    for (const migration of ordered) {
      const prev = existingByVersion.get(migration.version);
      if (prev) {
        if (prev.checksum !== migration.checksum) {
          throw new Error(
            `Schema migration checksum mismatch at v${migration.version} (${migration.name}): expected ${prev.checksum}, got ${migration.checksum}`,
          );
        }
        skipped.push(migration.version);
        continue;
      }
      migration.up(this);
      this.exec(
        'INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)',
        migration.version,
        migration.name,
        migration.checksum,
        nowIso(),
      );
      applied.push(migration.version);
      currentVersion = Math.max(currentVersion, migration.version);
    }

    return { currentVersion, applied, skipped };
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

/**
 * Request-scoped DataLoader-style query batcher: coalesces concurrent `load(key)`
 * calls within the same microtask tick into a single batch loader invocation and
 * memoizes results for the lifetime of the batcher.
 */
export function createQueryBatcher<K, V>(
  loader: (keys: readonly K[]) => Promise<Map<K, V>> | Map<K, V>,
  options: { maxBatchSize?: number } = {},
): QueryBatcher<K, V> {
  const maxBatchSize = Math.max(1, options.maxBatchSize ?? 100);
  const cache = new Map<K, Promise<V | undefined>>();
  let pending: Array<{
    key: K;
    resolve: (value: V | undefined) => void;
    reject: (reason: unknown) => void;
  }> = [];
  let scheduled = false;

  const dispatch = async (): Promise<void> => {
    scheduled = false;
    while (pending.length > 0) {
      const chunk = pending.splice(0, maxBatchSize);
      const uniqueKeys = Array.from(new Set(chunk.map((item) => item.key)));
      try {
        const resultMap = await loader(uniqueKeys);
        for (const item of chunk) {
          item.resolve(resultMap.get(item.key));
        }
      } catch (err) {
        for (const item of chunk) {
          cache.delete(item.key);
          item.reject(err);
        }
      }
    }
  };

  const load = (key: K): Promise<V | undefined> => {
    const cached = cache.get(key);
    if (cached) return cached;

    const promise = new Promise<V | undefined>((resolve, reject) => {
      pending.push({ key, resolve, reject });
      if (!scheduled) {
        scheduled = true;
        queueMicrotask(() => {
          void dispatch();
        });
      }
    });
    cache.set(key, promise);
    return promise;
  };

  return {
    load,
    async loadMany(keys: readonly K[]): Promise<Map<K, V>> {
      const results = await Promise.all(keys.map(async (k) => [k, await load(k)] as const));
      const out = new Map<K, V>();
      for (const [k, v] of results) {
        if (v !== undefined) out.set(k, v);
      }
      return out;
    },
    prime(key: K, value: V): void {
      cache.set(key, Promise.resolve(value));
    },
    clear(key?: K): void {
      if (key === undefined) {
        cache.clear();
      } else {
        cache.delete(key);
      }
    },
  };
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
        // cf-sec-ignore: cf-do-sql-interp (audited static union table name)
        this.sql.exec(`DELETE FROM ${this.table} WHERE key = ?`, key);
        return { allowed: true, retryAfter: 0 };
      }
      // Lockout elapsed: allow a fresh attempt while keeping strike history for backoff escalation.
      // cf-sec-ignore: cf-do-sql-interp (audited static union table name)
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

    // cf-sec-ignore: cf-do-sql-interp (audited static union table name)
    this.sql.exec(`UPDATE ${this.table} SET count = ? WHERE key = ?`, nextCount, key);
  }

  consume(key: string, limit: number): { allowed: boolean; retryAfter: number } {
    const status = this.check(key, limit);
    if (!status.allowed) return status;
    this.recordFailure(key, limit);
    return status;
  }

  clear(key: string): void {
    // cf-sec-ignore: cf-do-sql-interp (audited static union table name)
    this.sql.exec(`DELETE FROM ${this.table} WHERE key = ?`, key);
  }
}
