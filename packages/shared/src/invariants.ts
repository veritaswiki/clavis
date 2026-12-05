/**
 * Formal correctness invariants for Clavis:
 * - Vacuous truth guards (`nonEmptyEvery`, `nonEmptySome`, `assertNonEmpty`)
 * - Linearizability / monotonic fencing tokens & CAS (`FencingGuard`)
 * - Deadlock freedom via DAG lock-ordering & re-entrancy guard (`LockOrderGraph`)
 * - Liveness via bounded execution deadlines (`withBoundedDeadline`)
 */

// --------------------------------------------------------------- Vacuous Truth Guards (#40)

/**
 * Non-vacuous universal quantifier: returns `false` on empty collections
 * instead of JavaScript's vacuous `[].every(...) === true`.
 */
export function nonEmptyEvery<T>(
  items: readonly T[],
  predicate: (item: T, index: number, array: readonly T[]) => boolean,
): boolean {
  if (items.length === 0) return false;
  return items.every(predicate);
}

/**
 * Non-vacuous existential quantifier: explicitly rejects empty collections
 * and returns `true` iff at least one element satisfies `predicate`.
 */
export function nonEmptySome<T>(
  items: readonly T[],
  predicate: (item: T, index: number, array: readonly T[]) => boolean,
): boolean {
  if (items.length === 0) return false;
  return items.some(predicate);
}

/**
 * Assert that a collection is non-empty and narrow its type to a non-empty
 * readonly tuple `[T, ...T[]]`.
 */
export function assertNonEmpty<T>(
  items: readonly T[],
  label = 'collection',
): readonly [T, ...T[]] {
  if (items.length === 0) {
    throw new Error(`Expected non-empty ${label} (vacuous truth guard)`);
  }
  return items as readonly [T, ...T[]];
}

// ----------------------------------------------------------- Linearizability & Fencing (#39)

export interface FencingToken {
  readonly scope: string;
  readonly epoch: number;
  readonly revision: number;
  readonly issuedAtMs: number;
}

export interface FencingCheckResult {
  readonly ok: boolean;
  readonly currentEpoch: number;
  readonly currentRevision: number;
  readonly reason?: 'scope_mismatch' | 'stale_epoch' | 'revision_conflict';
}

export function createFencingToken(
  scope: string,
  epoch: number,
  revision: number,
  issuedAtMs = Date.now(),
): FencingToken {
  if (typeof scope !== 'string' || scope.length === 0) {
    throw new Error('FencingToken scope must be non-empty');
  }
  if (!Number.isSafeInteger(epoch) || epoch < 1) {
    throw new Error('FencingToken epoch must be a positive safe integer');
  }
  if (!Number.isSafeInteger(revision) || revision < 0) {
    throw new Error('FencingToken revision must be a non-negative safe integer');
  }
  if (typeof issuedAtMs !== 'number' || !Number.isFinite(issuedAtMs)) {
    throw new Error('FencingToken issuedAtMs must be a finite number');
  }
  return Object.freeze({ scope, epoch, revision, issuedAtMs });
}

/**
 * Monotonic fencing token + optimistic CAS revision guard for linearizable
 * state transitions and session read-your-writes watermarks.
 */
export class FencingGuard {
  readonly scope: string;
  private epoch: number;
  private revision: number;

  constructor(scope: string, initialEpoch = 1, initialRevision = 0) {
    if (typeof scope !== 'string' || scope.length === 0) {
      throw new Error('FencingGuard scope must be non-empty');
    }
    if (!Number.isSafeInteger(initialEpoch) || initialEpoch < 1) {
      throw new Error('FencingGuard initialEpoch must be a positive safe integer');
    }
    if (!Number.isSafeInteger(initialRevision) || initialRevision < 0) {
      throw new Error('FencingGuard initialRevision must be a non-negative safe integer');
    }
    this.scope = scope;
    this.epoch = initialEpoch;
    this.revision = initialRevision;
  }

  /** Current highest accepted token. */
  current(): FencingToken {
    return createFencingToken(this.scope, this.epoch, this.revision);
  }

  /** Issue the next strictly monotonic epoch (e.g., on leader/DO failover). */
  nextEpoch(nowMs = Date.now()): FencingToken {
    if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
      throw new Error('FencingGuard nextEpoch timestamp must be a finite number');
    }
    if (this.epoch >= Number.MAX_SAFE_INTEGER) {
      throw new Error('FencingGuard epoch overflow: cannot exceed Number.MAX_SAFE_INTEGER');
    }
    this.epoch += 1;
    return createFencingToken(this.scope, this.epoch, this.revision, nowMs);
  }

  /**
   * Compare-and-swap commit: accepts only if `token.scope === this.scope`,
   * `token.epoch >= this.epoch`, and `token.revision === this.revision`.
   * On success, advances `epoch` to `token.epoch` and increments `revision`.
   */
  commit(token: FencingToken): FencingCheckResult {
    if (token.scope !== this.scope) {
      return {
        ok: false,
        currentEpoch: this.epoch,
        currentRevision: this.revision,
        reason: 'scope_mismatch',
      };
    }
    if (!Number.isSafeInteger(token.epoch) || token.epoch < 1 || token.epoch < this.epoch) {
      return {
        ok: false,
        currentEpoch: this.epoch,
        currentRevision: this.revision,
        reason: 'stale_epoch',
      };
    }
    if (!Number.isSafeInteger(token.revision) || token.revision < 0 || token.revision !== this.revision) {
      return {
        ok: false,
        currentEpoch: this.epoch,
        currentRevision: this.revision,
        reason: 'revision_conflict',
      };
    }
    if (this.revision >= Number.MAX_SAFE_INTEGER) {
      throw new Error('FencingGuard revision overflow: cannot exceed Number.MAX_SAFE_INTEGER');
    }
    this.epoch = token.epoch;
    this.revision += 1;
    return {
      ok: true,
      currentEpoch: this.epoch,
      currentRevision: this.revision,
    };
  }

  /** True iff the current revision satisfies a client's read-your-writes watermark. */
  satisfiesWatermark(minRevision: number): boolean {
    if (!Number.isSafeInteger(minRevision) || minRevision < 0) {
      return false;
    }
    return this.revision >= minRevision;
  }
}

// ------------------------------------------------------------ Deadlock Freedom & DAG (#38)

export class LockOrderViolationError extends Error {
  readonly held: readonly string[];
  readonly requested: string;
  readonly code: 'REENTRANT_LOCK' | 'LOCK_ORDER_CYCLE' | 'UNKNOWN_LOCK_RESOURCE';

  constructor(
    code: 'REENTRANT_LOCK' | 'LOCK_ORDER_CYCLE' | 'UNKNOWN_LOCK_RESOURCE',
    message: string,
    held: readonly string[],
    requested: string,
  ) {
    super(message);
    this.name = 'LockOrderViolationError';
    this.code = code;
    this.held = held;
    this.requested = requested;
  }
}

/**
 * Directed Acyclic Graph (DAG) lock-order validator and re-entrancy guard.
 * Enforces a strict partial order across distributed resources (e.g.
 * `AccountDO -> IdentityDO -> VaultDO -> GatewayDO -> RealtimeDO`) so circular
 * wait (deadlock) is structurally impossible.
 */
export class LockOrderGraph {
  private readonly edges = new Map<string, Set<string>>();
  private readonly rank = new Map<string, number>();

  constructor(orderedResources: readonly string[] = []) {
    for (let i = 0; i < orderedResources.length; i += 1) {
      const res = orderedResources[i]!;
      this.addResource(res, i);
      if (i > 0) {
        this.addEdge(orderedResources[i - 1]!, res);
      }
    }
  }

  addResource(resource: string, explicitRank?: number): void {
    if (typeof resource !== 'string' || resource.length === 0) {
      throw new Error('LockOrderGraph resource must be a non-empty string');
    }
    if (explicitRank !== undefined && (typeof explicitRank !== 'number' || !Number.isFinite(explicitRank))) {
      throw new Error('LockOrderGraph explicitRank must be a finite number');
    }
    if (!this.edges.has(resource)) {
      this.edges.set(resource, new Set());
    }
    if (explicitRank !== undefined) {
      this.rank.set(resource, explicitRank);
    }
  }

  /**
   * Declare that `before` must be acquired strictly before `after`.
   * Throws `LockOrderViolationError` if adding the edge creates a cycle.
   */
  addEdge(before: string, after: string): void {
    if (typeof before !== 'string' || before.length === 0) {
      throw new Error('LockOrderGraph resource must be a non-empty string');
    }
    if (typeof after !== 'string' || after.length === 0) {
      throw new Error('LockOrderGraph resource must be a non-empty string');
    }
    if (before === after) {
      throw new LockOrderViolationError(
        'LOCK_ORDER_CYCLE',
        `Self-loop lock edge is forbidden: ${before} -> ${after}`,
        [before],
        after,
      );
    }
    this.addResource(before);
    this.addResource(after);
    if (this.canReach(after, before)) {
      throw new LockOrderViolationError(
        'LOCK_ORDER_CYCLE',
        `Lock edge ${before} -> ${after} would introduce a cycle`,
        [before],
        after,
      );
    }
    this.edges.get(before)!.add(after);
  }

  /** True if `target` is reachable from `source` in the lock-order DAG. */
  canReach(source: string, target: string): boolean {
    if (source === target) return true;
    const visited = new Set<string>();
    const stack = [source];
    while (stack.length > 0) {
      const node = stack.pop()!;
      if (visited.has(node)) continue;
      visited.add(node);
      const nexts = this.edges.get(node);
      if (!nexts) continue;
      for (const next of nexts) {
        if (next === target) return true;
        if (!visited.has(next)) stack.push(next);
      }
    }
    return false;
  }

  /** Verify the entire graph is cycle-free (always true when built via `addEdge`). */
  isAcyclic(): boolean {
    const state = new Map<string, 0 | 1 | 2>();
    const dfs = (node: string): boolean => {
      state.set(node, 1);
      for (const next of this.edges.get(node) ?? []) {
        const s = state.get(next) ?? 0;
        if (s === 1) return false;
        if (s === 0 && !dfs(next)) return false;
      }
      state.set(node, 2);
      return true;
    };
    for (const node of this.edges.keys()) {
      if ((state.get(node) ?? 0) === 0 && !dfs(node)) return false;
    }
    return true;
  }

  /**
   * Create an execution-scoped lock guard that tracks currently held locks,
   * forbids re-entrant acquisition, and enforces DAG ordering.
   */
  createGuard(): LockScopeGuard {
    return new LockScopeGuard(this);
  }

  /** @internal */
  assertCanAcquire(held: readonly string[], requested: string): void {
    if (held.includes(requested)) {
      throw new LockOrderViolationError(
        'REENTRANT_LOCK',
        `Re-entrant lock acquisition denied for "${requested}"`,
        [...held],
        requested,
      );
    }
    for (const current of held) {
      if (this.canReach(requested, current)) {
        throw new LockOrderViolationError(
          'LOCK_ORDER_CYCLE',
          `Lock order violation: cannot acquire "${requested}" while holding "${current}"`,
          [...held],
          requested,
        );
      }
      const heldRank = this.rank.get(current);
      const reqRank = this.rank.get(requested);
      if (heldRank !== undefined && reqRank !== undefined && reqRank <= heldRank) {
        throw new LockOrderViolationError(
          'LOCK_ORDER_CYCLE',
          `Lock rank violation: "${requested}" (rank ${reqRank}) cannot be acquired after "${current}" (rank ${heldRank})`,
          [...held],
          requested,
        );
      }
    }
  }
}

export class LockScopeGuard {
  private readonly held: string[] = [];

  constructor(private readonly graph: LockOrderGraph) {}

  acquire(resource: string): void {
    this.graph.assertCanAcquire(this.held, resource);
    this.held.push(resource);
  }

  release(resource: string): void {
    const idx = this.held.lastIndexOf(resource);
    if (idx !== -1) {
      this.held.splice(idx, 1);
    }
  }

  currentHeld(): readonly string[] {
    return [...this.held];
  }

  async withLock<T>(resource: string, fn: () => Promise<T> | T): Promise<T> {
    this.acquire(resource);
    try {
      return await fn();
    } finally {
      this.release(resource);
    }
  }
}

/** Canonical Clavis Durable Object lock hierarchy to prevent cross-DO deadlocks. */
export const CLAVIS_DO_LOCK_ORDER = Object.freeze([
  'AccountDO',
  'IdentityDO',
  'VaultDO',
  'GatewayDO',
  'RealtimeDO',
] as const);

// ------------------------------------------------------------------ Liveness Watchdog (#37)

const MAX_BOUNDED_DEADLINE_MS = 2_147_483_647;

export class DeadlineExceededError extends Error {
  readonly timeoutMs: number;
  readonly label: string;

  constructor(label: string, timeoutMs: number) {
    super(`Operation "${label}" exceeded bounded deadline of ${timeoutMs}ms`);
    this.name = 'DeadlineExceededError';
    this.label = label;
    this.timeoutMs = timeoutMs;
  }
}

export function isDeadlineExpired(deadlineAtMs: number, nowMs = Date.now()): boolean {
  if (!Number.isFinite(deadlineAtMs) || !Number.isFinite(nowMs)) {
    return true;
  }
  return nowMs >= deadlineAtMs;
}

/**
 * Liveness watchdog: guarantees an async operation settles within `timeoutMs`
 * or rejects with `DeadlineExceededError`, passing an `AbortSignal` so the
 * callee can cancel underlying I/O promptly.
 */
export async function withBoundedDeadline<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  label = 'operation',
): Promise<T> {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_BOUNDED_DEADLINE_MS) {
    throw new Error(
      `timeoutMs must be a positive finite number <= ${MAX_BOUNDED_DEADLINE_MS} (got ${timeoutMs})`,
    );
  }
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort(new DeadlineExceededError(label, timeoutMs));
      reject(new DeadlineExceededError(label, timeoutMs));
    }, timeoutMs);
  });

  try {
    return await Promise.race([fn(controller.signal), timeoutPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
