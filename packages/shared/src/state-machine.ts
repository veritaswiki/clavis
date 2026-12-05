/**
 * Explicit finite state machine (FSM) primitives with exhaustive transition
 * tables, guard predicates, illegal-transition rejection, and concrete Clavis
 * domain machines (`ApprovalMachine`, `SessionMachine`, `WorkflowMachine`,
 * `CircuitBreakerMachine`, `SyncMachine`).
 */

export interface TransitionRule<S extends string, C> {
  readonly target: S;
  readonly guard?: (ctx: C) => boolean;
  readonly guardReason?: string;
  readonly reduce?: (ctx: C) => C;
}

export interface StateMachineSpec<S extends string, E extends string, C> {
  readonly name: string;
  readonly initial: S;
  readonly terminalStates?: readonly S[];
  readonly transitions: Readonly<Record<S, Partial<Record<E, TransitionRule<S, C>>>>>;
}

export type TransitionOutcome<S extends string, E extends string, C> =
  | { readonly ok: true; readonly from: S; readonly to: S; readonly event: E; readonly context: C }
  | {
      readonly ok: false;
      readonly from: S;
      readonly event: E;
      readonly reason: 'illegal_transition' | 'guard_rejected' | 'terminal_state';
      readonly detail: string;
    };

export class IllegalTransitionError extends Error {
  readonly machine: string;
  readonly from: string;
  readonly event: string;
  readonly reason: 'illegal_transition' | 'guard_rejected' | 'terminal_state';

  constructor(
    machine: string,
    from: string,
    event: string,
    reason: 'illegal_transition' | 'guard_rejected' | 'terminal_state',
    detail: string,
  ) {
    super(`[${machine}] ${detail}`);
    this.name = 'IllegalTransitionError';
    this.machine = machine;
    this.from = from;
    this.event = event;
    this.reason = reason;
  }
}

export interface StateMachine<S extends string, E extends string, C> {
  readonly name: string;
  readonly initial: S;
  readonly terminalStates: ReadonlySet<S>;
  isTerminal(state: S): boolean;
  allowedEvents(state: S): readonly E[];
  canTransition(state: S, event: E, ctx: C): boolean;
  transition(state: S, event: E, ctx: C): TransitionOutcome<S, E, C>;
  transitionOrThrow(state: S, event: E, ctx: C): { state: S; context: C };
}

export function defineStateMachine<S extends string, E extends string, C = undefined>(
  spec: StateMachineSpec<S, E, C>,
): StateMachine<S, E, C> {
  const terminalSet = new Set<S>(spec.terminalStates ?? []);

  const transition = (state: S, event: E, ctx: C): TransitionOutcome<S, E, C> => {
    if (terminalSet.has(state)) {
      return {
        ok: false,
        from: state,
        event,
        reason: 'terminal_state',
        detail: `Cannot apply event "${event}" to terminal state "${state}"`,
      };
    }
    const row = spec.transitions[state];
    const rule = row ? row[event] : undefined;
    if (!rule) {
      return {
        ok: false,
        from: state,
        event,
        reason: 'illegal_transition',
        detail: `Illegal transition from "${state}" on event "${event}"`,
      };
    }
    if (rule.guard && !rule.guard(ctx)) {
      return {
        ok: false,
        from: state,
        event,
        reason: 'guard_rejected',
        detail: rule.guardReason ?? `Guard rejected transition "${state}" --(${event})--> "${rule.target}"`,
      };
    }
    const nextCtx = rule.reduce ? rule.reduce(ctx) : ctx;
    return {
      ok: true,
      from: state,
      to: rule.target,
      event,
      context: nextCtx,
    };
  };

  return {
    name: spec.name,
    initial: spec.initial,
    terminalStates: terminalSet,
    isTerminal: (state) => terminalSet.has(state),
    allowedEvents: (state) => {
      if (terminalSet.has(state)) return [];
      const row = spec.transitions[state];
      return row ? (Object.keys(row) as E[]) : [];
    },
    canTransition: (state, event, ctx) => transition(state, event, ctx).ok,
    transition,
    transitionOrThrow: (state, event, ctx) => {
      const outcome = transition(state, event, ctx);
      if (!outcome.ok) {
        throw new IllegalTransitionError(
          spec.name,
          outcome.from,
          outcome.event,
          outcome.reason,
          outcome.detail,
        );
      }
      return { state: outcome.to, context: outcome.context };
    },
  };
}

// -------------------------------------------------------- Concrete Clavis Domain Machines

export type ApprovalState = 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';
export type ApprovalEvent = 'approve' | 'deny' | 'expire' | 'cancel';
export interface ApprovalContext {
  readonly actorAuthorized: boolean;
  readonly expired?: boolean;
}

export const ApprovalMachine = /*#__PURE__*/ defineStateMachine<
  ApprovalState,
  ApprovalEvent,
  ApprovalContext
>({
  name: 'ApprovalMachine',
  initial: 'pending',
  terminalStates: ['approved', 'denied', 'expired', 'cancelled'],
  transitions: {
    pending: {
      approve: {
        target: 'approved',
        guard: (ctx) => ctx.actorAuthorized && !ctx.expired,
        guardReason: 'Approval requires an authorized actor and a non-expired request',
      },
      deny: {
        target: 'denied',
        guard: (ctx) => ctx.actorAuthorized,
        guardReason: 'Denial requires an authorized actor',
      },
      expire: { target: 'expired' },
      cancel: { target: 'cancelled' },
    },
    approved: {},
    denied: {},
    expired: {},
    cancelled: {},
  },
});

export type SessionState =
  | 'initializing'
  | 'active'
  | 'step_up_required'
  | 'idle_locked'
  | 'revoked'
  | 'expired';
export type SessionEvent =
  | 'authenticate'
  | 'require_step_up'
  | 'complete_step_up'
  | 'idle_timeout'
  | 'unlock'
  | 'revoke'
  | 'expire';
export interface SessionContext {
  readonly hasValidProof?: boolean;
}

export const SessionMachine = /*#__PURE__*/ defineStateMachine<
  SessionState,
  SessionEvent,
  SessionContext
>({
  name: 'SessionMachine',
  initial: 'initializing',
  terminalStates: ['revoked', 'expired'],
  transitions: {
    initializing: {
      authenticate: {
        target: 'active',
        guard: (ctx) => ctx.hasValidProof !== false,
        guardReason: 'Valid authentication proof is required',
      },
      revoke: { target: 'revoked' },
      expire: { target: 'expired' },
    },
    active: {
      require_step_up: { target: 'step_up_required' },
      idle_timeout: { target: 'idle_locked' },
      revoke: { target: 'revoked' },
      expire: { target: 'expired' },
    },
    step_up_required: {
      complete_step_up: {
        target: 'active',
        guard: (ctx) => ctx.hasValidProof === true,
        guardReason: 'Fresh step-up proof is required to resume session',
      },
      revoke: { target: 'revoked' },
      expire: { target: 'expired' },
    },
    idle_locked: {
      unlock: {
        target: 'active',
        guard: (ctx) => ctx.hasValidProof === true,
        guardReason: 'Re-authentication proof is required to unlock idle session',
      },
      revoke: { target: 'revoked' },
      expire: { target: 'expired' },
    },
    revoked: {},
    expired: {},
  },
});

export type WorkflowStateName =
  | 'pending'
  | 'running'
  | 'paused'
  | 'compensating'
  | 'completed'
  | 'failed'
  | 'compensated';
export type WorkflowEvent =
  | 'start'
  | 'pause'
  | 'resume'
  | 'complete'
  | 'begin_compensation'
  | 'compensation_succeeded'
  | 'fail';

export const WorkflowMachine = /*#__PURE__*/ defineStateMachine<
  WorkflowStateName,
  WorkflowEvent,
  undefined
>({
  name: 'WorkflowMachine',
  initial: 'pending',
  terminalStates: ['completed', 'failed', 'compensated'],
  transitions: {
    pending: {
      start: { target: 'running' },
      fail: { target: 'failed' },
    },
    running: {
      pause: { target: 'paused' },
      complete: { target: 'completed' },
      begin_compensation: { target: 'compensating' },
      fail: { target: 'failed' },
    },
    paused: {
      resume: { target: 'running' },
      begin_compensation: { target: 'compensating' },
      fail: { target: 'failed' },
    },
    compensating: {
      compensation_succeeded: { target: 'compensated' },
      fail: { target: 'failed' },
    },
    completed: {},
    failed: {},
    compensated: {},
  },
});

export type CircuitBreakerState = 'closed' | 'open' | 'half_open';
export type CircuitBreakerEvent = 'trip' | 'cooldown_elapsed' | 'probe_success' | 'probe_failure' | 'reset';
export interface CircuitBreakerContext {
  readonly failureCount: number;
  readonly failureThreshold: number;
}

export const CircuitBreakerMachine = /*#__PURE__*/ defineStateMachine<
  CircuitBreakerState,
  CircuitBreakerEvent,
  CircuitBreakerContext
>({
  name: 'CircuitBreakerMachine',
  initial: 'closed',
  transitions: {
    closed: {
      trip: {
        target: 'open',
        guard: (ctx) => ctx.failureCount >= ctx.failureThreshold,
        guardReason: 'Failure count has not reached threshold',
      },
      reset: {
        target: 'closed',
        reduce: (ctx) => ({ ...ctx, failureCount: 0 }),
      },
    },
    open: {
      cooldown_elapsed: { target: 'half_open' },
      reset: {
        target: 'closed',
        reduce: (ctx) => ({ ...ctx, failureCount: 0 }),
      },
    },
    half_open: {
      probe_success: {
        target: 'closed',
        reduce: (ctx) => ({ ...ctx, failureCount: 0 }),
      },
      probe_failure: { target: 'open' },
      reset: {
        target: 'closed',
        reduce: (ctx) => ({ ...ctx, failureCount: 0 }),
      },
    },
  },
});

export type SyncState = 'idle' | 'syncing' | 'conflict' | 'offline' | 'error';
export type SyncEvent =
  | 'start_sync'
  | 'sync_succeeded'
  | 'detect_conflict'
  | 'resolve_conflict'
  | 'go_offline'
  | 'go_online'
  | 'sync_failed'
  | 'reset';
export interface SyncContext {
  readonly online: boolean;
  readonly conflictResolved?: boolean;
}

export const SyncMachine = /*#__PURE__*/ defineStateMachine<SyncState, SyncEvent, SyncContext>({
  name: 'SyncMachine',
  initial: 'idle',
  transitions: {
    idle: {
      start_sync: {
        target: 'syncing',
        guard: (ctx) => ctx.online,
        guardReason: 'Cannot start sync while offline',
      },
      go_offline: { target: 'offline' },
    },
    syncing: {
      sync_succeeded: { target: 'idle' },
      detect_conflict: { target: 'conflict' },
      go_offline: { target: 'offline' },
      sync_failed: { target: 'error' },
    },
    conflict: {
      resolve_conflict: {
        target: 'idle',
        guard: (ctx) => ctx.conflictResolved === true,
        guardReason: 'Conflict resolution must be confirmed before returning to idle',
      },
      go_offline: { target: 'offline' },
    },
    offline: {
      go_online: {
        target: 'idle',
        guard: (ctx) => ctx.online,
        guardReason: 'Network connectivity required to leave offline state',
      },
    },
    error: {
      start_sync: {
        target: 'syncing',
        guard: (ctx) => ctx.online,
        guardReason: 'Cannot retry sync while offline',
      },
      go_offline: { target: 'offline' },
      reset: { target: 'idle' },
    },
  },
});
