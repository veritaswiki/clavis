import { withBoundedDeadline } from './invariants';
import { WorkflowMachine, type WorkflowStateName } from './state-machine';

/**
 * Durable multi-step workflow and Saga orchestration engine with serializable
 * checkpoint state, idempotent resume, per-step retry/timeout, and LIFO
 * compensation stack on failure.
 */

export interface StepRetryPolicy {
  /** Total attempts including the initial run (default `1`). */
  readonly maxAttempts: number;
  /** Base delay in ms for exponential backoff (default `25`). */
  readonly baseDelayMs?: number;
  /** Cap delay in ms (default `2000`). */
  readonly maxDelayMs?: number;
  /** Optional jitter ratio 0..1 (default `0.2`). */
  readonly jitter?: number;
  /** Optional predicate to decide whether an error is retryable. */
  readonly retryIf?: (error: unknown, attempt: number) => boolean;
}

export interface WorkflowStep<Ctx, Out = unknown> {
  readonly name: string;
  readonly execute: (ctx: Ctx, signal: AbortSignal) => Promise<Out> | Out;
  readonly compensate?: (
    ctx: Ctx,
    stepOutput: Out,
    error: unknown,
  ) => Promise<void> | void;
  readonly retry?: StepRetryPolicy;
  readonly timeoutMs?: number;
}

export interface CompensationFailure {
  readonly step: string;
  readonly message: string;
}

export interface WorkflowState<Ctx> {
  readonly id: string;
  readonly status: WorkflowStateName;
  readonly context: Ctx;
  readonly completedSteps: readonly string[];
  readonly stepResults: Readonly<Record<string, unknown>>;
  readonly compensatedSteps: readonly string[];
  readonly compensationFailures: readonly CompensationFailure[];
  readonly attemptCounts: Readonly<Record<string, number>>;
  readonly failedStep: string | null;
  readonly error: string | null;
  readonly startedAt: string;
  readonly updatedAt: string;
}

export interface WorkflowRunOptions<Ctx> {
  /** Called after every state transition / step completion to persist checkpoints. */
  readonly onCheckpoint?: (state: WorkflowState<Ctx>) => Promise<void> | void;
  /** Optional injectable sleep function for deterministic tests. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Optional injectable RNG (returns 0..1) for deterministic jitter in tests. */
  readonly random?: () => number;
  /** Optional injectable clock (returns ISO timestamp). */
  readonly nowIso?: () => string;
  /** Default step timeout in ms if not set per step (default `30000`). */
  readonly defaultTimeoutMs?: number;
  /** Retry attempts for compensation handlers (default `2`). */
  readonly compensationRetries?: number;
}

export interface WorkflowRunResult<Ctx> {
  readonly ok: boolean;
  readonly state: WorkflowState<Ctx>;
  readonly cause?: unknown;
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function computeBackoffMs(
  attempt: number,
  policy: StepRetryPolicy,
  random: () => number,
): number {
  const base = policy.baseDelayMs ?? 25;
  const max = policy.maxDelayMs ?? 2_000;
  const jitter = Math.max(0, Math.min(1, policy.jitter ?? 0.2));
  const raw = Math.min(max, base * 2 ** Math.max(0, attempt - 1));
  const spread = raw * jitter;
  return Math.max(0, Math.round(raw - spread + random() * spread * 2));
}

async function executeStepWithPolicy<Ctx, Out>(
  step: WorkflowStep<Ctx, Out>,
  ctx: Ctx,
  options: {
    sleep: (ms: number) => Promise<void>;
    random: () => number;
    defaultTimeoutMs: number;
    onAttempt: (count: number) => void;
  },
): Promise<Out> {
  const maxAttempts = Math.max(1, step.retry?.maxAttempts ?? 1);
  const timeoutMs = step.timeoutMs ?? options.defaultTimeoutMs;
  let lastErr: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    options.onAttempt(attempt);
    try {
      return await withBoundedDeadline(
        async (signal) => await step.execute(ctx, signal),
        timeoutMs,
        `workflow.step.${step.name}`,
      );
    } catch (err) {
      lastErr = err;
      const canRetry =
        attempt < maxAttempts &&
        (step.retry?.retryIf ? step.retry.retryIf(err, attempt) : true);
      if (!canRetry) break;
      const delayMs = computeBackoffMs(attempt, step.retry ?? { maxAttempts }, options.random);
      if (delayMs > 0) await options.sleep(delayMs);
    }
  }
  throw lastErr;
}

function assertUniqueStepNames<Ctx>(steps: readonly WorkflowStep<Ctx, unknown>[]): void {
  const seen = new Set<string>();
  for (const step of steps) {
    if (!step.name) throw new Error('Workflow step name must be non-empty');
    if (seen.has(step.name)) {
      throw new Error(`Duplicate workflow step name: "${step.name}"`);
    }
    seen.add(step.name);
  }
}

/**
 * Create an initial serializable `WorkflowState` in `'pending'` status.
 */
export function createWorkflowState<Ctx>(
  id: string,
  context: Ctx,
  nowIso = () => new Date().toISOString(),
): WorkflowState<Ctx> {
  const ts = nowIso();
  return {
    id,
    status: WorkflowMachine.initial,
    context,
    completedSteps: [],
    stepResults: {},
    compensatedSteps: [],
    compensationFailures: [],
    attemptCounts: {},
    failedStep: null,
    error: null,
    startedAt: ts,
    updatedAt: ts,
  };
}

/**
 * Execute a multi-step workflow from scratch, persisting checkpoints and
 * running LIFO compensation on failure.
 */
export async function runWorkflow<Ctx>(
  id: string,
  steps: readonly WorkflowStep<Ctx, any>[],
  initialContext: Ctx,
  options: WorkflowRunOptions<Ctx> = {},
): Promise<WorkflowRunResult<Ctx>> {
  const initialState = createWorkflowState(id, initialContext, options.nowIso);
  return resumeWorkflow(initialState, steps, options);
}

/**
 * Resume an existing serializable `WorkflowState` idempotently.
 * - Already-completed steps are skipped using their recorded `stepResults`.
 * - Terminal states (`completed`, `compensated`, `failed`) return immediately.
 * - If a step fails, completed steps with a `compensate` handler are rolled
 *   back in strict LIFO order.
 */
export async function resumeWorkflow<Ctx>(
  existingState: WorkflowState<Ctx>,
  steps: readonly WorkflowStep<Ctx, any>[],
  options: WorkflowRunOptions<Ctx> = {},
): Promise<WorkflowRunResult<Ctx>> {
  assertUniqueStepNames(steps);

  if (WorkflowMachine.isTerminal(existingState.status)) {
    return {
      ok: existingState.status === 'completed',
      state: existingState,
    };
  }

  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  const nowIso = options.nowIso ?? (() => new Date().toISOString());
  const defaultTimeoutMs = options.defaultTimeoutMs ?? 30_000;
  const compensationRetries = Math.max(1, options.compensationRetries ?? 2);

  let status: WorkflowStateName = existingState.status;
  if (status === 'pending') {
    status = WorkflowMachine.transitionOrThrow(status, 'start', undefined).state;
  } else if (status === 'paused') {
    status = WorkflowMachine.transitionOrThrow(status, 'resume', undefined).state;
  }

  const completedSteps = [...existingState.completedSteps];
  const stepResults: Record<string, unknown> = { ...existingState.stepResults };
  const compensatedSteps = [...existingState.compensatedSteps];
  const compensationFailures: CompensationFailure[] = [...existingState.compensationFailures];
  const attemptCounts: Record<string, number> = { ...existingState.attemptCounts };

  let currentState: WorkflowState<Ctx> = {
    ...existingState,
    status,
    completedSteps: [...completedSteps],
    stepResults: { ...stepResults },
    compensatedSteps: [...compensatedSteps],
    compensationFailures: [...compensationFailures],
    attemptCounts: { ...attemptCounts },
    updatedAt: nowIso(),
  };

  const checkpoint = async (patch: Partial<WorkflowState<Ctx>> = {}): Promise<void> => {
    currentState = {
      ...currentState,
      ...patch,
      completedSteps: [...completedSteps],
      stepResults: { ...stepResults },
      compensatedSteps: [...compensatedSteps],
      compensationFailures: [...compensationFailures],
      attemptCounts: { ...attemptCounts },
      updatedAt: nowIso(),
    };
    if (options.onCheckpoint) {
      await options.onCheckpoint(currentState);
    }
  };

  await checkpoint();

  const stepByName = new Map(steps.map((s) => [s.name, s]));

  for (const step of steps) {
    if (completedSteps.includes(step.name)) {
      continue;
    }

    try {
      const result = await executeStepWithPolicy(step, currentState.context, {
        sleep,
        random,
        defaultTimeoutMs,
        onAttempt: (count) => {
          attemptCounts[step.name] = (existingState.attemptCounts[step.name] ?? 0) + count;
        },
      });
      stepResults[step.name] = result;
      completedSteps.push(step.name);
      await checkpoint();
    } catch (stepErr) {
      const errMsg = errorMessage(stepErr);
      const compensatable = [...completedSteps]
        .reverse()
        .filter((name) => !compensatedSteps.includes(name) && stepByName.get(name)?.compensate);

      if (compensatable.length === 0) {
        const failedStatus = WorkflowMachine.transitionOrThrow(
          currentState.status,
          'fail',
          undefined,
        ).state;
        await checkpoint({
          status: failedStatus,
          failedStep: step.name,
          error: errMsg,
        });
        return { ok: false, state: currentState, cause: stepErr };
      }

      const compStatus = WorkflowMachine.transitionOrThrow(
        currentState.status,
        'begin_compensation',
        undefined,
      ).state;
      await checkpoint({
        status: compStatus,
        failedStep: step.name,
        error: errMsg,
      });

      for (const name of compensatable) {
        const compStep = stepByName.get(name)!;
        let compErr: unknown = null;
        let compOk = false;
        for (let attempt = 1; attempt <= compensationRetries; attempt += 1) {
          try {
            await compStep.compensate!(currentState.context, stepResults[name], stepErr);
            compOk = true;
            break;
          } catch (err) {
            compErr = err;
            if (attempt < compensationRetries) {
              await sleep(Math.min(500, 20 * 2 ** (attempt - 1)));
            }
          }
        }
        if (compOk) {
          compensatedSteps.push(name);
        } else {
          compensationFailures.push({ step: name, message: errorMessage(compErr) });
        }
        await checkpoint();
      }

      const finalStatus = WorkflowMachine.transitionOrThrow(
        currentState.status,
        compensationFailures.length === 0 ? 'compensation_succeeded' : 'fail',
        undefined,
      ).state;
      await checkpoint({ status: finalStatus });
      return { ok: false, state: currentState, cause: stepErr };
    }
  }

  const completedStatus = WorkflowMachine.transitionOrThrow(
    currentState.status,
    'complete',
    undefined,
  ).state;
  await checkpoint({ status: completedStatus });
  return { ok: true, state: currentState };
}

/** Alias for `runWorkflow` emphasizing Saga LIFO compensation semantics. */
export const runSaga = runWorkflow;
