import { Data } from 'effect';

/**
 * Typed `Data.TaggedError` domain errors for Effect-TS programs across Clavis.
 * Isolated behind `@clavis/shared/effect` so eager client bundles incur 0 bytes.
 */

export class ClavisValidationError extends Data.TaggedError('ClavisValidationError')<{
  readonly message: string;
  readonly field?: string;
  readonly detail?: Readonly<Record<string, unknown>>;
}> {}

export class ClavisAuthNError extends Data.TaggedError('ClavisAuthNError')<{
  readonly message: string;
  readonly reason: 'missing_credentials' | 'invalid_credentials' | 'session_expired' | 'step_up_required';
}> {}

export class ClavisAuthZError extends Data.TaggedError('ClavisAuthZError')<{
  readonly message: string;
  readonly action: string;
  readonly resource: string;
  readonly reason: string;
}> {}

export class ClavisNotFoundError extends Data.TaggedError('ClavisNotFoundError')<{
  readonly resource: string;
  readonly id?: string;
  readonly message: string;
}> {}

export class ClavisConflictError extends Data.TaggedError('ClavisConflictError')<{
  readonly message: string;
  readonly expectedRevision?: number;
  readonly actualRevision?: number;
}> {}

export class ClavisRateLimitError extends Data.TaggedError('ClavisRateLimitError')<{
  readonly message: string;
  readonly retryAfterMs: number;
  readonly limit?: number;
}> {}

export class ClavisBackpressureError extends Data.TaggedError('ClavisBackpressureError')<{
  readonly message: string;
  readonly retryAfterMs: number;
  readonly queueDepth: number;
  readonly capacity: number;
}> {}

export class ClavisTimeoutError extends Data.TaggedError('ClavisTimeoutError')<{
  readonly label: string;
  readonly timeoutMs: number;
  readonly message: string;
}> {}

export class ClavisCircuitOpenError extends Data.TaggedError('ClavisCircuitOpenError')<{
  readonly breaker: string;
  readonly retryAfterMs: number;
  readonly message: string;
}> {}

export class ClavisWorkflowError extends Data.TaggedError('ClavisWorkflowError')<{
  readonly workflowId: string;
  readonly step: string;
  readonly compensated: boolean;
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class ClavisCryptoError extends Data.TaggedError('ClavisCryptoError')<{
  readonly operation: string;
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class ClavisStorageError extends Data.TaggedError('ClavisStorageError')<{
  readonly store: string;
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class ClavisUpstreamError extends Data.TaggedError('ClavisUpstreamError')<{
  readonly service: string;
  readonly status?: number;
  readonly message: string;
  readonly cause?: unknown;
}> {}

export type ClavisDomainError =
  | ClavisValidationError
  | ClavisAuthNError
  | ClavisAuthZError
  | ClavisNotFoundError
  | ClavisConflictError
  | ClavisRateLimitError
  | ClavisBackpressureError
  | ClavisTimeoutError
  | ClavisCircuitOpenError
  | ClavisWorkflowError
  | ClavisCryptoError
  | ClavisStorageError
  | ClavisUpstreamError;
