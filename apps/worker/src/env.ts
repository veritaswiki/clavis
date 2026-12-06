import type {
  FeatureFlagEvaluator,
  PriorityLane,
  TrafficPlane,
  WorkloadKind,
} from '@clavis/shared';
import type { makeDefaultClavisLayer } from '@clavis/shared/effect';
import type {
  AccountDORpc,
  GatewayDORpc,
  IdentityDORpc,
  RealtimeDORpc,
  VaultDORpc,
} from './durable/rpc-contracts';

/** Optional Cloudflare Secrets Store binding (`secrets_store_secrets` in wrangler.jsonc). */
export interface SecretsStoreSecret {
  get(): Promise<string>;
}

export interface Env {
  ACCOUNT: DurableObjectNamespace<AccountDORpc>;
  IDENTITY: DurableObjectNamespace<IdentityDORpc>;
  REALTIME: DurableObjectNamespace<RealtimeDORpc>;
  VAULT: DurableObjectNamespace<VaultDORpc>;
  GATEWAY: DurableObjectNamespace<GatewayDORpc>;
  /** Optional R2 bucket for raw .eml archival, HTML mail bodies, and encrypted Bitwarden attachments. */
  MAIL_BUCKET?: R2Bucket;
  SEND_EMAIL?: SendEmail;
  ASSETS?: Fetcher;
  GATEWAY_KEK?: string | SecretsStoreSecret;
  /** Optional previous KEK for zero-downtime rolling re-encryption during KEK rotation. */
  GATEWAY_KEK_PREVIOUS?: string | SecretsStoreSecret;
  /** Explicit opt-in ('true') to allow DO-managed KEK fallback in production when GATEWAY_KEK is unset. */
  ALLOW_MANAGED_KEK?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  /** Optional deploy-time custom app domain (e.g. `clavis.example.com`). */
  APP_DOMAIN?: string;
  /** Alias for `APP_DOMAIN` when configured via deploy overrides. */
  CUSTOM_DOMAIN?: string;
  /** Optional deploy-time default mail routing domain (e.g. `example.com`). */
  MAIL_DOMAIN?: string;
  /** Optional JSON or comma-separated feature flag overrides (e.g. `{"chaos_fault_injection":true}`). */
  CLAVIS_FEATURE_FLAGS?: string;
  ENVIRONMENT?: string;
}

export interface AuthContext {
  kind: 'web' | 'extension';
  scope: 'web' | 'extension';
  token: string;
  tokenId: string;
  label: string | null;
}

export interface StructuredLogger {
  debug(message: string, fields?: Record<string, unknown>): void;
  info(message: string, fields?: Record<string, unknown>): void;
  warn(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
}

export interface WorkerRequestContext {
  readonly traceId: string;
  readonly spanId: string;
  readonly requestId: string;
  readonly traceparent: string;
  readonly plane: TrafficPlane;
  readonly priority: PriorityLane;
  readonly workload: WorkloadKind;
  readonly startedAtMs: number;
  readonly logger: StructuredLogger;
  readonly flags: FeatureFlagEvaluator;
  readonly effectLayer: ReturnType<typeof makeDefaultClavisLayer>;
}

export interface AppVariables {
  auth: AuthContext;
  requestContext: WorkerRequestContext;
}

export type AppEnv = {
  Bindings: Env;
  Variables: AppVariables;
};
