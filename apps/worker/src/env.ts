/** Optional Cloudflare Secrets Store binding (`secrets_store_secrets` in wrangler.jsonc). */
export interface SecretsStoreSecret {
  get(): Promise<string>;
}

export interface Env {
  ACCOUNT: DurableObjectNamespace;
  IDENTITY: DurableObjectNamespace;
  REALTIME: DurableObjectNamespace;
  VAULT: DurableObjectNamespace;
  GATEWAY: DurableObjectNamespace;
  MAIL_BUCKET: R2Bucket;
  SEND_EMAIL?: SendEmail;
  ASSETS?: Fetcher;
  GATEWAY_KEK?: string | SecretsStoreSecret;
  /** Optional previous KEK for zero-downtime rolling re-encryption during KEK rotation. */
  GATEWAY_KEK_PREVIOUS?: string | SecretsStoreSecret;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  /** Optional deploy-time custom app domain (e.g. `clavis.example.com`). */
  APP_DOMAIN?: string;
  /** Alias for `APP_DOMAIN` when configured via deploy overrides. */
  CUSTOM_DOMAIN?: string;
  /** Optional deploy-time default mail routing domain (e.g. `example.com`). */
  MAIL_DOMAIN?: string;
  ENVIRONMENT?: string;
}

export interface AuthContext {
  kind: 'web' | 'extension';
  scope: 'web' | 'extension';
  token: string;
  tokenId: string;
  label: string | null;
}

export interface AppVariables {
  auth: AuthContext;
}

export type AppEnv = {
  Bindings: Env;
  Variables: AppVariables;
};
