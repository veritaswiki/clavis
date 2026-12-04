import type { AliasStatus, IdentityDTO, OidcAuthorizeContextDTO } from '@clavis/shared';
import type { Env } from '../../env';
import type { DoSql, SlidingWindowRateLimiter } from '../../lib/do-sql';

export const SESSION_LIMIT = 8;

export interface OwnerRow {
  id: string;
  email: string;
  password_hash: string;
  created_at: string;
  webauthn_user_id: string | null;
}

export interface SessionRow {
  token_hash: string;
  id: string | null;
  scope: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  ip: string | null;
  user_agent: string | null;
  reauthenticated_at: string | null;
}

export interface ExtensionTokenRow {
  id: string;
  token_hash: string;
  label: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface PairingRow {
  code_hash: string;
  created_at: string;
  expires_at: string;
  used_at: string | null;
  attempts: number;
}

export interface IdentityRow {
  id: string;
  label: string;
  site: string;
  origin: string;
  registrable_domain: string;
  alias: string;
  alias_local_part: string;
  status: AliasStatus;
  created_at: string;
  updated_at: string;
  message_count: number;
  last_received_at: string | null;
  vault_item_count: number;
}

export interface AuditRow {
  id: string;
  event: string;
  actor: string;
  detail_json: string;
  ip: string | null;
  created_at: string;
  seq?: number | null;
  prev_hash?: string | null;
  entry_hash?: string | null;
}

export interface VaultKeyRow {
  kdf_json: string;
  check_json: string;
  created_at: string;
}

export interface AliasKeyRow {
  id: string;
  token_hash: string;
  label: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
}

export interface PushSubRow {
  id: string;
  endpoint: string;
  endpoint_host: string;
  p256dh: string;
  auth: string;
  user_agent: string | null;
  created_at: string;
  last_attempt_at?: string | null;
  last_success_at?: string | null;
  last_error?: string | null;
}

export interface AccountState {
  ownerCreated: boolean;
  ownerId?: string | null;
  email: string | null;
  domain: string | null;
  domainMxOk: boolean;
  customDomain: string | null;
  customDomainClearedEnv: string | null;
  vaultConfigured: boolean;
  completed: boolean;
}

export interface SessionValidation {
  valid: boolean;
  kind?: 'web' | 'extension';
  scope?: 'web' | 'extension';
  tokenId?: string;
  label?: string | null;
}

export interface AuthorizeValidationResult {
  ok: boolean;
  error?: string;
  errorDescription?: string;
  canRedirect?: boolean;
  redirectUri?: string;
  state?: string | null;
  context?: OidcAuthorizeContextDTO;
}

export interface AccountStore {
  readonly db: DoSql;
  readonly storage: DurableObjectStorage;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly env: Env;
}

export function getOwner(store: AccountStore): OwnerRow | null {
  return store.db.all<OwnerRow>('SELECT * FROM owner LIMIT 1')[0] ?? null;
}

export function getMeta(store: AccountStore, key: string): string | null {
  return store.db.getMeta('meta', key);
}

export function setMeta(store: AccountStore, key: string, value: string): void {
  store.db.setMeta('meta', key, value);
}

export function sanitizeUserAgent(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return cleaned ? cleaned.slice(0, 160) : null;
}

export function sanitizeLabel(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const label = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return label ? label.slice(0, 60) : null;
}

export function isStatus(value: string): value is AliasStatus {
  return value === 'active' || value === 'paused' || value === 'revoked';
}

export function toIdentity(row: IdentityRow | undefined): IdentityDTO {
  if (!row) throw new Error('Missing identity row');
  return {
    id: row.id,
    label: row.label,
    site: row.site,
    origin: row.origin,
    registrableDomain: row.registrable_domain,
    alias: row.alias,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    messageCount: row.message_count,
    lastReceivedAt: row.last_received_at,
    vaultItemCount: row.vault_item_count,
  };
}
