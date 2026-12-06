import type {
  ApprovalRequestDTO,
  CustodyOutcome,
  IdentityDTO,
  IdentityLookupDTO,
  MailDetailDTO,
  MailSummaryDTO,
  MailView,
  OtpForwardingSettingsDTO,
  RealtimeEvent,
  ServiceCredentialDTO,
  TraceSenderDTO,
} from '@clavis/shared';
import type { InboundMailRecord } from '../email/types';
import type { AuthorizeInput } from './gateway/policy-eval';
import type { AgentPrincipal } from './gateway/types';
import type { BwJwtClaims } from './vault/context';

/**
 * Strongly-typed Durable Object RPC contracts (Pack 1 Finding #4).
 *
 * Leaf contract module: must NEVER import `env.ts` or concrete DO classes so the
 * worker module graph stays strictly acyclic (`cycle:type` / `cycle:runtime`).
 * Each DO class `implements` its matching `*DORpc` interface to guarantee
 * compile-time parity between `Env` namespace bindings and DO method signatures.
 */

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

export type RpcJsonScalar = string | number | boolean | null;
export type RpcJsonField = RpcJsonScalar | RpcJsonScalar[] | Record<string, RpcJsonScalar>;

export interface AuditEntryRpc {
  id: string;
  event: string;
  actor: string;
  detail: Record<string, RpcJsonField>;
  ip: string | null;
  createdAt: string;
}

export interface AccountAuditRpcInput {
  event: string;
  actor?: string;
  detail?: Record<string, unknown>;
  ip?: string | null;
}

export interface OwnerAuthProofRpcInput {
  credentialId: string;
  expiresAt: string;
  jti: string;
  sig: string;
}

export interface IdempotencyBeginRpcInput {
  key: string;
  fingerprint: string;
  ttlSeconds?: number;
}

export interface IdempotencyBeginRpcResult {
  ok: boolean;
  state?: 'acquired' | 'in_flight' | 'replay' | 'fingerprint_mismatch';
  responseStatus?: number;
  responseBody?: string;
  responseContentType?: string;
  error?: string;
}

export interface IdempotencyCompleteRpcInput {
  key: string;
  fingerprint: string;
  responseStatus?: number;
  responseBody?: string;
  responseContentType?: string;
  ttlSeconds?: number;
}

export interface IdentityLookupRpcResult {
  ok: boolean;
  match?: IdentityLookupDTO['match'];
  identity?: IdentityDTO | null;
  error?: string;
}

export interface AccountDORpc extends Rpc.DurableObjectBranded {
  validateSessionRpc(token: string): Promise<SessionValidation>;
  getIdentityRpc(id: string): Promise<IdentityDTO | null>;
  listIdentitiesRpc(): Promise<IdentityDTO[]>;
  lookupIdentityRpc(origin: string, registrableDomain: string): Promise<IdentityLookupRpcResult>;
  getAccountStateRpc(): Promise<AccountState>;
  resolveAliasRpc(localPart: string, domain: string): Promise<{ identity: IdentityDTO | null }>;
  listAuditRpc(limit?: number | string | null): Promise<AuditEntryRpc[]>;
  recordAuditRpc(input: AccountAuditRpcInput): Promise<{ ok: boolean }>;
  recordMailStatsRpc(id: string, receivedAt?: string): Promise<{ ok: boolean }>;
  recordVaultCountRpc(id: string, count: number): Promise<{ ok: boolean }>;
  getOtpForwardingRpc(): Promise<OtpForwardingSettingsDTO>;
  createRealtimeTicketRpc(): Promise<{ ticket: string; expiresAt: string }>;
  consumeRealtimeTicketRpc(ticket: string): Promise<{ ok: boolean }>;
  consumeOwnerAuthProofRpc(proof: OwnerAuthProofRpcInput): Promise<{ valid: boolean }>;
  beginIdempotencyRpc(input: IdempotencyBeginRpcInput): Promise<IdempotencyBeginRpcResult>;
  completeIdempotencyRpc(input: IdempotencyCompleteRpcInput): Promise<{ ok: boolean }>;
  abortIdempotencyRpc(key: string): Promise<{ ok: boolean }>;
}

export interface AgentAuthRpcResult {
  valid: boolean;
  principal?: AgentPrincipal;
}

export interface AuthorizeRpcResult {
  authorized: boolean;
  outcome?: 'refused' | 'pending_approval';
  status?: number;
  auditId?: string;
  approval?: ApprovalRequestDTO;
  refusalReason?: string;
  stoppedForToday?: boolean;
  deduplicated?: boolean;
  credential?: ServiceCredentialDTO | null;
  secretValue?: string | null;
  maxLeaseTtlSeconds?: number;
  quotaCredKey?: string;
  quota?: { dailyCallLimit: number; dailyCostLimitUsd: number | null };
  targetUrl?: string | null;
  targetHost?: string | null;
}

export interface RecordExecutionRpcInput {
  outcome: CustodyOutcome;
  refusalReason?: string | null;
  principal: Pick<AgentPrincipal, 'id' | 'name'>;
  credentialId: string | null;
  quotaCredKey: string;
  service: string;
  toolName: string;
  actionSummary: string;
  targetHost: string | null;
  httpMethod: string | null;
  httpStatus: number | null;
  costEstimateUsd: number;
  latencyMs: number;
}

export interface RecordExecutionRpcResult {
  ok: boolean;
  auditId: string;
  stoppedForToday: boolean;
  error?: string;
}

export interface OwnerUnwrapRpcInput {
  credentialId: string;
  toolName?: 'credential.probe' | 'mail.send';
  httpMethod?: string;
  url?: string;
  allowLocalhostHttp?: boolean;
}

export interface OwnerUnwrapRpcResult {
  authorized: boolean;
  status?: number;
  code?: string;
  error?: string;
  auditId?: string;
  credential?: ServiceCredentialDTO;
  secretValue?: string;
  targetUrl?: string;
  targetHost?: string;
}

export interface GatewayDORpc extends Rpc.DurableObjectBranded {
  authenticateTokenRpc(token: string): Promise<AgentAuthRpcResult>;
  authorizeAndUnwrapRpc(input: AuthorizeInput): Promise<AuthorizeRpcResult>;
  ownerUnwrapRpc(input: OwnerUnwrapRpcInput): Promise<OwnerUnwrapRpcResult>;
  listCredentialsRpc(): Promise<{ items: ServiceCredentialDTO[] }>;
  getApprovalRpc(id: string): Promise<ApprovalRequestDTO | null>;
  recordExecutionRpc(input: RecordExecutionRpcInput): Promise<RecordExecutionRpcResult>;
}

export interface VaultTokenVerifyRpcResult {
  valid: boolean;
  claims?: BwJwtClaims;
}

export interface VaultRevisionRpcResult {
  revision: number;
  revisionDateMs: number;
  updatedAt: string;
}

export interface VaultDORpc extends Rpc.DurableObjectBranded {
  verifyTokenRpc(token: string): Promise<VaultTokenVerifyRpcResult>;
  getRevisionRpc(): Promise<VaultRevisionRpcResult | null>;
  resetLegacyMigrationRpc(identityId?: string | null): Promise<{ ok: boolean }>;
}

export interface RealtimeBroadcastRpcResult {
  ok: boolean;
  websockets: number;
  sse: number;
}

export interface RealtimeDisconnectRpcResult {
  ok: boolean;
  closed: number;
}

export interface RealtimeDORpc extends Rpc.DurableObjectBranded {
  broadcastRpc(event: RealtimeEvent): Promise<RealtimeBroadcastRpcResult>;
  disconnectTagRpc(tag: string, reason?: string): Promise<RealtimeDisconnectRpcResult>;
}

export interface InsertMailRpcResult {
  ok: boolean;
  duplicate?: boolean;
  message?: MailSummaryDTO;
  identity?: IdentityDTO;
  status?: 400 | 404 | 409;
  code?: string;
  error?: string;
}

export interface ListMailRpcInput {
  limit?: number | string | null;
  cursor?: string | null;
  view?: MailView | string | null;
}

export interface MarkReadRpcResult {
  ok: boolean;
  status?: 400 | 404;
  code?: string;
  error?: string;
  message?: MailSummaryDTO;
}

export interface GetMailRpcResult {
  ok: boolean;
  status?: 400 | 404;
  code?: string;
  error?: string;
  detail?: MailDetailDTO & { attachmentsIndexed: boolean };
}

export interface IdentityDORpc extends Rpc.DurableObjectBranded {
  insertMailRpc(message: InboundMailRecord): Promise<InsertMailRpcResult>;
  listMailRpc(options?: ListMailRpcInput): Promise<{ items: MailSummaryDTO[]; nextCursor: string | null }>;
  getMailRpc(id: string): Promise<GetMailRpcResult>;
  markReadRpc(id: string): Promise<MarkReadRpcResult>;
  latestOtpRpc(): Promise<MailSummaryDTO | null>;
  traceSendersRpc(): Promise<TraceSenderDTO[]>;
}
