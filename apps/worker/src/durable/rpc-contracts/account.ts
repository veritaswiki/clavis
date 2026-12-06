import type { RpcJsonResult } from '../../lib/do';
import type {
  AliasKeyCreatedDTO,
  AliasKeyDTO,
  AliasStatus,
  AuditCheckpointPayloadDTO,
  AuditLedgerChainStatusDTO,
  FeatureFlagOverride,
  FeatureFlagOverrides,
  HybridAuditPublicKeyDTO,
  HybridAuditSignatureDTO,
  HybridSigAlgorithm,
  IdentityDTO,
  IdentityLookupDTO,
  MailRetentionSettingsDTO,
  OtpForwardingSettingsDTO,
  PushSubscriptionSummaryDTO,
} from '@clavis/shared';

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

export interface UpdateAccountIdentityRpcInput {
  status?: AliasStatus;
  label?: string;
  actor?: string;
  ip?: string | null;
}

export interface UpdateIdentityRpcResult {
  ok: boolean;
  status?: 400 | 404 | 409;
  code?: string;
  error?: string;
  identity?: IdentityDTO;
}

export interface AccountDomainStateRpc {
  customDomain: string | null;
  customDomainClearedEnv: string | null;
  mailDomain: string | null;
  mailDomainMxOk: boolean;
}

export interface SetCustomDomainRpcInput {
  customDomain?: string | null;
  envDomain?: string | null;
  ip?: string | null;
}

export interface SetCustomDomainRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  state?: AccountDomainStateRpc;
}

export interface AccountSecuritySummaryRpc {
  activeSessions: number;
  accountChainedEntries: number;
  hybridSigningReady: boolean;
  signatureKeyId: string | null;
  signatureAlgorithm: HybridSigAlgorithm | null;
  vapidEncrypted: boolean;
  vaultKdf: string | null;
}

export interface SetFeatureFlagsRpcInput {
  overrides: Record<string, boolean | FeatureFlagOverride | null>;
  replace?: boolean;
}

export interface SetFeatureFlagsRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  overrides?: FeatureFlagOverrides;
  updatedAt?: string;
}

export interface SignAuditCheckpointRpcResult {
  ok: boolean;
  status?: 400 | 500;
  code?: string;
  error?: string;
  signature?: HybridAuditSignatureDTO;
  publicKey?: HybridAuditPublicKeyDTO;
  algorithm?: HybridSigAlgorithm;
  verified?: boolean;
}

export interface VapidPublicRpcResult {
  publicKey: string;
  subject: string;
  source: 'env' | 'managed';
}

export interface VapidInternalRpcResult extends VapidPublicRpcResult {
  privateKey: string;
}

export interface StoredPushSubscriptionRpc {
  id: string;
  endpoint: string;
  endpointHost: string;
  p256dh: string;
  auth: string;
}

export interface SavePushSubscriptionRpcInput {
  endpoint: string;
  p256dh: string;
  auth: string;
  userAgent?: string | null;
}

export interface SavePushSubscriptionRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  subscription?: PushSubscriptionSummaryDTO;
}

export interface RecordPushDeliveryRpcInput {
  ok: boolean;
  error?: string | null;
  at?: string;
}

export interface CreateAliasKeyRpcInput {
  label?: string;
  expiresInDays?: number | null;
}

export interface AliasKeyValidationRpcResult {
  valid: boolean;
  id?: string;
  label?: string;
  scope?: 'alias_gen';
}

export interface SetOtpForwardingRpcInput {
  enabled?: boolean;
  destination?: string | null;
}

export interface SetOtpForwardingRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  settings?: OtpForwardingSettingsDTO;
}

export interface SetMailRetentionRpcInput {
  retentionDays: number;
  ip?: string | null;
}

export interface SetMailRetentionRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  settings?: MailRetentionSettingsDTO;
}

export interface AccountDORpc extends Rpc.DurableObjectBranded {
  validateSessionRpc(token: string): Promise<SessionValidation>;
  getIdentityRpc(id: string): Promise<IdentityDTO | null>;
  listIdentitiesRpc(): Promise<IdentityDTO[]>;
  lookupIdentityRpc(origin: string, registrableDomain: string): Promise<IdentityLookupRpcResult>;
  updateIdentityRpc(id: string, input: UpdateAccountIdentityRpcInput): Promise<UpdateIdentityRpcResult>;
  getAccountStateRpc(): Promise<AccountState>;
  resolveAliasRpc(localPart: string, domain: string): Promise<{ identity: IdentityDTO | null }>;
  listAuditRpc(limit?: number | string | null): Promise<AuditEntryRpc[]>;
  recordAuditRpc(input: AccountAuditRpcInput): Promise<{ ok: boolean }>;
  verifyAuditLedgerRpc(): Promise<AuditLedgerChainStatusDTO>;
  signAuditCheckpointRpc(checkpoint: AuditCheckpointPayloadDTO): Promise<SignAuditCheckpointRpcResult>;
  getSecuritySummaryRpc(): Promise<AccountSecuritySummaryRpc>;
  getFeatureFlagsRpc(): Promise<{ overrides: FeatureFlagOverrides }>;
  setFeatureFlagsRpc(input: SetFeatureFlagsRpcInput): Promise<SetFeatureFlagsRpcResult>;
  recordMailStatsRpc(id: string, receivedAt?: string): Promise<{ ok: boolean }>;
  recordVaultCountRpc(id: string, count: number): Promise<{ ok: boolean }>;
  getCustomDomainStateRpc(): Promise<AccountDomainStateRpc>;
  setCustomDomainStateRpc(input: SetCustomDomainRpcInput): Promise<SetCustomDomainRpcResult>;
  getOtpForwardingRpc(): Promise<OtpForwardingSettingsDTO>;
  setOtpForwardingRpc(input: SetOtpForwardingRpcInput): Promise<SetOtpForwardingRpcResult>;
  getMailRetentionRpc(): Promise<MailRetentionSettingsDTO>;
  setMailRetentionRpc(input: SetMailRetentionRpcInput): Promise<SetMailRetentionRpcResult>;
  getVapidPublicRpc(origin?: string | null): Promise<VapidPublicRpcResult>;
  getVapidInternalRpc(origin?: string | null): Promise<VapidInternalRpcResult>;
  listPushSubscriptionsRpc(): Promise<PushSubscriptionSummaryDTO[]>;
  listPushSubscriptionsInternalRpc(): Promise<StoredPushSubscriptionRpc[]>;
  savePushSubscriptionRpc(input: SavePushSubscriptionRpcInput): Promise<SavePushSubscriptionRpcResult>;
  recordPushDeliveryRpc(id: string, input: RecordPushDeliveryRpcInput): Promise<{ ok: boolean }>;
  deletePushSubscriptionRpc(id: string): Promise<{ ok: boolean }>;
  listAliasKeysRpc(): Promise<AliasKeyDTO[]>;
  createAliasKeyRpc(input: CreateAliasKeyRpcInput): Promise<AliasKeyCreatedDTO>;
  validateAliasKeyRpc(token: string): Promise<AliasKeyValidationRpcResult>;
  revokeAliasKeyRpc(id: string): Promise<{ ok: boolean; status?: 400; code?: string; error?: string }>;
  createRealtimeTicketRpc(): Promise<{ ticket: string; expiresAt: string }>;
  consumeRealtimeTicketRpc(ticket: string): Promise<{ ok: boolean }>;
  consumeOwnerAuthProofRpc(proof: OwnerAuthProofRpcInput): Promise<{ valid: boolean }>;
  beginIdempotencyRpc(input: IdempotencyBeginRpcInput): Promise<IdempotencyBeginRpcResult>;
  completeIdempotencyRpc(input: IdempotencyCompleteRpcInput): Promise<{ ok: boolean }>;
  abortIdempotencyRpc(key: string): Promise<{ ok: boolean }>;
  createIdentityRpc(payloadJson: string): Promise<RpcJsonResult>;
  deleteIdentityRpc(id: string): Promise<RpcJsonResult>;
  syncMailStatsRpc(id: string, payloadJson: string): Promise<RpcJsonResult>;
  syncMailStatsBatchRpc(payloadJson: string): Promise<RpcJsonResult>;
  recordMailRetentionPurgeRpc(payloadJson: string): Promise<RpcJsonResult>;
  setupOwnerRpc(payloadJson: string): Promise<RpcJsonResult>;
  setDomainRpc(payloadJson: string): Promise<RpcJsonResult>;
  setVaultKeyRpc(payloadJson: string): Promise<RpcJsonResult>;
  completeSetupRpc(): Promise<RpcJsonResult>;
  getOwnerWebAuthnUserRpc(): Promise<RpcJsonResult>;
  verifyOwnerPassphraseRpc(payloadJson: string): Promise<RpcJsonResult>;
  getOidcJwksRpc(): Promise<RpcJsonResult>;
  listOidcClientsRpc(): Promise<RpcJsonResult>;
  createOidcClientRpc(payloadJson: string): Promise<RpcJsonResult>;
  deleteOidcClientRpc(clientId: string, ip?: string | null): Promise<RpcJsonResult>;
  validateOidcAuthorizeRpc(payloadJson: string): Promise<RpcJsonResult>;
  approveOidcAuthorizeRpc(payloadJson: string): Promise<RpcJsonResult>;
  redeemOidcTokenRpc(payloadJson: string): Promise<RpcJsonResult>;
  resolveOidcUserInfoRpc(payloadJson: string): Promise<RpcJsonResult>;
  loginOwnerRpc(payloadJson: string): Promise<RpcJsonResult>;
  checkPasskeyOptionsRateLimitRpc(ip: string): Promise<RpcJsonResult>;
  checkLoginRateLimitRpc(ip: string): Promise<RpcJsonResult>;
  recordPasskeyLoginFailureRpc(payloadJson: string): Promise<RpcJsonResult>;
  loginOwnerByPasskeyRpc(payloadJson: string): Promise<RpcJsonResult>;
  changeOwnerPasswordRpc(payloadJson: string): Promise<RpcJsonResult>;
  revokeSessionRpc(token: string): Promise<RpcJsonResult>;
  createPairingRpc(): Promise<RpcJsonResult>;
  consumePairingRpc(payloadJson: string): Promise<RpcJsonResult>;
  listExtensionTokensRpc(): Promise<RpcJsonResult>;
  revokeExtensionTokenRpc(id: string): Promise<RpcJsonResult>;
  listActiveSessionsRpc(currentSessionId?: string | null): Promise<RpcJsonResult>;
  revokeOtherSessionsRpc(payloadJson: string): Promise<RpcJsonResult>;
  revokeSessionByIdRpc(payloadJson: string): Promise<RpcJsonResult>;
  getVaultKeyRpc(): Promise<RpcJsonResult>;
}
