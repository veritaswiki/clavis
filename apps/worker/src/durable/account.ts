import { DurableObject } from 'cloudflare:workers';
import type {
  AliasKeyCreatedDTO,
  AliasKeyDTO,
  AuditCheckpointPayloadDTO,
  AuditLedgerChainStatusDTO,
  FeatureFlagOverrides,
  IdentityDTO,
  MailRetentionSettingsDTO,
  OtpForwardingSettingsDTO,
  PushSubscriptionSummaryDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import { dispatchRpcJson, internalError, internalJson, responseToRpcJson, type RpcJsonResult } from '../lib/do';
import { DoSql, SlidingWindowRateLimiter } from '../lib/do-sql';
import { purgeStaleAnomalySignals } from './account/anomaly-guard';
import { verifyAccountAuditLedger } from './account/audit-ledger';
import { signAuditCheckpointResult } from './account/audit-signing';
import {
  changeOwnerPassword,
  checkLoginRateLimit,
  checkPasskeyOptionsRateLimit,
  completeSetup,
  consumeOwnerAuthProofResult,
  ensureOwnerWebAuthnUserId,
  getAccountStateSnapshot,
  getVaultKey,
  loginOwner,
  loginOwnerByPasskey,
  recordPasskeyLoginFailure,
  setDomain,
  setVaultKey,
  setupOwner,
  verifyOwnerPassphrase,
} from './account/auth';
import { getFeatureFlagOverrides, setFeatureFlagOverridesResult } from './account/feature-flags';
import {
  abortIdempotencyResult,
  beginIdempotencyResult,
  completeIdempotencyResult,
  purgeExpiredIdempotencyKeys,
} from './account/idempotency-store';
import {
  createIdentity,
  deleteIdentity,
  findIdentity,
  listIdentities,
  lookupIdentityResult,
  recordMailStatsResult,
  recordVaultCountResult,
  resolveAliasResult,
  syncMailStats,
  syncMailStatsBatch,
  updateIdentityResult,
} from './account/identities';
import {
  createAliasKeyResult,
  deletePushSubscriptionResult,
  getCustomDomainState,
  getMailRetention,
  getOtpForwarding,
  listAliasKeys,
  listPushSubscriptions,
  listPushSubscriptionsInternal,
  recordMailRetentionPurge,
  recordPushDeliveryResult,
  revokeAliasKeyResult,
  savePushSubscriptionResult,
  setCustomDomainStateResult,
  setMailRetentionResult,
  setOtpForwardingResult,
  validateAliasKeyResult,
} from './account/mobile-settings';
import {
  approveOidcAuthorize,
  getOidcJwks,
  redeemOidcToken,
  resolveOidcUserInfo,
  validateOidcAuthorize,
} from './account/oidc';
import { createOidcClient, deleteOidcClient, listOidcClients } from './account/oidc-clients';
import { getAccountSecuritySummary, routeAccountRequest } from './account/router';
import { migrateAccountSchema } from './account/schema';
import {
  addAuditResult,
  consumePairing,
  consumeRealtimeTicketResult,
  createPairing,
  createRealtimeTicketResult,
  listActiveSessions,
  listAuditResult,
  listExtensionTokens,
  revokeExtensionToken,
  revokeOtherSessions,
  revokeSession,
  revokeSessionById,
  validateSessionResult,
} from './account/sessions-pairing';
import type { AccountState, AccountStore, SessionValidation } from './account/types';
import { ensureVapidRecord } from './account/vapid-keys';
import type {
  AccountAuditRpcInput,
  AccountDORpc,
  AccountDomainStateRpc,
  AccountSecuritySummaryRpc,
  AliasKeyValidationRpcResult,
  AuditEntryRpc,
  CreateAliasKeyRpcInput,
  IdempotencyBeginRpcInput,
  IdempotencyBeginRpcResult,
  IdempotencyCompleteRpcInput,
  IdentityLookupRpcResult,
  OwnerAuthProofRpcInput,
  RecordPushDeliveryRpcInput,
  SavePushSubscriptionRpcInput,
  SavePushSubscriptionRpcResult,
  SetCustomDomainRpcInput,
  SetCustomDomainRpcResult,
  SetFeatureFlagsRpcInput,
  SetFeatureFlagsRpcResult,
  SetMailRetentionRpcInput,
  SetMailRetentionRpcResult,
  SetOtpForwardingRpcInput,
  SetOtpForwardingRpcResult,
  SignAuditCheckpointRpcResult,
  StoredPushSubscriptionRpc,
  UpdateAccountIdentityRpcInput,
  UpdateIdentityRpcResult,
  VapidInternalRpcResult,
  VapidPublicRpcResult,
} from './rpc-contracts';

export type { AccountState, SessionValidation };

export class AccountDO extends DurableObject<Env> implements AccountDORpc {
  private readonly store: AccountStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const db = new DoSql(ctx.storage.sql);
    this.store = {
      db,
      storage: ctx.storage,
      rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
      env,
    };
    ctx.blockConcurrencyWhile(async () => {
      migrateAccountSchema(this.store.db);
    });
  }

  async validateSessionRpc(token: string): Promise<SessionValidation> {
    return validateSessionResult(this.store, token);
  }

  async getIdentityRpc(id: string): Promise<IdentityDTO | null> {
    return findIdentity(this.store, id);
  }

  async listIdentitiesRpc(): Promise<IdentityDTO[]> {
    return listIdentities(this.store);
  }

  async lookupIdentityRpc(
    origin: string,
    registrableDomain: string,
  ): Promise<IdentityLookupRpcResult> {
    return lookupIdentityResult(this.store, origin, registrableDomain);
  }

  async updateIdentityRpc(
    id: string,
    input: UpdateAccountIdentityRpcInput,
  ): Promise<UpdateIdentityRpcResult> {
    return updateIdentityResult(this.store, id, input);
  }

  async getAccountStateRpc(): Promise<AccountState> {
    return getAccountStateSnapshot(this.store);
  }

  async resolveAliasRpc(
    localPart: string,
    domain: string,
  ): Promise<{ identity: IdentityDTO | null }> {
    return resolveAliasResult(this.store, localPart, domain);
  }

  async listAuditRpc(limit?: number | string | null): Promise<AuditEntryRpc[]> {
    return listAuditResult(this.store, limit) as AuditEntryRpc[];
  }

  async recordAuditRpc(input: AccountAuditRpcInput): Promise<{ ok: boolean }> {
    return addAuditResult(this.store, input);
  }

  async verifyAuditLedgerRpc(): Promise<AuditLedgerChainStatusDTO> {
    return verifyAccountAuditLedger(this.store);
  }

  async signAuditCheckpointRpc(
    checkpoint: AuditCheckpointPayloadDTO,
  ): Promise<SignAuditCheckpointRpcResult> {
    return signAuditCheckpointResult(this.store, checkpoint);
  }

  async getSecuritySummaryRpc(): Promise<AccountSecuritySummaryRpc> {
    return getAccountSecuritySummary(this.store);
  }

  async getFeatureFlagsRpc(): Promise<{ overrides: FeatureFlagOverrides }> {
    return { overrides: getFeatureFlagOverrides(this.store) };
  }

  async setFeatureFlagsRpc(input: SetFeatureFlagsRpcInput): Promise<SetFeatureFlagsRpcResult> {
    return setFeatureFlagOverridesResult(this.store, input);
  }

  async recordMailStatsRpc(id: string, receivedAt?: string): Promise<{ ok: boolean }> {
    return recordMailStatsResult(this.store, id, receivedAt);
  }

  async recordVaultCountRpc(id: string, count: number): Promise<{ ok: boolean }> {
    return recordVaultCountResult(this.store, id, count);
  }

  async getCustomDomainStateRpc(): Promise<AccountDomainStateRpc> {
    return getCustomDomainState(this.store);
  }

  async setCustomDomainStateRpc(input: SetCustomDomainRpcInput): Promise<SetCustomDomainRpcResult> {
    return setCustomDomainStateResult(this.store, input);
  }

  async getOtpForwardingRpc(): Promise<OtpForwardingSettingsDTO> {
    return getOtpForwarding(this.store);
  }

  async setOtpForwardingRpc(input: SetOtpForwardingRpcInput): Promise<SetOtpForwardingRpcResult> {
    return setOtpForwardingResult(this.store, input);
  }

  async getMailRetentionRpc(): Promise<MailRetentionSettingsDTO> {
    return getMailRetention(this.store);
  }

  async setMailRetentionRpc(input: SetMailRetentionRpcInput): Promise<SetMailRetentionRpcResult> {
    return setMailRetentionResult(this.store, input);
  }

  async getVapidPublicRpc(origin?: string | null): Promise<VapidPublicRpcResult> {
    const rec = await ensureVapidRecord(this.store, origin);
    return { publicKey: rec.publicKey, subject: rec.subject, source: rec.source };
  }

  async getVapidInternalRpc(origin?: string | null): Promise<VapidInternalRpcResult> {
    return ensureVapidRecord(this.store, origin);
  }

  async listPushSubscriptionsRpc(): Promise<PushSubscriptionSummaryDTO[]> {
    return listPushSubscriptions(this.store);
  }

  async listPushSubscriptionsInternalRpc(): Promise<StoredPushSubscriptionRpc[]> {
    return listPushSubscriptionsInternal(this.store);
  }

  async savePushSubscriptionRpc(
    input: SavePushSubscriptionRpcInput,
  ): Promise<SavePushSubscriptionRpcResult> {
    return savePushSubscriptionResult(this.store, input);
  }

  async recordPushDeliveryRpc(
    id: string,
    input: RecordPushDeliveryRpcInput,
  ): Promise<{ ok: boolean }> {
    return recordPushDeliveryResult(this.store, id, input);
  }

  async deletePushSubscriptionRpc(id: string): Promise<{ ok: boolean }> {
    return deletePushSubscriptionResult(this.store, id);
  }

  async listAliasKeysRpc(): Promise<AliasKeyDTO[]> {
    return listAliasKeys(this.store);
  }

  async createAliasKeyRpc(input: CreateAliasKeyRpcInput): Promise<AliasKeyCreatedDTO> {
    return createAliasKeyResult(this.store, input);
  }

  async validateAliasKeyRpc(token: string): Promise<AliasKeyValidationRpcResult> {
    return validateAliasKeyResult(this.store, token);
  }

  async revokeAliasKeyRpc(
    id: string,
  ): Promise<{ ok: boolean; status?: 400; code?: string; error?: string }> {
    return revokeAliasKeyResult(this.store, id);
  }

  async createRealtimeTicketRpc(): Promise<{ ticket: string; expiresAt: string }> {
    return createRealtimeTicketResult(this.store);
  }

  async consumeRealtimeTicketRpc(ticket: string): Promise<{ ok: boolean }> {
    return consumeRealtimeTicketResult(this.store, ticket);
  }

  async consumeOwnerAuthProofRpc(proof: OwnerAuthProofRpcInput): Promise<{ valid: boolean }> {
    return consumeOwnerAuthProofResult(this.store, proof);
  }

  async beginIdempotencyRpc(input: IdempotencyBeginRpcInput): Promise<IdempotencyBeginRpcResult> {
    return beginIdempotencyResult(this.store, input);
  }

  async completeIdempotencyRpc(input: IdempotencyCompleteRpcInput): Promise<{ ok: boolean }> {
    return completeIdempotencyResult(this.store, input);
  }

  async abortIdempotencyRpc(key: string): Promise<{ ok: boolean }> {
    return abortIdempotencyResult(this.store, key);
  }

  async createIdentityRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid identity payload', (body) =>
      createIdentity(this.store, body as never),
    );
  }

  async deleteIdentityRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(deleteIdentity(this.store, id));
  }

  async syncMailStatsRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid mail stats payload', (body) =>
      syncMailStats(this.store, id, body as never),
    );
  }

  async syncMailStatsBatchRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid mail stats batch payload', (body) =>
      syncMailStatsBatch(this.store, body as never),
    );
  }

  async recordMailRetentionPurgeRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid retention purge payload', (body) =>
      recordMailRetentionPurge(this.store, body as never),
    );
  }

  async setupOwnerRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid setup payload', (body) =>
      setupOwner(this.store, body as never),
    );
  }

  async setDomainRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid domain payload', (body) =>
      setDomain(this.store, body as never),
    );
  }

  async setVaultKeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid vault key payload', (body) =>
      setVaultKey(this.store, body as never),
    );
  }

  async completeSetupRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(await completeSetup(this.store));
  }

  async getOwnerWebAuthnUserRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(ensureOwnerWebAuthnUserId(this.store));
  }

  async verifyOwnerPassphraseRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid owner passphrase payload', (body) =>
      verifyOwnerPassphrase(this.store, body as never),
    );
  }

  async getOidcJwksRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(await getOidcJwks(this.store));
  }

  async listOidcClientsRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(listOidcClients(this.store)));
  }

  async createOidcClientRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid OIDC client payload', (body) =>
      createOidcClient(this.store, body as never),
    );
  }

  async deleteOidcClientRpc(clientId: string, ip?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(await deleteOidcClient(this.store, clientId, ip ?? null));
  }

  async validateOidcAuthorizeRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid OIDC authorize payload', (body) =>
      validateOidcAuthorize(this.store, body as never),
    );
  }

  async approveOidcAuthorizeRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid OIDC approve payload', (body) =>
      approveOidcAuthorize(this.store, body as never),
    );
  }

  async redeemOidcTokenRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid OIDC token payload', (body) =>
      redeemOidcToken(this.store, body as never),
    );
  }

  async resolveOidcUserInfoRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid OIDC userinfo payload', (body) =>
      resolveOidcUserInfo(this.store, body as never),
    );
  }

  async loginOwnerRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid login payload', (body) =>
      loginOwner(this.store, body as never),
    );
  }

  async checkPasskeyOptionsRateLimitRpc(ip: string): Promise<RpcJsonResult> {
    return responseToRpcJson(checkPasskeyOptionsRateLimit(this.store, { ip }));
  }

  async checkLoginRateLimitRpc(ip: string): Promise<RpcJsonResult> {
    return responseToRpcJson(checkLoginRateLimit(this.store, { ip }));
  }

  async recordPasskeyLoginFailureRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid passkey failure payload', (body) =>
      recordPasskeyLoginFailure(this.store, body as never),
    );
  }

  async loginOwnerByPasskeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid passkey login payload', (body) =>
      loginOwnerByPasskey(this.store, body as never),
    );
  }

  async changeOwnerPasswordRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid change password payload', (body) =>
      changeOwnerPassword(this.store, body as never),
    );
  }

  async revokeSessionRpc(token: string): Promise<RpcJsonResult> {
    return responseToRpcJson(await revokeSession(this.store, { token }));
  }

  async createPairingRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(await createPairing(this.store));
  }

  async consumePairingRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid pairing payload', (body) =>
      consumePairing(this.store, body as never),
    );
  }

  async listExtensionTokensRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(listExtensionTokens(this.store)));
  }

  async revokeExtensionTokenRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(await revokeExtensionToken(this.store, { id }));
  }

  async listActiveSessionsRpc(currentSessionId?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(listActiveSessions(this.store, currentSessionId ?? null)));
  }

  async revokeOtherSessionsRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid revoke-others payload', (body) =>
      revokeOtherSessions(this.store, body as never),
    );
  }

  async revokeSessionByIdRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid revoke-by-id payload', (body) =>
      revokeSessionById(this.store, body as never),
    );
  }

  async getVaultKeyRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(getVaultKey(this.store));
  }

  override async alarm(): Promise<void> {
    purgeExpiredIdempotencyKeys(this.store);
    purgeStaleAnomalySignals(this.store);
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await routeAccountRequest(this.store, request);
    } catch (error) {
      console.error('AccountDO error', error instanceof Error ? error.message : error);
      return internalError(500, 'internal_error', 'Account storage error');
    }
  }
}
