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
import { internalError } from '../lib/do';
import { DoSql, SlidingWindowRateLimiter } from '../lib/do-sql';
import { purgeStaleAnomalySignals } from './account/anomaly-guard';
import { verifyAccountAuditLedger } from './account/audit-ledger';
import { signAuditCheckpointResult } from './account/audit-signing';
import { consumeOwnerAuthProofResult, getAccountStateSnapshot } from './account/auth';
import { getFeatureFlagOverrides, setFeatureFlagOverridesResult } from './account/feature-flags';
import {
  abortIdempotencyResult,
  beginIdempotencyResult,
  completeIdempotencyResult,
  purgeExpiredIdempotencyKeys,
} from './account/idempotency-store';
import {
  findIdentity,
  listIdentities,
  lookupIdentityResult,
  recordMailStatsResult,
  recordVaultCountResult,
  resolveAliasResult,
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
  recordPushDeliveryResult,
  revokeAliasKeyResult,
  savePushSubscriptionResult,
  setCustomDomainStateResult,
  setMailRetentionResult,
  setOtpForwardingResult,
  validateAliasKeyResult,
} from './account/mobile-settings';
import { getAccountSecuritySummary, routeAccountRequest } from './account/router';
import { migrateAccountSchema } from './account/schema';
import {
  addAuditResult,
  consumeRealtimeTicketResult,
  createRealtimeTicketResult,
  listAuditResult,
  validateSessionResult,
} from './account/sessions-pairing';
import type { AccountState, AccountStore, SessionValidation } from './account/types';
import { ensureVapidRecord } from './account/vapid-keys';
import { createAccountWorkflowStore } from './account/workflow-store';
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

/**
 * AccountDO is the singleton control plane for owner authentication, sessions,
 * extension tokens, pairing codes, alias registry, audit trail, and short-lived
 * realtime tickets. It is addressed by the fixed name "owner" for this
 * self-hosted single-tenant product.
 */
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

  override async alarm(): Promise<void> {
    purgeExpiredIdempotencyKeys(this.store);
    purgeStaleAnomalySignals(this.store);
    const wfStore = createAccountWorkflowStore(this.store);
    wfStore.runMaintenance();
    const remaining = wfStore.listRecoverable();
    if (remaining.length > 0) {
      await wfStore.ensureRecoveryAlarm();
    }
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
