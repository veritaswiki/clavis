import { DurableObject } from 'cloudflare:workers';
import type { IdentityDTO, OtpForwardingSettingsDTO } from '@clavis/shared';
import type { Env } from '../env';
import { internalError, internalJson } from '../lib/do';
import { DoSql, SlidingWindowRateLimiter } from '../lib/do-sql';
import { isWrappedEnvelope } from '../lib/kek-wrap';
import { handleObserveAnomaly, purgeStaleAnomalySignals } from './account/anomaly-guard';
import { getAccountAuditChainedCount, verifyAccountAuditResponse } from './account/audit-ledger';
import { ensureHybridAuditPublicKey, signAuditCheckpointResponse } from './account/audit-signing';
import {
  changeOwnerPassword,
  checkLoginRateLimit,
  checkPasskeyOptionsRateLimit,
  completeSetup,
  consumeOwnerAuthProof,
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
import { handleAppendEvents, handleReadStream, handleSaveSnapshot } from './account/event-store';
import { getFeatureFlagOverrides, setFeatureFlagOverrides } from './account/feature-flags';
import {
  abortIdempotency,
  abortIdempotencyResult,
  beginIdempotency,
  beginIdempotencyResult,
  completeIdempotency,
  completeIdempotencyResult,
  purgeExpiredIdempotencyKeys,
} from './account/idempotency-store';
import {
  addAudit,
  addAuditResult,
  consumePairing,
  consumeRealtimeTicket,
  consumeRealtimeTicketResult,
  countActiveSessions,
  createPairing,
  createRealtimeTicket,
  createRealtimeTicketResult,
  listActiveSessions,
  listAudit,
  listAuditResult,
  listExtensionTokens,
  revokeExtensionToken,
  revokeOtherSessions,
  revokeSession,
  revokeSessionById,
  validateSession,
  validateSessionResult,
} from './account/sessions-pairing';
import {
  createIdentity,
  deleteIdentity,
  findIdentity,
  getIdentity,
  listIdentities,
  lookupIdentity,
  lookupIdentityResult,
  recordMailStats,
  recordMailStatsResult,
  recordVaultCount,
  recordVaultCountResult,
  resolveAlias,
  resolveAliasResult,
  syncMailStats,
  syncMailStatsBatch,
  updateIdentity,
  updateIdentityResult,
} from './account/identities';
import {
  createAliasKey,
  deletePushSubscription,
  getCustomDomainState,
  getMailRetention,
  getOtpForwarding,
  listAliasKeys,
  listPushSubscriptions,
  listPushSubscriptionsInternal,
  recordMailRetentionPurge,
  recordPushDelivery,
  revokeAliasKey,
  savePushSubscription,
  setCustomDomainState,
  setCustomDomainStateResult,
  setMailRetention,
  setOtpForwarding,
  validateAliasKey,
} from './account/mobile-settings';
import {
  approveOidcAuthorize,
  getOidcJwks,
  redeemOidcToken,
  resolveOidcUserInfo,
  validateOidcAuthorize,
} from './account/oidc';
import {
  createOidcClient,
  deleteOidcClient,
  listOidcClients,
} from './account/oidc-clients';
import { migrateAccountSchema } from './account/schema';
import type { AccountState, AccountStore, SessionValidation, VaultKeyRow } from './account/types';
import { getMeta } from './account/types';
import { getVapidInternalResponse, getVapidPublicResponse } from './account/vapid-keys';
import {
  createAccountWorkflowStore,
  handleListWorkflows,
  handleSaveWorkflow,
} from './account/workflow-store';
import type {
  AccountAuditRpcInput,
  AccountDORpc,
  AccountDomainStateRpc,
  AuditEntryRpc,
  IdempotencyBeginRpcInput,
  IdempotencyBeginRpcResult,
  IdempotencyCompleteRpcInput,
  IdentityLookupRpcResult,
  OwnerAuthProofRpcInput,
  SetCustomDomainRpcInput,
  SetCustomDomainRpcResult,
  UpdateAccountIdentityRpcInput,
  UpdateIdentityRpcResult,
} from './rpc-contracts';

export type { AccountState, SessionValidation };

/**
 * AccountDO is the single-owner control plane: owner credentials, sessions,
 * extension pairing, alias routing, audit log, setup state, feature flags,
 * event store, workflow checkpoints, idempotency keys, anomaly guard, and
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
      migrateAccountSchema(db);
    });
  }

  // Strongly-typed hot-path DO RPC methods (share core logic with fetch()).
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
      return await this.route(request);
    } catch (error) {
      console.error('AccountDO error', error instanceof Error ? error.message : error);
      return internalError(500, 'internal_error', 'Account storage error');
    }
  }

  private async route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const s = this.store;

    if (method === 'GET' && path === '/state') return internalJson(getAccountStateSnapshot(s));
    if (method === 'POST' && path === '/setup') return setupOwner(s, await request.json());
    if (method === 'POST' && path === '/login') return loginOwner(s, await request.json());
    if (method === 'POST' && path === '/login/passkey/options-rate') {
      return checkPasskeyOptionsRateLimit(s, await request.json());
    }
    if (method === 'POST' && path === '/login/passkey/check-rate') {
      return checkLoginRateLimit(s, await request.json());
    }
    if (method === 'POST' && path === '/login/passkey') {
      return loginOwnerByPasskey(s, await request.json());
    }
    if (method === 'POST' && path === '/login/passkey/fail') {
      return recordPasskeyLoginFailure(s, await request.json());
    }
    if (method === 'GET' && path === '/owner/webauthn-user') {
      return ensureOwnerWebAuthnUserId(s);
    }
    if (method === 'POST' && path === '/owner/verify-passphrase') {
      return verifyOwnerPassphrase(s, await request.json());
    }
    if (method === 'POST' && path === '/owner/consume-auth-proof') {
      return consumeOwnerAuthProof(s, await request.json());
    }
    if (method === 'POST' && path === '/owner/change-password') {
      return changeOwnerPassword(s, await request.json());
    }
    if (method === 'GET' && path === '/sessions') {
      return internalJson(listActiveSessions(s, url.searchParams.get('currentSessionId')));
    }
    if (method === 'POST' && path === '/sessions/validate') {
      return validateSession(s, await request.json());
    }
    if (method === 'POST' && path === '/sessions/revoke') {
      return revokeSession(s, await request.json());
    }
    if (method === 'POST' && path === '/sessions/revoke-by-id') {
      return revokeSessionById(s, await request.json());
    }
    if (method === 'POST' && path === '/sessions/revoke-others') {
      return revokeOtherSessions(s, await request.json());
    }
    if (method === 'GET' && path === '/tokens') return internalJson(listExtensionTokens(s));
    if (method === 'POST' && path === '/tokens/revoke') {
      return revokeExtensionToken(s, await request.json());
    }
    if (method === 'POST' && path === '/pairing/create') return createPairing(s);
    if (method === 'POST' && path === '/pairing/consume') {
      return consumePairing(s, await request.json());
    }

    if (method === 'GET' && path === '/identities') return internalJson(listIdentities(s));
    if (method === 'POST' && path === '/identities') return createIdentity(s, await request.json());
    if (method === 'POST' && path === '/identities/resolve') {
      return resolveAlias(s, await request.json());
    }
    if (method === 'GET' && path === '/identities/lookup') return lookupIdentity(s, url);
    if (method === 'POST' && path === '/identities/mail-stats/sync-batch') {
      return syncMailStatsBatch(s, await request.json());
    }
    const identityMatch = /^\/identities\/([^/]+)(?:\/(.+))?$/.exec(path);
    if (identityMatch) {
      const id = decodeURIComponent(identityMatch[1]);
      const action = identityMatch[2] ?? null;
      if (!action && method === 'GET') return getIdentity(s, id);
      if (!action && method === 'PATCH') return updateIdentity(s, id, await request.json());
      if (!action && method === 'DELETE') return deleteIdentity(s, id);
      if (action === 'mail-stats' && method === 'POST') {
        return recordMailStats(s, id, await request.json());
      }
      if (action === 'mail-stats/sync' && method === 'POST') {
        return syncMailStats(s, id, await request.json());
      }
      if (action === 'vault-count' && method === 'POST') {
        return recordVaultCount(s, id, await request.json());
      }
    }

    if (method === 'POST' && path === '/domain') return setDomain(s, await request.json());
    if (method === 'POST' && path === '/vault-key') return setVaultKey(s, await request.json());
    if (method === 'GET' && path === '/vault-key') return getVaultKey(s);
    if (method === 'POST' && path === '/setup/complete') return completeSetup(s);
    if (method === 'GET' && path === '/audit') return internalJson(listAudit(s, url));
    if (method === 'POST' && path === '/audit') return addAudit(s, await request.json());
    if (method === 'GET' && path === '/audit/verify') return verifyAccountAuditResponse(s);
    if (method === 'POST' && path === '/audit/sign-checkpoint') {
      return signAuditCheckpointResponse(s, await request.json());
    }
    if (method === 'GET' && path === '/security/summary') {
      const activeSessions = countActiveSessions(s);
      const accountChainedEntries = getAccountAuditChainedCount(s);
      const storedVapidPrivate = getMeta(s, 'vapid_private_key_v1');
      const vapidEncrypted = Boolean(s.env.VAPID_PRIVATE_KEY) || !storedVapidPrivate || isWrappedEnvelope(storedVapidPrivate);
      let hybridSigningReady = false;
      let signatureKeyId: string | null = null;
      let signatureAlgorithm: string | null = null;
      try {
        const pub = await ensureHybridAuditPublicKey(s);
        hybridSigningReady = true;
        signatureKeyId = pub.keyId;
        signatureAlgorithm = pub.algorithm;
      } catch {
        hybridSigningReady = false;
      }
      const vk = s.db.one<VaultKeyRow>('SELECT * FROM vault_key WHERE id = 1');
      let vaultKdf: string | null = null;
      if (vk) {
        try {
          const parsed = JSON.parse(vk.kdf_json) as { name?: string };
          vaultKdf = typeof parsed.name === 'string' ? parsed.name : null;
        } catch {
          vaultKdf = null;
        }
      }
      return internalJson({
        activeSessions,
        accountChainedEntries,
        hybridSigningReady,
        signatureKeyId,
        signatureAlgorithm,
        vapidEncrypted,
        vaultKdf,
      });
    }
    if (method === 'POST' && path === '/realtime/ticket') return createRealtimeTicket(s);
    if (method === 'POST' && path === '/realtime/consume') {
      return consumeRealtimeTicket(s, await request.json());
    }

    if (method === 'GET' && path === '/alias-keys') return internalJson(listAliasKeys(s));
    if (method === 'POST' && path === '/alias-keys') return createAliasKey(s, await request.json());
    if (method === 'POST' && path === '/alias-keys/validate') {
      return validateAliasKey(s, await request.json());
    }
    if (method === 'POST' && path === '/alias-keys/revoke') {
      return revokeAliasKey(s, await request.json());
    }

    if (method === 'GET' && path === '/settings/domain') {
      return internalJson(getCustomDomainState(s));
    }
    if (method === 'PUT' && path === '/settings/domain') {
      return setCustomDomainState(s, await request.json());
    }

    if (method === 'GET' && path === '/settings/otp-forwarding') {
      return internalJson(getOtpForwarding(s));
    }
    if (method === 'PUT' && path === '/settings/otp-forwarding') {
      return setOtpForwarding(s, await request.json());
    }

    if (method === 'GET' && path === '/settings/mail-retention') {
      return internalJson(getMailRetention(s));
    }
    if (method === 'PUT' && path === '/settings/mail-retention') {
      return setMailRetention(s, await request.json());
    }
    if (method === 'POST' && path === '/settings/mail-retention/record-purge') {
      return recordMailRetentionPurge(s, await request.json());
    }

    if (method === 'GET' && path === '/push/vapid') {
      return getVapidPublicResponse(s, url.searchParams.get('origin'));
    }
    if (method === 'GET' && path === '/push/vapid/internal') {
      return getVapidInternalResponse(s, url.searchParams.get('origin'));
    }
    if (method === 'GET' && path === '/push/subscriptions') {
      return internalJson(listPushSubscriptions(s));
    }
    if (method === 'GET' && path === '/push/subscriptions/internal') {
      return internalJson(listPushSubscriptionsInternal(s));
    }
    if (method === 'POST' && path === '/push/subscriptions') {
      return savePushSubscription(s, await request.json());
    }
    const pushDeliveryMatch = /^\/push\/subscriptions\/([^/]+)\/delivery$/.exec(path);
    if (pushDeliveryMatch && method === 'POST') {
      return recordPushDelivery(s, decodeURIComponent(pushDeliveryMatch[1]), await request.json());
    }
    const pushMatch = /^\/push\/subscriptions\/([^/]+)$/.exec(path);
    if (pushMatch && method === 'DELETE') {
      return deletePushSubscription(s, decodeURIComponent(pushMatch[1]));
    }

    if (method === 'GET' && path === '/oidc/jwks') return getOidcJwks(s);
    if (method === 'GET' && path === '/oidc/clients') return internalJson(listOidcClients(s));
    if (method === 'POST' && path === '/oidc/clients') {
      return createOidcClient(s, await request.json());
    }
    const oidcClientMatch = /^\/oidc\/clients\/([^/]+)$/.exec(path);
    if (oidcClientMatch && method === 'DELETE') {
      const ip = url.searchParams.get('ip');
      return deleteOidcClient(s, decodeURIComponent(oidcClientMatch[1]), ip);
    }
    if (method === 'POST' && path === '/oidc/authorize/validate') {
      return validateOidcAuthorize(s, await request.json());
    }
    if (method === 'POST' && path === '/oidc/authorize/approve') {
      return approveOidcAuthorize(s, await request.json());
    }
    if (method === 'POST' && path === '/oidc/token') {
      return redeemOidcToken(s, await request.json());
    }
    if (method === 'POST' && path === '/oidc/userinfo') {
      return resolveOidcUserInfo(s, await request.json());
    }

    if (method === 'GET' && path === '/flags') {
      return internalJson({ overrides: getFeatureFlagOverrides(s) });
    }
    if (method === 'PUT' && path === '/flags') {
      return setFeatureFlagOverrides(s, await request.json());
    }

    if (method === 'POST' && path === '/events/append') {
      return handleAppendEvents(s, await request.json());
    }
    if (method === 'GET' && path === '/events/stream') {
      return handleReadStream(s, url);
    }
    if (method === 'POST' && path === '/events/snapshot') {
      return handleSaveSnapshot(s, await request.json());
    }

    if (method === 'GET' && path === '/workflows') {
      return handleListWorkflows(s, url);
    }
    if (method === 'POST' && path === '/workflows') {
      return handleSaveWorkflow(s, await request.json());
    }

    if (method === 'POST' && path === '/idempotency/begin') {
      return beginIdempotency(s, await request.json());
    }
    if (method === 'POST' && path === '/idempotency/complete') {
      return completeIdempotency(s, await request.json());
    }
    if (method === 'POST' && path === '/idempotency/abort') {
      return abortIdempotency(s, await request.json());
    }

    if (method === 'POST' && path === '/anomaly/observe') {
      return handleObserveAnomaly(s, await request.json());
    }

    return internalError(404, 'not_found', 'Unknown account operation');
  }
}
