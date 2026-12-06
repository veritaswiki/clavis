import {
  redactObject,
  runSaga,
  type IdentityDTO,
  type RealtimeEvent,
  type WorkflowStep,
} from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub, getRealtimeStub } from './account';
import { createDoLockGuard, DOError, doRpc, doRpcJson, withDoLock } from './do';
import { ApiError } from './http';

/**
 * Shared best-effort cross-DO side effects & multi-DO sagas.
 * Eliminates scattered copies of audit, realtime broadcast, vault-count sync,
 * and identity provisioning across routes and email handlers.
 */

export async function recordAudit(
  env: Env,
  input: {
    event: string;
    actor?: string;
    detail: Record<string, unknown>;
    ip?: string | null;
    traceId?: string;
  },
): Promise<void> {
  try {
    const sanitizedDetail = redactObject(
      input.traceId ? { ...input.detail, traceId: input.traceId } : input.detail,
    );
    await doRpc('account.recordAudit', () =>
      getAccountStub(env).recordAuditRpc({
        event: input.event,
        actor: input.actor ?? 'owner',
        detail: sanitizedDetail,
        ...(input.ip !== undefined ? { ip: input.ip } : {}),
      }),
    );
  } catch {
    // Audit logging never breaks primary protocol operations.
  }
}

export async function broadcastRealtime(env: Env, event: RealtimeEvent): Promise<void> {
  try {
    await doRpc('realtime.broadcast', () => getRealtimeStub(env).broadcastRpc(event));
  } catch {
    // Realtime broadcast is best-effort; callers may not have live sockets.
  }
}

export async function syncIdentityVaultCount(
  env: Env,
  identityId: string,
  count: number,
): Promise<void> {
  try {
    await doRpc('account.recordVaultCount', () =>
      getAccountStub(env).recordVaultCountRpc(identityId, count),
    );
  } catch (error) {
    console.error('Vault count sync failed', error instanceof Error ? error.message : 'unknown');
  }
}

export interface ProvisionIdentityAttempt {
  id: string;
  label: string;
  site: string;
  origin: string;
  registrableDomain: string;
  alias: string;
  aliasLocalPart: string;
}

interface ProvisionSagaContext {
  created: IdentityDTO | null;
}

/**
 * Canonical 3-attempt identity provisioning Saga (#20, #28) shared by
 * `/api/v1/identities` and SimpleLogin/Addy.io alias compatibility:
 *   1. AccountDO POST /identities (compensate: AccountDO DELETE /identities/:id)
 *   2. IdentityDO POST /init (enforcing AccountDO -> IdentityDO lock order)
 *   3. RealtimeDO broadcast (best-effort)
 */
export async function provisionIdentity(
  env: Env,
  input: {
    buildAttempt: (
      attempt: number,
      lastConflict: 'alias_taken' | 'identity_exists' | null,
    ) => ProvisionIdentityAttempt;
    retryOnIdentityExists?: boolean;
    audit?: { actor: string; ip: string | null; detail?: Record<string, unknown> };
  },
): Promise<IdentityDTO> {
  let lastConflict: 'alias_taken' | 'identity_exists' | null = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const payload = input.buildAttempt(attempt, lastConflict);
    const lockGuard = createDoLockGuard();

    const steps: readonly WorkflowStep<ProvisionSagaContext, any>[] = [
      {
        name: 'create_account_identity',
        execute: async (ctx) => {
          const created = await withDoLock(lockGuard, 'AccountDO', () =>
            doRpcJson<IdentityDTO>('account.createIdentity', () =>
              getAccountStub(env).createIdentityRpc(
                JSON.stringify({
                  ...payload,
                  ...(input.audit ? { audit: input.audit } : {}),
                }),
              ),
            ),
          );
          ctx.created = created;
          return created;
        },
        compensate: async (_ctx, created: IdentityDTO) => {
          await doRpcJson('account.deleteIdentity', () =>
            getAccountStub(env).deleteIdentityRpc(created.id),
          ).catch(() => undefined);
        },
      },
      {
        name: 'init_identity_do',
        execute: async (ctx) => {
          const created = ctx.created!;
          await withDoLock(lockGuard, 'IdentityDO', () =>
            doRpcJson('identity.init', () =>
              getIdentityStub(env, created.id).initIdentityRpc(
                JSON.stringify({ identity: created }),
              ),
            ),
          );
          return { initialized: true };
        },
      },
      {
        name: 'broadcast_realtime',
        execute: async (ctx) => {
          const created = ctx.created!;
          await withDoLock(lockGuard, 'RealtimeDO', () =>
            broadcastRealtime(env, { type: 'identity.updated', identity: created }),
          );
          return { broadcast: true };
        },
      },
    ];

    const sagaResult = await runSaga<ProvisionSagaContext>(
      `provision-identity:${payload.id}:attempt-${attempt}`,
      steps,
      { created: null },
      { compensationRetries: 2 },
    );

    if (sagaResult.ok && sagaResult.state.context.created) {
      return sagaResult.state.context.created;
    }

    const error = sagaResult.cause;
    if (error instanceof DOError && error.status === 409 && error.code === 'alias_taken') {
      lastConflict = 'alias_taken';
      continue;
    }
    if (
      input.retryOnIdentityExists &&
      error instanceof DOError &&
      error.status === 409 &&
      error.code === 'identity_exists'
    ) {
      lastConflict = 'identity_exists';
      continue;
    }
    throw error ?? new ApiError(500, 'provision_failed', 'Identity provisioning failed');
  }
  throw new ApiError(503, 'alias_generation_failed', 'Could not allocate a unique alias; try again');
}
