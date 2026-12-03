import type { IdentityDTO, RealtimeEvent } from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub, getIdentityStub, getRealtimeStub } from './account';
import { DOError, doJson } from './do';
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
  },
): Promise<void> {
  try {
    await doJson(getAccountStub(env), '/audit', {
      method: 'POST',
      body: JSON.stringify({
        event: input.event,
        actor: input.actor ?? 'owner',
        detail: input.detail,
        ...(input.ip !== undefined ? { ip: input.ip } : {}),
      }),
    });
  } catch {
    // Audit logging never breaks primary protocol operations.
  }
}

export async function broadcastRealtime(env: Env, event: RealtimeEvent): Promise<void> {
  try {
    await doJson(getRealtimeStub(env), '/broadcast', {
      method: 'POST',
      body: JSON.stringify({ event }),
    });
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
    await doJson(
      getAccountStub(env),
      `/identities/${encodeURIComponent(identityId)}/vault-count`,
      {
        method: 'POST',
        body: JSON.stringify({ count }),
      },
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

/**
 * Canonical 3-attempt identity provisioning saga shared by `/api/v1/identities`
 * and SimpleLogin/Addy.io alias compatibility:
 *   AccountDO POST /identities -> IdentityDO POST /init (with compensating DELETE on failure)
 *   -> optional audit + RealtimeDO broadcast.
 */
export async function provisionIdentity(
  env: Env,
  input: {
    buildAttempt: (attempt: number, lastConflict: 'alias_taken' | 'identity_exists' | null) => ProvisionIdentityAttempt;
    retryOnIdentityExists?: boolean;
    audit?: { actor: string; ip: string; detail?: Record<string, unknown> };
  },
): Promise<IdentityDTO> {
  let lastConflict: 'alias_taken' | 'identity_exists' | null = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const payload = input.buildAttempt(attempt, lastConflict);
    try {
      const created = await doJson<IdentityDTO>(getAccountStub(env), '/identities', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      try {
        await doJson(getIdentityStub(env, created.id), '/init', {
          method: 'POST',
          body: JSON.stringify({ identity: created }),
        });
      } catch (error) {
        await doJson(getAccountStub(env), `/identities/${encodeURIComponent(created.id)}`, {
          method: 'DELETE',
        }).catch(() => undefined);
        throw error;
      }
      if (input.audit) {
        await recordAudit(env, {
          event: 'identity.created',
          actor: input.audit.actor,
          detail: {
            origin: created.origin,
            alias: created.alias,
            ...input.audit.detail,
          },
          ip: input.audit.ip,
        });
      }
      await broadcastRealtime(env, { type: 'identity.updated', identity: created });
      return created;
    } catch (error) {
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
      throw error;
    }
  }
  throw new ApiError(503, 'alias_generation_failed', 'Could not allocate a unique alias; try again');
}
