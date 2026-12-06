import type { Context } from 'hono';
import type { BwJwtClaims } from '../durable/vault';
import type { AppEnv, Env } from '../env';
import { getRealtimeStub, getVaultStub } from './account';
import { DOError, doRpc } from './do';
import { broadcastRealtime } from './effects';
import { ApiError, extractBearerToken } from './http';
import { parseIfMatchRevision } from './vault-validation';

/**
 * Shared HTTP authentication, optimistic-concurrency precondition, and realtime
 * socket helpers for Bitwarden admin and protocol route modules.
 */

export function extractBitwardenNotificationToken(c: Context<AppEnv>): string | null {
  return c.req.query('access_token') ?? extractBearerToken(c.req.header('authorization'));
}

export async function verifyBitwardenToken(env: Env, token: string): Promise<BwJwtClaims> {
  try {
    const result = await doRpc('vault.verifyToken', () =>
      getVaultStub(env).verifyTokenRpc(token),
    );
    if (!result.valid || !result.claims) {
      throw new ApiError(401, 'unauthorized', 'Bitwarden token is invalid or expired');
    }
    return result.claims;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOError) {
      throw new ApiError(error.status, error.code, error.message);
    }
    throw new ApiError(401, 'unauthorized', 'Bitwarden token validation failed');
  }
}

export function preconditionQuery(c: Context<AppEnv>): string {
  const params = new URLSearchParams();
  const baseRevision = c.req.query('baseRevision');
  const lastKnownRevisionDate =
    c.req.query('lastKnownRevisionDate') ?? c.req.header('x-last-known-revision-date');
  const ifMatch = c.req.header('if-match');
  if (baseRevision) {
    params.set('baseRevision', baseRevision);
  } else if (ifMatch) {
    const parsedRev = parseIfMatchRevision(ifMatch, { min: 0 });
    if (parsedRev !== null) {
      params.set('baseRevision', String(parsedRev));
    } else {
      const cleaned = ifMatch.replace(/^W\//i, '').replace(/^"|"$/g, '').trim();
      if (cleaned && !lastKnownRevisionDate) {
        params.set('lastKnownRevisionDate', cleaned);
      }
    }
  }
  if (lastKnownRevisionDate) params.set('lastKnownRevisionDate', lastKnownRevisionDate);
  const str = params.toString();
  return str ? `?${str}` : '';
}

export async function disconnectBitwardenSockets(
  env: Env,
  tag: string,
  reason: string,
): Promise<void> {
  try {
    await doRpc('realtime.disconnectTag', () =>
      getRealtimeStub(env).disconnectTagRpc(tag, reason),
    );
  } catch {
    // Best-effort socket teardown.
  }
}

export async function broadcastBwVaultChange(env: Env, itemId?: string): Promise<void> {
  try {
    const info = await doRpc('vault.getRevision', () => getVaultStub(env).getRevisionRpc());
    if (!info) return;
    await broadcastRealtime(env, {
      type: 'vault.changed',
      revision: info.revision,
      scope: 'bitwarden',
      itemId,
    });
  } catch {
    // Best-effort realtime notification.
  }
}
