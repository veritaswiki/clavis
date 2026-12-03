import type { IdentityDTO } from '@clavis/shared';
import type { Context } from 'hono';
import type { AppEnv, Env } from '../env';
import { DOError, doJson } from './do';
import { ApiError } from './http';
import { isUuid } from './ids';

export function getAccountStub(env: Env): DurableObjectStub {
  return env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
}

export function getIdentityStub(env: Env, identityId: string): DurableObjectStub {
  return env.IDENTITY.get(env.IDENTITY.idFromName(identityId));
}

export function getRealtimeStub(env: Env): DurableObjectStub {
  return env.REALTIME.get(env.REALTIME.idFromName('owner'));
}

export function getVaultStub(env: Env): DurableObjectStub {
  return env.VAULT.get(env.VAULT.idFromName('owner'));
}

export function getGatewayStub(env: Env): DurableObjectStub {
  return env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
}

export async function requireIdentity(c: Context<AppEnv>, id: string): Promise<IdentityDTO> {
  if (!isUuid(id)) throw new ApiError(400, 'invalid_identity_id', 'Identity id must be a UUID');
  try {
    return await doJson<IdentityDTO>(getAccountStub(c.env), `/identities/${encodeURIComponent(id)}`);
  } catch (error) {
    if (error instanceof DOError && error.status === 404) {
      throw new ApiError(404, 'identity_not_found', 'Identity not found');
    }
    throw error;
  }
}

export function requestIp(c: Context<AppEnv>): string {
  return (
    c.req.header('cf-connecting-ip') ??
    c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ??
    'unknown'
  );
}
