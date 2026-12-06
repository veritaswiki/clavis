import type { IdentityDTO } from '@clavis/shared';
import type { Context } from 'hono';
import type {
  AccountDORpc,
  GatewayDORpc,
  IdentityDORpc,
  RealtimeDORpc,
  VaultDORpc,
} from '../durable/rpc-contracts';
import type { AppEnv, Env } from '../env';
import { doRpc } from './do';
import { ApiError } from './http';
import { isUuid } from './ids';

export function getAccountStub(env: Env): DurableObjectStub<AccountDORpc> {
  return env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
}

export function getIdentityStub(env: Env, identityId: string): DurableObjectStub<IdentityDORpc> {
  return env.IDENTITY.get(env.IDENTITY.idFromName(identityId));
}

export function getRealtimeStub(env: Env): DurableObjectStub<RealtimeDORpc> {
  return env.REALTIME.get(env.REALTIME.idFromName('owner'));
}

export function getVaultStub(env: Env): DurableObjectStub<VaultDORpc> {
  return env.VAULT.get(env.VAULT.idFromName('owner'));
}

export function getGatewayStub(env: Env): DurableObjectStub<GatewayDORpc> {
  return env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
}

export async function requireIdentity(c: Context<AppEnv>, id: string): Promise<IdentityDTO> {
  if (!isUuid(id)) throw new ApiError(400, 'invalid_identity_id', 'Identity id must be a UUID');
  const identity = await doRpc('account.getIdentity', () =>
    getAccountStub(c.env).getIdentityRpc(id),
  );
  if (!identity) {
    throw new ApiError(404, 'identity_not_found', 'Identity not found');
  }
  return identity;
}

export function requestIp(c: Context<AppEnv>): string {
  return (
    c.req.header('cf-connecting-ip') ??
    c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ??
    'unknown'
  );
}
