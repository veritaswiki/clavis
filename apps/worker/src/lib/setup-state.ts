import type { SetupStateDTO } from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub } from './account';
import { doJson } from './do';
import {
  resolveEffectiveCustomDomain,
  resolveEffectiveMailDomain,
  resolveSuggestedMailDomain,
} from './domain';

export interface AccountStateSnapshot {
  ownerCreated: boolean;
  ownerId?: string | null;
  email?: string | null;
  domain: string | null;
  domainMxOk: boolean;
  customDomain: string | null;
  customDomainClearedEnv: string | null;
  vaultConfigured: boolean;
  completed: boolean;
}

export async function getAccountStateSnapshotRaw(env: Env): Promise<AccountStateSnapshot> {
  return doJson<AccountStateSnapshot>(getAccountStub(env), '/state');
}

export async function getAccountState(env: Env, requestUrl?: string): Promise<SetupStateDTO> {
  const state = await getAccountStateSnapshotRaw(env);
  const resolvedCustom = resolveEffectiveCustomDomain(env, state);
  const effectiveMailDomain = resolveEffectiveMailDomain(env, state.domain);
  const suggestedDomain = resolveSuggestedMailDomain(env, state, requestUrl);
  return {
    ownerCreated: state.ownerCreated,
    domain: effectiveMailDomain,
    domainMxOk: state.domain ? state.domainMxOk : false,
    customDomain: resolvedCustom.customDomain,
    suggestedDomain,
    vaultConfigured: state.vaultConfigured,
    completed: state.completed,
  };
}
