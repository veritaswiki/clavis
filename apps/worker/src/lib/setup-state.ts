import type { SetupStateDTO } from '@clavis/shared';
import type { AccountState } from '../durable/account/types';
import type { Env } from '../env';
import { getAccountStub } from './account';
import { doRpc } from './do';
import {
  resolveEffectiveCustomDomain,
  resolveEffectiveMailDomain,
  resolveSuggestedMailDomain,
} from './domain';

export async function getAccountState(
  env: Env,
  requestUrl?: string,
): Promise<{ raw: AccountState; setup: SetupStateDTO }> {
  const raw = await doRpc('account.getAccountState', () =>
    getAccountStub(env).getAccountStateRpc(),
  );
  const resolvedCustom = resolveEffectiveCustomDomain(env, raw);
  const effectiveMailDomain = resolveEffectiveMailDomain(env, raw.domain);
  const suggestedDomain = resolveSuggestedMailDomain(env, raw, requestUrl);
  return {
    raw,
    setup: {
      ownerCreated: raw.ownerCreated,
      domain: effectiveMailDomain,
      domainMxOk: raw.domain ? raw.domainMxOk : false,
      customDomain: resolvedCustom.customDomain,
      suggestedDomain,
      vaultConfigured: raw.vaultConfigured,
      completed: raw.completed,
    },
  };
}
