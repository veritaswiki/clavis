import { Hono } from 'hono';
import { z } from 'zod';
import {
  buildDeployCommand,
  parseCustomDomain,
  type CustomDomainDnsCheckDTO,
  type CustomDomainSettingsDTO,
  type CustomDomainStatusKind,
} from '@clavis/shared';
import type { AppEnv, Env } from '../env';
import { checkCustomDomainReachability } from '../email/dns';
import { getAccountStub, requestIp } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
import {
  resolveEffectiveCustomDomain,
  resolveEffectiveMailDomain,
  resolveEnvCustomDomain,
  resolveRequestAppContext,
} from '../lib/domain';
import { ApiError } from '../lib/http';
import { parseJson, parseOptionalJson } from '../lib/validate';
import { requireAuth, requireWeb } from '../middleware';

interface AccountDomainState {
  customDomain: string | null;
  customDomainClearedEnv: string | null;
  mailDomain: string | null;
  mailDomainMxOk: boolean;
}

const UpdateCustomDomainSchema = z.object({
  customDomain: z.string().trim().max(253).nullable(),
});

const VerifyCustomDomainSchema = z.object({
  customDomain: z.string().trim().min(1).max(253).optional(),
});

function buildSettingsDto(
  env: Env,
  requestUrl: string,
  state: AccountDomainState,
  verification: CustomDomainDnsCheckDTO | null = null,
): CustomDomainSettingsDTO {
  const resolved = resolveEffectiveCustomDomain(env, state);
  const mailDomain = resolveEffectiveMailDomain(env, state.mailDomain);
  const reqCtx = resolveRequestAppContext(requestUrl, resolved.customDomain);
  const status: CustomDomainStatusKind = !resolved.customDomain
    ? 'unconfigured'
    : reqCtx.activeOnCurrentHost
      ? 'active'
      : 'pending';

  return {
    customDomain: resolved.customDomain,
    customOrigin: resolved.customDomain ? `https://${resolved.customDomain}` : null,
    source: resolved.source,
    envDomain: resolved.envDomain,
    currentHost: reqCtx.currentHost,
    currentOrigin: reqCtx.currentOrigin,
    onWorkersDev: reqCtx.onWorkersDev,
    activeOnCurrentHost: reqCtx.activeOnCurrentHost,
    status,
    mailDomain,
    mailDomainMxOk: state.mailDomain ? state.mailDomainMxOk : false,
    deployCommand: buildDeployCommand({
      customDomain: resolved.customDomain,
      mailDomain,
    }),
    verification,
  };
}

export const domainSettingsRoutes = new Hono<AppEnv>();
domainSettingsRoutes.use('*', requireAuth, requireWeb);

domainSettingsRoutes.get('/', async (c) => {
  const state = await doRpc('account.getCustomDomainState', () =>
    getAccountStub(c.env).getCustomDomainStateRpc(),
  );
  return c.json(buildSettingsDto(c.env, c.req.url, state));
});

domainSettingsRoutes.put('/', async (c) => {
  const body = await parseJson(c, UpdateCustomDomainSchema);
  let canonical: string | null = null;
  if (body.customDomain !== null && body.customDomain.length > 0) {
    const parsed = parseCustomDomain(body.customDomain);
    if (!parsed.ok) {
      throw new ApiError(400, 'invalid_custom_domain', parsed.error);
    }
    canonical = parsed.value.hostname;
  }

  const res = await doRpc('account.setCustomDomainState', () =>
    getAccountStub(c.env).setCustomDomainStateRpc({
      customDomain: canonical,
      envDomain: resolveEnvCustomDomain(c.env),
      ip: requestIp(c),
    }),
  );
  if (!res.ok || !res.state) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_custom_domain',
      res.error ?? 'Invalid custom domain',
    );
  }
  return c.json(buildSettingsDto(c.env, c.req.url, res.state));
});

domainSettingsRoutes.delete('/', async (c) => {
  const res = await doRpc('account.setCustomDomainState', () =>
    getAccountStub(c.env).setCustomDomainStateRpc({
      customDomain: null,
      envDomain: resolveEnvCustomDomain(c.env),
      ip: requestIp(c),
    }),
  );
  if (!res.ok || !res.state) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_custom_domain',
      res.error ?? 'Invalid custom domain',
    );
  }
  return c.json(buildSettingsDto(c.env, c.req.url, res.state));
});

domainSettingsRoutes.post('/verify', async (c) => {
  const parsedBody = await parseOptionalJson(c, VerifyCustomDomainSchema, {
    code: 'invalid_custom_domain',
    fallbackMessage: 'Invalid custom domain payload',
  });

  const state = await doRpc('account.getCustomDomainState', () =>
    getAccountStub(c.env).getCustomDomainStateRpc(),
  );
  const resolved = resolveEffectiveCustomDomain(c.env, state);
  const targetInput = parsedBody.customDomain ?? resolved.customDomain ?? '';
  if (!targetInput) {
    throw new ApiError(400, 'custom_domain_missing', 'Enter a custom domain to verify');
  }
  const parsedDomain = parseCustomDomain(targetInput);
  if (!parsedDomain.ok) {
    throw new ApiError(400, 'invalid_custom_domain', parsedDomain.error);
  }

  const reqCtx = resolveRequestAppContext(c.req.url, parsedDomain.value.hostname);
  const verification = await checkCustomDomainReachability(parsedDomain.value.hostname, {
    currentHost: reqCtx.currentHost,
  });

  return c.json({
    customDomain: parsedDomain.value.hostname,
    activeOnCurrentHost: reqCtx.activeOnCurrentHost,
    verification,
  });
});

export default domainSettingsRoutes;
