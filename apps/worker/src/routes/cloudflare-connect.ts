import { Hono, type Context } from 'hono';
import { z } from 'zod';
import {
  composeSubdomainHostname,
  parseCustomDomain,
  type CloudflareConnectResponseDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, requestIp } from '../lib/account';
import {
  applyCloudflareDomainConnect,
  discoverCloudflareResources,
} from '../lib/cloudflare-connect';
import { doPost, doPut } from '../lib/do';
import { resolveEnvCustomDomain } from '../lib/domain';
import { checkCloudflareEmailRouting } from '../email/dns';
import { ApiError } from '../lib/http';
import { getAccountState } from '../lib/setup-state';
import { parseJson } from '../lib/validate';
import { resolveAuth } from '../middleware';

const DiscoverSchema = z.object({
  cfToken: z.string().trim().min(20).max(512),
});

const ConnectSchema = z.object({
  cfToken: z.string().trim().min(20).max(512),
  accountId: z.string().trim().regex(/^[0-9a-f]{32}$/i, 'Invalid Cloudflare account ID'),
  zoneId: z.string().trim().regex(/^[0-9a-f]{32}$/i, 'Invalid Cloudflare zone ID'),
  zoneName: z.string().trim().min(3).max(253),
  subdomainPrefix: z.string().trim().max(120).optional(),
  customDomain: z.string().trim().max(253).optional(),
  workerName: z.string().trim().min(1).max(63),
  configureEmailRouting: z.boolean().optional().default(true),
  configureEmailSending: z.boolean().optional().default(true),
});

/**
 * Permit ephemeral Cloudflare setup calls ONLY when either:
 * 1. The instance has not created its owner yet (fresh /setup flow), OR
 * 2. The caller holds an authenticated web-console owner session.
 * Never persists the user's Cloudflare API token anywhere.
 */
async function assertSetupOrOwnerWeb(c: Context<AppEnv>): Promise<void> {
  const { setup } = await getAccountState(c.env, c.req.url);
  if (!setup.ownerCreated) {
    return;
  }
  const auth = await resolveAuth(c);
  if (!auth) {
    throw new ApiError(401, 'unauthorized', 'Authentication required');
  }
  if (auth.scope !== 'web') {
    throw new ApiError(403, 'web_required', 'This action requires the web console');
  }
  c.set('auth', auth);
}

export const cloudflareConnectRoutes = new Hono<AppEnv>();

cloudflareConnectRoutes.post('/discover', async (c) => {
  await assertSetupOrOwnerWeb(c);
  const body = await parseJson(c, DiscoverSchema);
  const host = new URL(c.req.url).host;
  const result = await discoverCloudflareResources(body.cfToken, host);
  return c.json(result);
});

cloudflareConnectRoutes.post('/connect', async (c) => {
  await assertSetupOrOwnerWeb(c);
  const body = await parseJson(c, ConnectSchema);

  const resolvedHost = body.customDomain
    ? parseCustomDomain(body.customDomain)
    : composeSubdomainHostname(body.subdomainPrefix ?? '', body.zoneName);
  if (!resolvedHost.ok) {
    throw new ApiError(400, 'invalid_custom_domain', resolvedHost.error);
  }

  const result = await applyCloudflareDomainConnect({
    cfToken: body.cfToken,
    accountId: body.accountId,
    zoneId: body.zoneId,
    zoneName: body.zoneName,
    hostname: resolvedHost.value.hostname,
    workerName: body.workerName,
    configureEmailRouting: body.configureEmailRouting,
    configureEmailSending: body.configureEmailSending,
  });

  if (result.ok) {
    let emailRoutingOk = result.steps.some(
      (s) => s.step === 'email_routing' && s.status === 'ok',
    );
    const envMode = (c.env.ENVIRONMENT ?? 'production').toLowerCase();
    if (!emailRoutingOk && envMode !== 'test') {
      const mx = await checkCloudflareEmailRouting(result.mailDomain);
      emailRoutingOk = mx.cloudflare;
    }
    await doPut(getAccountStub(c.env), '/settings/domain', {
      customDomain: result.customDomain,
      envDomain: resolveEnvCustomDomain(c.env),
      ip: requestIp(c),
    });
    await doPost(getAccountStub(c.env), '/domain', {
      domain: result.mailDomain,
      mxOk: emailRoutingOk,
    });
    result.steps.push({
      step: 'clavis_settings',
      status: 'ok',
      detail: `Saved custom domain (${result.customDomain}) and mail domain (${result.mailDomain}) in Clavis`,
    });
  }

  const payload: CloudflareConnectResponseDTO = result;
  return c.json(payload, result.ok ? 200 : 400);
});

export default cloudflareConnectRoutes;
