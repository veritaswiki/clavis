import { Hono } from 'hono';
import { z } from 'zod';
import { parseSiteOrigin } from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getIdentityStub, requestIp, requireIdentity } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
import { resolveEffectiveMailDomain } from '../lib/domain';
import { broadcastRealtime, provisionIdentity } from '../lib/effects';
import { ApiError } from '../lib/http';
import { generateAliasLocalPart } from '../lib/ids';
import { parseJson } from '../lib/validate';
import { requireAuth } from '../middleware';

const identities = new Hono<AppEnv>();

const CreateSchema = z.object({
  origin: z.string().trim().min(3).max(2048),
  label: z.string().trim().max(60).optional(),
});

const UpdateSchema = z.object({
  status: z.enum(['active', 'paused', 'revoked']).optional(),
  label: z.string().trim().min(1).max(60).optional(),
});

identities.use('*', requireAuth);

identities.get('/', async (c) => {
  return c.json({ items: await doRpc('account.listIdentities', () => getAccountStub(c.env).listIdentitiesRpc()) });
});

identities.post('/', async (c) => {
  const body = await parseJson(c, CreateSchema);
  const parsed = parseSiteOrigin(body.origin);
  if (!parsed.ok) throw new ApiError(400, 'invalid_origin', parsed.error);
  const site = parsed.value;
  const state = await doRpc('account.getAccountState', () =>
    getAccountStub(c.env).getAccountStateRpc(),
  );
  const domain = resolveEffectiveMailDomain(c.env, state.domain);
  if (!domain) {
    throw new ApiError(409, 'domain_not_configured', 'Configure your email domain before creating aliases');
  }

  const existing = await doRpc('account.lookupIdentity', () =>
    getAccountStub(c.env).lookupIdentityRpc(site.origin, site.registrableDomain),
  );
  if (!existing.ok) {
    throw new DOError(400, 'invalid_request', existing.error ?? 'origin and registrableDomain are required');
  }
  if (existing.match === 'exact' && existing.identity) {
    throw new ApiError(409, 'identity_exists', 'An alias already exists for this origin', {
      identity: existing.identity,
    });
  }

  const auth = c.get('auth');
  const actor = auth.scope === 'extension' ? `extension:${auth.tokenId}` : 'owner';
  const id = crypto.randomUUID();
  const label = body.label?.trim() || site.registrableDomain;
  const created = await provisionIdentity(c.env, {
    audit: { actor, ip: requestIp(c) },
    buildAttempt: () => {
      const localPart = generateAliasLocalPart(site.site);
      return {
        id,
        label,
        site: site.site,
        origin: site.origin,
        registrableDomain: site.registrableDomain,
        alias: `${localPart}@${domain}`,
        aliasLocalPart: localPart,
      };
    },
  });
  return c.json(created, 201);
});

identities.get('/lookup', async (c) => {
  const rawOrigin = c.req.query('origin');
  if (!rawOrigin) throw new ApiError(400, 'invalid_origin', 'origin query parameter is required');
  const parsed = parseSiteOrigin(rawOrigin);
  if (!parsed.ok) throw new ApiError(400, 'invalid_origin', parsed.error);
  const result = await doRpc('account.lookupIdentity', () =>
    getAccountStub(c.env).lookupIdentityRpc(parsed.value.origin, parsed.value.registrableDomain),
  );
  if (!result.ok) {
    throw new DOError(400, 'invalid_request', result.error ?? 'origin and registrableDomain are required');
  }
  return c.json({ match: result.match, identity: result.identity ?? null });
});

identities.get('/:id', async (c) => {
  const identity = await requireIdentity(c, c.req.param('id'));
  return c.json(identity);
});

identities.patch('/:id', async (c) => {
  const id = c.req.param('id');
  const existing = await requireIdentity(c, id);
  const body = await parseJson(c, UpdateSchema);
  if (body.status === undefined && body.label === undefined) {
    throw new ApiError(400, 'invalid_request', 'Provide a status or label');
  }

  const auth = c.get('auth');
  const actor = auth.scope === 'extension' ? `extension:${auth.tokenId}` : 'owner';
  const regRes = await doRpc('account.updateIdentity', () =>
    getAccountStub(c.env).updateIdentityRpc(id, {
      status: body.status,
      label: body.label,
      actor,
      ip: requestIp(c),
    }),
  );
  if (!regRes.ok || !regRes.identity) {
    throw new DOError(
      regRes.status ?? 400,
      regRes.code ?? 'invalid_request',
      regRes.error ?? 'Failed to update identity',
    );
  }
  const registry = regRes.identity;
  let updated = registry;
  try {
    const idRes = await doRpc('identity.updateIdentity', () =>
      getIdentityStub(c.env, id).updateIdentityRpc({
        status: body.status,
        label: body.label,
      }),
    );
    if (!idRes.ok || !idRes.identity) {
      throw new DOError(
        idRes.status ?? 400,
        idRes.code ?? 'invalid_request',
        idRes.error ?? 'Failed to update identity',
      );
    }
    // AccountDO owns authoritative vaultItemCount (VaultDO syncs it there; IdentityDO's legacy table is empty).
    updated = {
      ...idRes.identity,
      vaultItemCount: registry.vaultItemCount,
    };
  } catch (error) {
    console.error(
      'Identity registry updated but IdentityDO did not',
      id,
      existing.status,
      body.status,
      error instanceof Error ? error.message : 'unknown',
    );
    throw error;
  }
  await broadcastRealtime(c.env, { type: 'identity.updated', identity: updated });
  return c.json(updated);
});

identities.get('/:id/trace', async (c) => {
  const id = c.req.param('id');
  await requireIdentity(c, id);
  const senders = await doRpc('identity.traceSenders', () =>
    getIdentityStub(c.env, id).traceSendersRpc(),
  );
  return c.json({ senders });
});

export default identities;
