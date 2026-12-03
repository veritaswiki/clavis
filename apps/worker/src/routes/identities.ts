import { Hono } from 'hono';
import { z } from 'zod';
import {
  parseSiteOrigin,
  type IdentityDTO,
  type IdentityLookupDTO,
  type TraceSenderDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getIdentityStub, requestIp, requireIdentity } from '../lib/account';
import { doJson } from '../lib/do';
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
  return c.json({ items: await doJson<IdentityDTO[]>(getAccountStub(c.env), '/identities') });
});

identities.post('/', async (c) => {
  const body = await parseJson(c, CreateSchema);
  const parsed = parseSiteOrigin(body.origin);
  if (!parsed.ok) throw new ApiError(400, 'invalid_origin', parsed.error);
  const site = parsed.value;
  const state = await doJson<{ domain: string | null }>(getAccountStub(c.env), '/state');
  const domain = resolveEffectiveMailDomain(c.env, state.domain);
  if (!domain) {
    throw new ApiError(409, 'domain_not_configured', 'Configure your email domain before creating aliases');
  }

  const existing = await doJson<IdentityLookupDTO>(
    getAccountStub(c.env),
    `/identities/lookup?origin=${encodeURIComponent(site.origin)}&registrableDomain=${encodeURIComponent(site.registrableDomain)}`,
  );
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
  const result = await doJson<IdentityLookupDTO>(
    getAccountStub(c.env),
    `/identities/lookup?origin=${encodeURIComponent(parsed.value.origin)}&registrableDomain=${encodeURIComponent(parsed.value.registrableDomain)}`,
  );
  return c.json(result);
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
  const registry = await doJson<IdentityDTO>(getAccountStub(c.env), `/identities/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ status: body.status, label: body.label, actor, ip: requestIp(c) }),
  });
  let updated = registry;
  try {
    const identityState = await doJson<IdentityDTO>(getIdentityStub(c.env, id), '/identity', {
      method: 'PATCH',
      body: JSON.stringify({ status: body.status, label: body.label }),
    });
    // AccountDO owns authoritative vaultItemCount (VaultDO syncs it there; IdentityDO's legacy table is empty).
    updated = {
      ...identityState,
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
  const senders = await doJson<TraceSenderDTO[]>(getIdentityStub(c.env, id), '/trace');
  return c.json({ senders });
});

export default identities;
