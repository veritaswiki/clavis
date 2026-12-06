import { Hono, type Context } from 'hono';
import { z } from 'zod';
import {
  parseSiteOrigin,
  type AddyAliasDTO,
  type AliasKeyCreatedDTO,
  type AliasKeyDTO,
  type IdentityDTO,
  type MailRetentionSettingsDTO,
  type OtpForwardingSettingsDTO,
  type PushSubscriptionSummaryDTO,
  type SimpleLoginAliasDTO,
} from '@clavis/shared';
import type { AppEnv, Env } from '../env';
import { getAccountStub, requestIp } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
import { resolveEffectiveMailDomain } from '../lib/domain';
import { provisionIdentity } from '../lib/effects';
import { ApiError, extractBearerToken, safeJsonObject } from '../lib/http';
import { generateAliasLocalPart } from '../lib/ids';
import { runMailRetentionPurge } from '../lib/mail-ops';
import { parseJson } from '../lib/validate';
import { deliverWebPushToOwner, resolveVapidPublicKey } from '../lib/webpush';
import { requireAuth, requireWeb } from '../middleware';

/**
 * SimpleLogin & Addy.io compatible alias-generation endpoints, plus Clavis
 * management routes for `alias_gen`-scoped API keys, OTP forwarding, and
 * Web Push subscriptions.
 *
 * Security invariant:
 * - `alias_gen` tokens (`clv_ag_...`) can ONLY create/list aliases via the
 *   SimpleLogin and Addy.io compatibility endpoints. They cannot read mail,
 *   read/write vault items, or access Clavis admin endpoints.
 */

interface AliasKeyValidation {
  valid: boolean;
  id?: string;
  label?: string;
  scope?: 'alias_gen';
}

const CreateAliasKeySchema = z.object({
  label: z.string().trim().min(1).max(60),
  expiresInDays: z.number().int().min(1).max(3650).nullable().optional(),
});

const OtpForwardingSchema = z.object({
  enabled: z.boolean(),
  destination: z.string().trim().max(254).nullable().optional(),
});

const MailRetentionSchema = z.object({
  retentionDays: z.number().int().min(0).max(3650),
});

const PushSubscriptionSchema = z.object({
  endpoint: z.string().url().max(2048),
  keys: z.object({
    p256dh: z.string().min(10).max(512),
    auth: z.string().min(6).max(512),
  }),
});

// ------------------------------------------------------------------ management routes (/api/v1/alias-keys, /api/v1/settings)

export const aliasKeyRoutes = new Hono<AppEnv>();
aliasKeyRoutes.use('*', requireAuth, requireWeb);

aliasKeyRoutes.get('/', async (c) => {
  const items = await doRpc('account.listAliasKeys', () =>
    getAccountStub(c.env).listAliasKeysRpc(),
  );
  return c.json({ items });
});

aliasKeyRoutes.post('/', async (c) => {
  const body = await parseJson(c, CreateAliasKeySchema);
  const created = await doRpc('account.createAliasKey', () =>
    getAccountStub(c.env).createAliasKeyRpc(body),
  );
  return c.json(created, 201);
});

aliasKeyRoutes.delete('/:id', async (c) => {
  const id = c.req.param('id');
  if (!id || id.length > 80) throw new ApiError(400, 'invalid_key', 'Alias key id is invalid');
  const res = await doRpc('account.revokeAliasKey', () =>
    getAccountStub(c.env).revokeAliasKeyRpc(id),
  );
  if (!res.ok) {
    throw new DOError(res.status ?? 400, res.code ?? 'invalid_request', res.error ?? 'Alias key id is required');
  }
  return c.json({ ok: true });
});

export const mobileSettingsRoutes = new Hono<AppEnv>();
mobileSettingsRoutes.use('*', requireAuth, requireWeb);

mobileSettingsRoutes.get('/otp-forwarding', async (c) => {
  const settings = await doRpc('account.getOtpForwarding', () =>
    getAccountStub(c.env).getOtpForwardingRpc(),
  );
  return c.json(settings);
});

mobileSettingsRoutes.put('/otp-forwarding', async (c) => {
  const body = await parseJson(c, OtpForwardingSchema);
  const res = await doRpc('account.setOtpForwarding', () =>
    getAccountStub(c.env).setOtpForwardingRpc(body),
  );
  if (!res.ok || !res.settings) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_destination',
      res.error ?? 'Invalid OTP forwarding settings',
    );
  }
  return c.json(res.settings);
});

mobileSettingsRoutes.get('/push/subscriptions', async (c) => {
  const [items, vapidPublicKey] = await Promise.all([
    doRpc('account.listPushSubscriptions', () =>
      getAccountStub(c.env).listPushSubscriptionsRpc(),
    ),
    resolveVapidPublicKey(c.env, new URL(c.req.url).origin),
  ]);
  return c.json({
    items,
    vapidPublicKey,
    webPushConfigured: Boolean(vapidPublicKey),
  });
});

mobileSettingsRoutes.post('/push/subscriptions', async (c) => {
  const body = await parseJson(c, PushSubscriptionSchema);
  const res = await doRpc('account.savePushSubscription', () =>
    getAccountStub(c.env).savePushSubscriptionRpc({
      endpoint: body.endpoint,
      p256dh: body.keys.p256dh,
      auth: body.keys.auth,
      userAgent: c.req.header('user-agent') ?? null,
    }),
  );
  if (!res.ok || !res.subscription) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_subscription',
      res.error ?? 'Invalid push subscription',
    );
  }
  return c.json(res.subscription, 201);
});

mobileSettingsRoutes.post('/push/test', async (c) => {
  const result = await deliverWebPushToOwner(
    c.env,
    {
      title: 'Clavis test notification',
      body: 'Encrypted Web Push test alert from your Clavis instance.',
      url: '/settings',
      tag: 'clavis-push-test',
    },
    undefined,
    new URL(c.req.url).origin,
  );
  return c.json(result);
});

mobileSettingsRoutes.delete('/push/subscriptions/:id', async (c) => {
  const id = c.req.param('id');
  await doRpc('account.deletePushSubscription', () =>
    getAccountStub(c.env).deletePushSubscriptionRpc(id),
  );
  return c.json({ ok: true });
});

mobileSettingsRoutes.get('/mail-retention', async (c) => {
  const settings = await doRpc('account.getMailRetention', () =>
    getAccountStub(c.env).getMailRetentionRpc(),
  );
  return c.json(settings);
});

mobileSettingsRoutes.put('/mail-retention', async (c) => {
  const body = await parseJson(c, MailRetentionSchema);
  const res = await doRpc('account.setMailRetention', () =>
    getAccountStub(c.env).setMailRetentionRpc({
      retentionDays: body.retentionDays,
      ip: requestIp(c),
    }),
  );
  if (!res.ok || !res.settings) {
    throw new DOError(
      res.status ?? 400,
      res.code ?? 'invalid_retention_days',
      res.error ?? 'Invalid mail retention settings',
    );
  }
  return c.json(res.settings);
});

mobileSettingsRoutes.post('/mail-retention/purge', async (c) => {
  const result = await runMailRetentionPurge(c.env, {
    actor: 'owner',
    ip: requestIp(c),
  });
  return c.json(result);
});

// ------------------------------------------------------------------ SimpleLogin compatibility (/api/alias/* & /api/v2/aliases)

export const simpleLoginRoutes = new Hono<AppEnv>();

simpleLoginRoutes.post('/alias/random/new', async (c) => {
  const key = await requireAliasGenKey(c, 'simplelogin');
  const hostname = c.req.query('hostname') ?? '';
  const body = await safeJsonObject(c);
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 120) : null;
  const siteHint =
    (typeof body.hostname === 'string' && body.hostname.trim()) ||
    hostname.trim() ||
    extractHostFromNote(note) ||
    'app.clavis.local';

  const identity = await createOrReuseCompatIdentity(c.env, {
    siteHint,
    labelHint: note,
    actor: `alias_key:${key.id}`,
    ip: requestIp(c),
  });
  return c.json(toSimpleLoginAlias(identity), 201);
});

simpleLoginRoutes.post('/alias/custom/new', async (c) => {
  const key = await requireAliasGenKey(c, 'simplelogin');
  const body = await safeJsonObject(c);
  const prefix = typeof body.alias_prefix === 'string' ? body.alias_prefix.trim() : '';
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 120) : null;
  const hostname = c.req.query('hostname') ?? (typeof body.hostname === 'string' ? body.hostname : '');
  const siteHint = hostname.trim() || extractHostFromNote(note) || (prefix ? `${prefix}.alias.local` : 'app.clavis.local');

  const identity = await createOrReuseCompatIdentity(c.env, {
    siteHint,
    labelHint: note || prefix || null,
    customPrefix: prefix || null,
    actor: `alias_key:${key.id}`,
    ip: requestIp(c),
  });
  return c.json(toSimpleLoginAlias(identity), 201);
});

simpleLoginRoutes.get('/v2/aliases', async (c) => {
  await requireAliasGenKey(c, 'simplelogin');
  const items = await doRpc('account.listIdentities', () =>
    getAccountStub(c.env).listIdentitiesRpc(),
  );
  return c.json({ aliases: items.map(toSimpleLoginAlias) });
});

// ------------------------------------------------------------------ Addy.io compatibility (/api/v1/aliases)

export const addyAliasRoutes = new Hono<AppEnv>();

addyAliasRoutes.get('/', async (c) => {
  await requireAliasGenKey(c, 'addy');
  const items = await doRpc('account.listIdentities', () =>
    getAccountStub(c.env).listIdentitiesRpc(),
  );
  return c.json({ data: items.map(toAddyAlias) });
});

addyAliasRoutes.post('/', async (c) => {
  const key = await requireAliasGenKey(c, 'addy');
  const body = await safeJsonObject(c);
  const description = typeof body.description === 'string' ? body.description.trim().slice(0, 120) : null;
  const localPart = typeof body.local_part === 'string' ? body.local_part.trim() : null;
  const siteHint =
    (typeof body.domain_hint === 'string' && body.domain_hint.trim()) ||
    extractHostFromNote(description) ||
    'app.clavis.local';

  const identity = await createOrReuseCompatIdentity(c.env, {
    siteHint,
    labelHint: description,
    customPrefix: localPart,
    actor: `alias_key:${key.id}`,
    ip: requestIp(c),
  });
  return c.json({ data: toAddyAlias(identity) }, 201);
});

// ------------------------------------------------------------------ helpers

async function requireAliasGenKey(
  c: Context<AppEnv>,
  protocol: 'simplelogin' | 'addy',
): Promise<{ id: string; label: string }> {
  const bearer = extractBearerToken(c.req.header('authorization'));
  const slHeader = c.req.header('authentication')?.trim() || null;
  const token = protocol === 'simplelogin' ? slHeader || bearer : bearer || slHeader;
  if (!token) {
    throw new ApiError(401, 'unauthorized', 'A scoped Clavis alias_gen API key is required');
  }
  const res = await doRpc('account.validateAliasKey', () =>
    getAccountStub(c.env).validateAliasKeyRpc(token),
  );
  if (!res.valid || !res.id || res.scope !== 'alias_gen') {
    throw new ApiError(401, 'unauthorized', 'Alias API key is invalid, revoked, or expired');
  }
  return { id: res.id, label: res.label ?? 'Alias client' };
}

async function createOrReuseCompatIdentity(
  env: Env,
  input: {
    siteHint: string;
    labelHint: string | null;
    customPrefix?: string | null;
    actor: string;
    ip: string;
  },
): Promise<IdentityDTO> {
  const state = await doRpc('account.getAccountState', () =>
    getAccountStub(env).getAccountStateRpc(),
  );
  const domain = resolveEffectiveMailDomain(env, state.domain);
  if (!domain) {
    throw new ApiError(400, 'domain_not_configured', 'Configure your Clavis email domain before creating aliases');
  }

  const parsed = parseSiteOrigin(input.siteHint);
  const site = parsed.ok
    ? parsed.value
    : {
        origin: `https://alias-${crypto.randomUUID().slice(0, 8)}.${domain}`,
        site: domain,
        registrableDomain: domain,
        label: input.labelHint || 'Mobile alias',
      };

  // If the caller supplied a real site origin and an active alias already exists
  // for that exact origin, reuse it to preserve 1-site-1-alias isolation.
  if (parsed.ok) {
    const existing = await doRpc('account.lookupIdentity', () =>
      getAccountStub(env).lookupIdentityRpc(site.origin, site.registrableDomain),
    );
    if (existing.ok && existing.match === 'exact' && existing.identity && existing.identity.status === 'active') {
      return existing.identity;
    }
  }

  const sanitizedPrefix = input.customPrefix
    ? input.customPrefix
        .toLowerCase()
        .replace(/[^a-z0-9._-]/g, '')
        .replace(/^\.+|\.+$/g, '')
        .slice(0, 24)
    : '';

  const baseSlug = sanitizedPrefix || site.site;
  let lastOrigin = site.origin;

  return provisionIdentity(env, {
    retryOnIdentityExists: true,
    audit: { actor: input.actor, ip: input.ip, detail: { via: 'alias_compat' } },
    buildAttempt: (attempt, lastConflict) => {
      if (lastConflict === 'identity_exists') {
        lastOrigin = `https://alias-${crypto.randomUUID().slice(0, 8)}.${site.registrableDomain}`;
      }
      const localPart =
        sanitizedPrefix && attempt === 0
          ? `${sanitizedPrefix}.${generateAliasLocalPart(site.site).split('.').pop()}`
          : generateAliasLocalPart(baseSlug);
      return {
        id: crypto.randomUUID(),
        label: (input.labelHint || site.label || 'Alias').slice(0, 60),
        site: site.site,
        origin: lastOrigin,
        registrableDomain: site.registrableDomain,
        alias: `${localPart}@${domain}`,
        aliasLocalPart: localPart,
      };
    },
  });
}

function toSimpleLoginAlias(identity: IdentityDTO): SimpleLoginAliasDTO {
  const createdMs = Date.parse(identity.createdAt) || Date.now();
  return {
    id: identity.id,
    email: identity.alias,
    enabled: identity.status === 'active',
    note: identity.label,
    creation_timestamp: Math.floor(createdMs / 1000),
    creation_date: identity.createdAt,
    nb_forward: identity.messageCount,
    nb_block: 0,
    nb_reply: 0,
    pinned: false,
    support_pgp: false,
  };
}

function toAddyAlias(identity: IdentityDTO): AddyAliasDTO {
  const [localPart = '', domain = ''] = identity.alias.split('@');
  return {
    id: identity.id,
    email: identity.alias,
    domain,
    local_part: localPart,
    description: identity.label,
    active: identity.status === 'active',
    emails_forwarded: identity.messageCount,
    emails_blocked: 0,
    emails_replied: 0,
    emails_sent: 0,
    created_at: identity.createdAt,
    updated_at: identity.updatedAt,
  };
}

function extractHostFromNote(note: string | null): string | null {
  if (!note) return null;
  const match = /\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i.exec(note);
  return match ? match[1] : null;
}
