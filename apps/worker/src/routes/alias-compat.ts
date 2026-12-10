import { Hono } from 'hono';
import { z } from 'zod';
import type { AppEnv } from '../env';
import { requestIp } from '../lib/account';
import {
  accountRpc,
  assertDoOk,
  createOrReuseCompatIdentity,
  extractHostFromNote,
  requireAliasGenKey,
  requireParamId,
  toAddyAlias,
  toSimpleLoginAlias,
  trimmedText,
  unwrapDoValue,
} from '../lib/alias-compat';
import { safeJsonObject } from '../lib/http';
import { runMailRetentionPurge } from '../lib/mail-ops';
import { parseJson } from '../lib/validate';
import { deliverWebPushToOwner, resolveVapidPublicKey } from '../lib/webpush';
import { requireAuth, requireWeb } from '../middleware';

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

export const aliasKeyRoutes = new Hono<AppEnv>();
aliasKeyRoutes.use('*', requireAuth, requireWeb);

aliasKeyRoutes.get('/', async (c) => {
  const items = await accountRpc(c.env, 'listAliasKeys', (s) => s.listAliasKeysRpc());
  return c.json({ items });
});

aliasKeyRoutes.post('/', async (c) => {
  const body = await parseJson(c, CreateAliasKeySchema);
  const created = await accountRpc(c.env, 'createAliasKey', (s) => s.createAliasKeyRpc(body));
  return c.json(created, 201);
});

aliasKeyRoutes.delete('/:id', async (c) => {
  const id = requireParamId(c.req.param('id'), 'invalid_key', 'Alias key id is invalid');
  const res = await accountRpc(c.env, 'revokeAliasKey', (s) => s.revokeAliasKeyRpc(id));
  assertDoOk(res, 'invalid_request', 'Alias key id is required');
  return c.json({ ok: true });
});

export const mobileSettingsRoutes = new Hono<AppEnv>();
mobileSettingsRoutes.use('*', requireAuth, requireWeb);

mobileSettingsRoutes.get('/otp-forwarding', async (c) => {
  const settings = await accountRpc(c.env, 'getOtpForwarding', (s) => s.getOtpForwardingRpc());
  return c.json(settings);
});

mobileSettingsRoutes.put('/otp-forwarding', async (c) => {
  const body = await parseJson(c, OtpForwardingSchema);
  const res = await accountRpc(c.env, 'setOtpForwarding', (s) => s.setOtpForwardingRpc(body));
  return c.json(
    unwrapDoValue(res, res.settings, 'invalid_destination', 'Invalid OTP forwarding settings'),
  );
});

mobileSettingsRoutes.get('/push/subscriptions', async (c) => {
  const [items, vapidPublicKey] = await Promise.all([
    accountRpc(c.env, 'listPushSubscriptions', (s) => s.listPushSubscriptionsRpc()),
    resolveVapidPublicKey(c.env, new URL(c.req.url).origin),
  ]);
  return c.json({ items, vapidPublicKey, webPushConfigured: Boolean(vapidPublicKey) });
});

mobileSettingsRoutes.post('/push/subscriptions', async (c) => {
  const body = await parseJson(c, PushSubscriptionSchema);
  const res = await accountRpc(c.env, 'savePushSubscription', (s) =>
    s.savePushSubscriptionRpc({
      endpoint: body.endpoint,
      p256dh: body.keys.p256dh,
      auth: body.keys.auth,
      userAgent: c.req.header('user-agent') ?? null,
    }),
  );
  return c.json(
    unwrapDoValue(res, res.subscription, 'invalid_subscription', 'Invalid push subscription'),
    201,
  );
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
  const id = requireParamId(
    c.req.param('id'),
    'invalid_subscription',
    'Push subscription id is invalid',
  );
  await accountRpc(c.env, 'deletePushSubscription', (s) => s.deletePushSubscriptionRpc(id));
  return c.json({ ok: true });
});

mobileSettingsRoutes.get('/mail-retention', async (c) => {
  const settings = await accountRpc(c.env, 'getMailRetention', (s) => s.getMailRetentionRpc());
  return c.json(settings);
});

mobileSettingsRoutes.put('/mail-retention', async (c) => {
  const body = await parseJson(c, MailRetentionSchema);
  const res = await accountRpc(c.env, 'setMailRetention', (s) =>
    s.setMailRetentionRpc({ retentionDays: body.retentionDays, ip: requestIp(c) }),
  );
  return c.json(
    unwrapDoValue(res, res.settings, 'invalid_retention_days', 'Invalid mail retention settings'),
  );
});

mobileSettingsRoutes.post('/mail-retention/purge', async (c) => {
  const result = await runMailRetentionPurge(c.env, { actor: 'owner', ip: requestIp(c) });
  return c.json(result);
});

export const simpleLoginRoutes = new Hono<AppEnv>();

simpleLoginRoutes.post('/alias/random/new', async (c) => {
  const key = await requireAliasGenKey(c, 'simplelogin');
  const body = await safeJsonObject(c);
  const note = trimmedText(body.note, 120);
  const siteHint =
    trimmedText(body.hostname) ||
    trimmedText(c.req.query('hostname')) ||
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
  const prefix = trimmedText(body.alias_prefix) ?? '';
  const note = trimmedText(body.note, 120);
  const hostname = trimmedText(c.req.query('hostname')) ?? trimmedText(body.hostname) ?? '';
  const siteHint =
    hostname || extractHostFromNote(note) || (prefix ? `${prefix}.alias.local` : 'app.clavis.local');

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
  const items = await accountRpc(c.env, 'listIdentities', (s) => s.listIdentitiesRpc());
  return c.json({ aliases: items.map(toSimpleLoginAlias) });
});

export const addyAliasRoutes = new Hono<AppEnv>();

addyAliasRoutes.get('/', async (c) => {
  await requireAliasGenKey(c, 'addy');
  const items = await accountRpc(c.env, 'listIdentities', (s) => s.listIdentitiesRpc());
  return c.json({ data: items.map(toAddyAlias) });
});

addyAliasRoutes.post('/', async (c) => {
  const key = await requireAliasGenKey(c, 'addy');
  const body = await safeJsonObject(c);
  const description = trimmedText(body.description, 120);
  const localPart = trimmedText(body.local_part);
  const siteHint =
    trimmedText(body.domain_hint) || extractHostFromNote(description) || 'app.clavis.local';

  const identity = await createOrReuseCompatIdentity(c.env, {
    siteHint,
    labelHint: description,
    customPrefix: localPart,
    actor: `alias_key:${key.id}`,
    ip: requestIp(c),
  });
  return c.json({ data: toAddyAlias(identity) }, 201);
});
