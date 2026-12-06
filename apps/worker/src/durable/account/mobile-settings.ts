import {
  base64UrlToBytes,
  parseCustomDomain,
  type AliasKeyCreatedDTO,
  type AliasKeyDTO,
  type MailRetentionSettingsDTO,
  type OtpForwardingSettingsDTO,
  type PushSubscriptionSummaryDTO,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { futureIso, normalizeEmail, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { validatePushEndpoint } from '../../lib/webpush';
import { recordAudit } from './audit-ledger';
import {
  getMeta,
  sanitizeLabel,
  setMeta,
  type AccountStore,
  type AliasKeyRow,
  type PushSubRow,
} from './types';

// ---------------------------------------------------------------- alias keys (alias_gen scope)

export function listAliasKeys(store: AccountStore): AliasKeyDTO[] {
  return store.db
    .all<AliasKeyRow>('SELECT * FROM alias_keys WHERE revoked_at IS NULL ORDER BY created_at DESC')
    .map((row) => ({
      id: row.id,
      label: row.label,
      scope: 'alias_gen',
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
    }));
}

export async function createAliasKeyResult(
  store: AccountStore,
  rawBody?: { label?: unknown; expiresInDays?: unknown } | null,
): Promise<AliasKeyCreatedDTO> {
  const body = rawBody && typeof rawBody === 'object' ? rawBody : {};
  const label = sanitizeLabel(body.label) ?? 'Bitwarden Mobile Alias Generator';
  const id = crypto.randomUUID();
  const token = `clv_ag_${randomToken(28)}`;
  const tokenHash = await sha256Hex(`alias_gen:${token}`);
  const now = nowIso();
  let expiresAt: string | null = null;
  if (
    typeof body.expiresInDays === 'number' &&
    Number.isFinite(body.expiresInDays) &&
    body.expiresInDays > 0
  ) {
    const clampedDays = Math.min(3650, Math.max(1, Math.trunc(body.expiresInDays)));
    expiresAt = futureIso(clampedDays * 24 * 60 * 60);
  }
  store.db.exec(
    `INSERT INTO alias_keys (id, token_hash, label, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?)`,
    id,
    tokenHash,
    label,
    now,
    expiresAt,
  );
  await recordAudit(store, 'auth.alias_key_created', 'owner', { id, label, scope: 'alias_gen' }, null);
  return {
    id,
    label,
    scope: 'alias_gen',
    token,
    createdAt: now,
    lastUsedAt: null,
    expiresAt,
  };
}

export async function createAliasKey(
  store: AccountStore,
  body: { label?: string; expiresInDays?: number | null },
): Promise<Response> {
  return internalJson(await createAliasKeyResult(store, body), 201);
}

export async function validateAliasKeyResult(
  store: AccountStore,
  rawToken: unknown,
): Promise<{ valid: boolean; id?: string; label?: string; scope?: 'alias_gen' }> {
  const token = typeof rawToken === 'string' ? rawToken.trim() : '';
  if (!token || !token.startsWith('clv_ag_') || token.length > 256) {
    return { valid: false };
  }
  const tokenHash = await sha256Hex(`alias_gen:${token}`);
  const row = store.db.all<AliasKeyRow>(
    'SELECT * FROM alias_keys WHERE token_hash = ? AND revoked_at IS NULL',
    tokenHash,
  )[0];
  if (!row) return { valid: false };
  if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) {
    return { valid: false };
  }
  store.db.exec('UPDATE alias_keys SET last_used_at = ? WHERE id = ?', nowIso(), row.id);
  return { valid: true, id: row.id, label: row.label, scope: 'alias_gen' };
}

export async function validateAliasKey(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  return internalJson(await validateAliasKeyResult(store, body?.token));
}

export async function revokeAliasKeyResult(
  store: AccountStore,
  rawId: unknown,
): Promise<{ ok: boolean; status?: 400; code?: string; error?: string }> {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false, status: 400, code: 'invalid_request', error: 'Alias key id is required' };
  store.db.exec('UPDATE alias_keys SET revoked_at = ? WHERE id = ?', nowIso(), id);
  await recordAudit(store, 'auth.alias_key_revoked', 'owner', { id }, null);
  return { ok: true };
}

export async function revokeAliasKey(store: AccountStore, body: { id?: string }): Promise<Response> {
  const res = await revokeAliasKeyResult(store, body?.id);
  if (!res.ok) return internalError(res.status ?? 400, res.code ?? 'invalid_request', res.error ?? 'Alias key id is required');
  return internalJson({ ok: true });
}

// ---------------------------------------------------------------- OTP forwarding & Web Push

export function getOtpForwarding(store: AccountStore): OtpForwardingSettingsDTO {
  return {
    enabled: getMeta(store, 'otp_forward_enabled') === '1',
    destination: getMeta(store, 'otp_forward_destination'),
  };
}

export async function setOtpForwardingResult(
  store: AccountStore,
  rawBody: unknown,
): Promise<{
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  settings?: OtpForwardingSettingsDTO;
}> {
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    enabled?: unknown;
    destination?: unknown;
  };
  const enabled = Boolean(body.enabled);
  const rawDest = typeof body.destination === 'string' ? body.destination.trim() : '';
  const destination = rawDest ? normalizeEmail(rawDest) : null;
  if (enabled && !destination) {
    return {
      ok: false,
      status: 400,
      code: 'invalid_destination',
      error: 'Enter a valid destination email address before enabling OTP forwarding',
    };
  }
  if (rawDest && !destination) {
    return { ok: false, status: 400, code: 'invalid_destination', error: 'Enter a valid email address' };
  }
  setMeta(store, 'otp_forward_enabled', enabled ? '1' : '0');
  if (destination) {
    setMeta(store, 'otp_forward_destination', destination);
  } else {
    store.db.exec("DELETE FROM meta WHERE key = 'otp_forward_destination'");
  }
  await recordAudit(
    store,
    'settings.otp_forwarding_updated',
    'owner',
    { enabled, hasDestination: Boolean(destination) },
    null,
  );
  return { ok: true, settings: getOtpForwarding(store) };
}

export async function setOtpForwarding(
  store: AccountStore,
  body: { enabled?: boolean; destination?: string | null },
): Promise<Response> {
  const res = await setOtpForwardingResult(store, body);
  if (!res.ok || !res.settings) {
    return internalError(res.status ?? 400, res.code ?? 'invalid_destination', res.error ?? 'Invalid OTP forwarding settings');
  }
  return internalJson(res.settings);
}

export function listPushSubscriptions(store: AccountStore): PushSubscriptionSummaryDTO[] {
  return store.db
    .all<PushSubRow>('SELECT * FROM push_subscriptions ORDER BY created_at DESC LIMIT 32')
    .map((row) => {
      const accepted = Boolean(row.last_success_at && !row.last_error);
      return {
        id: row.id,
        endpointHost: row.endpoint_host,
        userAgent: row.user_agent,
        createdAt: row.created_at,
        lastPushAttemptAt: row.last_attempt_at ?? null,
        lastPushSuccessAt: row.last_success_at ?? null,
        lastPushError: row.last_error ?? null,
        pushServiceAccepted: accepted,
        deliveryVerified: accepted,
      };
    });
}

export function listPushSubscriptionsInternal(store: AccountStore): Array<{
  id: string;
  endpoint: string;
  endpointHost: string;
  p256dh: string;
  auth: string;
}> {
  return store.db
    .all<PushSubRow>('SELECT * FROM push_subscriptions ORDER BY created_at DESC LIMIT 32')
    .map((row) => ({
      id: row.id,
      endpoint: row.endpoint,
      endpointHost: row.endpoint_host,
      p256dh: row.p256dh,
      auth: row.auth,
    }));
}

export function savePushSubscriptionResult(
  store: AccountStore,
  rawBody: unknown,
): {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  subscription?: PushSubscriptionSummaryDTO;
} {
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    endpoint?: unknown;
    p256dh?: unknown;
    auth?: unknown;
    userAgent?: unknown;
  };
  const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
  const p256dh = typeof body.p256dh === 'string' ? body.p256dh.trim() : '';
  const auth = typeof body.auth === 'string' ? body.auth.trim() : '';
  if (!endpoint || !p256dh || !auth || endpoint.length > 2048) {
    return {
      ok: false,
      status: 400,
      code: 'invalid_subscription',
      error: 'Push subscription fields are incomplete',
    };
  }
  const endpointCheck = validatePushEndpoint(endpoint);
  if (!endpointCheck.ok) {
    return { ok: false, status: 400, code: 'invalid_subscription', error: endpointCheck.error };
  }
  const endpointHost = endpointCheck.host;
  const canonicalEndpoint = endpointCheck.url.toString();
  try {
    const p256Bytes = base64UrlToBytes(p256dh);
    const authBytes = base64UrlToBytes(auth);
    if (p256Bytes.length !== 65 || p256Bytes[0] !== 0x04) {
      return {
        ok: false,
        status: 400,
        code: 'invalid_subscription',
        error: 'Push p256dh key must be an uncompressed 65-byte P-256 public key',
      };
    }
    if (authBytes.length !== 16) {
      return {
        ok: false,
        status: 400,
        code: 'invalid_subscription',
        error: 'Push auth secret must be 16 bytes',
      };
    }
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'invalid_subscription',
      error: 'Push subscription keys are not valid base64url',
    };
  }

  const existing = store.db.all<PushSubRow>(
    'SELECT * FROM push_subscriptions WHERE endpoint = ?',
    canonicalEndpoint,
  )[0];
  const now = nowIso();
  const id = existing?.id ?? crypto.randomUUID();
  const userAgent = typeof body.userAgent === 'string' ? body.userAgent.slice(0, 200) : null;
  store.db.exec(
    `INSERT INTO push_subscriptions (id, endpoint, endpoint_host, p256dh, auth, user_agent, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth, user_agent = excluded.user_agent`,
    id,
    canonicalEndpoint,
    endpointHost,
    p256dh,
    auth,
    userAgent,
    now,
  );
  const accepted = Boolean(existing?.last_success_at && !existing?.last_error);
  return {
    ok: true,
    subscription: {
      id,
      endpointHost,
      userAgent,
      createdAt: existing?.created_at ?? now,
      lastPushAttemptAt: existing?.last_attempt_at ?? null,
      lastPushSuccessAt: existing?.last_success_at ?? null,
      lastPushError: existing?.last_error ?? null,
      pushServiceAccepted: accepted,
      deliveryVerified: accepted,
    },
  };
}

export function savePushSubscription(
  store: AccountStore,
  body: { endpoint?: string; p256dh?: string; auth?: string; userAgent?: string | null },
): Response {
  const res = savePushSubscriptionResult(store, body);
  if (!res.ok || !res.subscription) {
    return internalError(
      res.status ?? 400,
      res.code ?? 'invalid_subscription',
      res.error ?? 'Invalid push subscription',
    );
  }
  return internalJson(res.subscription, 201);
}

export function recordPushDeliveryResult(
  store: AccountStore,
  rawId: unknown,
  rawBody: unknown,
): { ok: boolean } {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false };
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    ok?: unknown;
    error?: unknown;
    at?: unknown;
  };
  const at = typeof body.at === 'string' ? body.at : nowIso();
  if (body.ok) {
    store.db.exec(
      'UPDATE push_subscriptions SET last_attempt_at = ?, last_success_at = ?, last_error = NULL WHERE id = ?',
      at,
      at,
      id,
    );
  } else {
    store.db.exec(
      'UPDATE push_subscriptions SET last_attempt_at = ?, last_error = ? WHERE id = ?',
      at,
      typeof body.error === 'string' ? body.error.slice(0, 240) : 'Push delivery failed',
      id,
    );
  }
  return { ok: true };
}

export function recordPushDelivery(
  store: AccountStore,
  id: string,
  body: { ok?: boolean; error?: string | null; at?: string },
): Response {
  return internalJson(recordPushDeliveryResult(store, id, body));
}

export function deletePushSubscriptionResult(store: AccountStore, rawId: unknown): { ok: boolean } {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false };
  store.db.exec('DELETE FROM push_subscriptions WHERE id = ?', id);
  return { ok: true };
}

export function deletePushSubscription(store: AccountStore, id: string): Response {
  return internalJson(deletePushSubscriptionResult(store, id));
}

// ---------------------------------------------------------------- Custom App Domain

export function getCustomDomainState(store: AccountStore): {
  customDomain: string | null;
  customDomainClearedEnv: string | null;
  mailDomain: string | null;
  mailDomainMxOk: boolean;
} {
  return {
    customDomain: getMeta(store, 'custom_domain'),
    customDomainClearedEnv: getMeta(store, 'custom_domain_cleared_env'),
    mailDomain: getMeta(store, 'domain'),
    mailDomainMxOk: getMeta(store, 'domain_mx_ok') === '1',
  };
}

export async function setCustomDomainStateResult(
  store: AccountStore,
  rawBody: unknown,
): Promise<{
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  state?: ReturnType<typeof getCustomDomainState>;
}> {
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    customDomain?: unknown;
    envDomain?: unknown;
    ip?: unknown;
  };
  const raw = typeof body.customDomain === 'string' ? body.customDomain.trim() : '';
  const ip = typeof body.ip === 'string' ? body.ip : null;

  if (!raw) {
    const previous = getMeta(store, 'custom_domain');
    store.db.exec("DELETE FROM meta WHERE key = 'custom_domain'");
    const envDomain =
      typeof body.envDomain === 'string' && body.envDomain.trim()
        ? body.envDomain.trim().toLowerCase()
        : null;
    if (envDomain) {
      setMeta(store, 'custom_domain_cleared_env', envDomain);
    } else {
      store.db.exec("DELETE FROM meta WHERE key = 'custom_domain_cleared_env'");
    }
    await recordAudit(
      store,
      'settings.custom_domain_cleared',
      'owner',
      { previous: previous ?? envDomain ?? null },
      ip,
    );
    return { ok: true, state: getCustomDomainState(store) };
  }

  const parsed = parseCustomDomain(raw);
  if (!parsed.ok) {
    return { ok: false, status: 400, code: 'invalid_custom_domain', error: parsed.error };
  }

  setMeta(store, 'custom_domain', parsed.value.hostname);
  store.db.exec("DELETE FROM meta WHERE key = 'custom_domain_cleared_env'");
  await recordAudit(
    store,
    'settings.custom_domain_updated',
    'owner',
    { customDomain: parsed.value.hostname },
    ip,
  );
  return { ok: true, state: getCustomDomainState(store) };
}

export async function setCustomDomainState(
  store: AccountStore,
  body: { customDomain?: string | null; envDomain?: string | null; ip?: string | null },
): Promise<Response> {
  const result = await setCustomDomainStateResult(store, body);
  if (!result.ok || !result.state) {
    return internalError(
      result.status ?? 400,
      result.code ?? 'invalid_custom_domain',
      result.error ?? 'Invalid custom domain',
    );
  }
  return internalJson(result.state);
}

// ---------------------------------------------------------------- Mail Retention Policy

export function getMailRetention(store: AccountStore): MailRetentionSettingsDTO {
  const rawDays = Number(getMeta(store, 'mail_retention_days') ?? '0');
  const retentionDays =
    Number.isInteger(rawDays) && rawDays >= 0 && rawDays <= 3650 ? rawDays : 0;
  const rawDeleted = Number(getMeta(store, 'mail_retention_last_deleted') ?? '0');
  return {
    retentionDays,
    lastPurgeAt: getMeta(store, 'mail_retention_last_purge_at'),
    lastPurgeDeletedCount:
      Number.isInteger(rawDeleted) && rawDeleted >= 0 ? rawDeleted : 0,
  };
}

export async function setMailRetentionResult(
  store: AccountStore,
  rawBody: unknown,
): Promise<{
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  settings?: MailRetentionSettingsDTO;
}> {
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    retentionDays?: unknown;
    ip?: unknown;
  };
  const days = body.retentionDays;
  if (typeof days !== 'number' || !Number.isInteger(days) || days < 0 || days > 3650) {
    return {
      ok: false,
      status: 400,
      code: 'invalid_retention_days',
      error: 'Retention days must be an integer between 0 (keep forever) and 3650',
    };
  }
  setMeta(store, 'mail_retention_days', String(days));
  await recordAudit(
    store,
    'settings.mail_retention_updated',
    'owner',
    { retentionDays: days },
    typeof body.ip === 'string' ? body.ip : null,
  );
  return { ok: true, settings: getMailRetention(store) };
}

export async function setMailRetention(
  store: AccountStore,
  body: { retentionDays?: number; ip?: string | null },
): Promise<Response> {
  const res = await setMailRetentionResult(store, body);
  if (!res.ok || !res.settings) {
    return internalError(
      res.status ?? 400,
      res.code ?? 'invalid_retention_days',
      res.error ?? 'Invalid mail retention settings',
    );
  }
  return internalJson(res.settings);
}

export function recordMailRetentionPurge(
  store: AccountStore,
  body: { deletedCount?: number; at?: string },
): Response {
  const count =
    typeof body.deletedCount === 'number' && Number.isInteger(body.deletedCount) && body.deletedCount >= 0
      ? body.deletedCount
      : 0;
  const at = typeof body.at === 'string' ? body.at : nowIso();
  setMeta(store, 'mail_retention_last_purge_at', at);
  setMeta(store, 'mail_retention_last_deleted', String(count));
  return internalJson(getMailRetention(store));
}
