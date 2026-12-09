import type { AliasStatus, IdentityDTO } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { nowIso } from '../../lib/ids';
import { canTransition } from '../../lib/domain';
import { recordAudit } from './audit-ledger';
import {
  isStatus,
  sanitizeLabel,
  toIdentity,
  type AccountStore,
  type IdentityRow,
} from './types';

export function listIdentities(store: AccountStore): IdentityDTO[] {
  return store.db.all<IdentityRow>('SELECT * FROM identities ORDER BY created_at DESC').map(toIdentity);
}

export function findIdentity(store: AccountStore, id: unknown): IdentityDTO | null {
  if (typeof id !== 'string' || !id.trim()) return null;
  const row = store.db.all<IdentityRow>('SELECT * FROM identities WHERE id = ?', id)[0];
  return row ? toIdentity(row) : null;
}

export function getIdentity(store: AccountStore, id: string): Response {
  const identity = findIdentity(store, id);
  if (!identity) return internalError(404, 'identity_not_found', 'Identity not found');
  return internalJson(identity);
}

interface IdentityAuditInput {
  actor?: string;
  ip?: string | null;
  detail?: Record<string, unknown>;
}

export async function createIdentity(
  store: AccountStore,
  body: {
    id?: string;
    label?: string;
    site?: string;
    origin?: string;
    registrableDomain?: string;
    alias?: string;
    aliasLocalPart?: string;
    actor?: string;
    ip?: string | null;
    audit?: IdentityAuditInput;
  },
): Promise<Response> {
  const id = body.id;
  const label = sanitizeLabel(body.label);
  const site = body.site;
  const origin = body.origin;
  const registrableDomain = body.registrableDomain;
  const alias = body.alias;
  const aliasLocalPart = body.aliasLocalPart;
  if (!id || !label || !site || !origin || !registrableDomain || !alias || !aliasLocalPart) {
    return internalError(400, 'invalid_identity', 'Identity data is incomplete');
  }
  if (store.db.all<{ id: string }>('SELECT id FROM identities WHERE origin = ?', origin)[0]) {
    return internalError(409, 'identity_exists', 'An alias already exists for this origin');
  }
  const now = nowIso();
  try {
    store.db.exec(
      `INSERT INTO identities
        (id, label, site, origin, registrable_domain, alias, alias_local_part, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
      id,
      label,
      site,
      origin,
      registrableDomain,
      alias,
      aliasLocalPart,
      now,
      now,
    );
  } catch {
    return internalError(409, 'alias_taken', 'That alias is already registered');
  }
  const actor = body.audit?.actor?.trim() || body.actor?.trim() || 'owner';
  const ip = body.audit?.ip !== undefined ? body.audit.ip : (body.ip ?? null);
  await recordAudit(
    store,
    'identity.created',
    actor,
    { identityId: id, site, origin, alias, ...(body.audit?.detail ?? {}) },
    ip,
  );
  const row = store.db.all<IdentityRow>('SELECT * FROM identities WHERE id = ?', id)[0];
  return internalJson(toIdentity(row), 201);
}

export async function updateIdentityResult(
  store: AccountStore,
  rawId: unknown,
  rawBody: unknown,
): Promise<{ ok: boolean; status?: 400 | 404 | 409; code?: string; error?: string; identity?: IdentityDTO }> {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false, status: 404, code: 'identity_not_found', error: 'Identity not found' };
  const row = store.db.all<IdentityRow>('SELECT * FROM identities WHERE id = ?', id)[0];
  if (!row) return { ok: false, status: 404, code: 'identity_not_found', error: 'Identity not found' };
  const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
    status?: AliasStatus;
    label?: string;
    actor?: string;
    ip?: string | null;
    audit?: IdentityAuditInput;
  };
  const nextStatus = body.status ?? row.status;
  if (!isStatus(nextStatus)) {
    return { ok: false, status: 400, code: 'invalid_status', error: 'Unknown alias status' };
  }
  if (!canTransition(row.status, nextStatus)) {
    return {
      ok: false,
      status: 409,
      code: 'invalid_transition',
      error: `Cannot change a ${row.status} alias to ${nextStatus}`,
    };
  }
  const label = body.label === undefined ? row.label : sanitizeLabel(body.label);
  if (!label) return { ok: false, status: 400, code: 'invalid_label', error: 'Label is required' };
  store.db.exec(
    'UPDATE identities SET status = ?, label = ?, updated_at = ? WHERE id = ?',
    nextStatus,
    label,
    nowIso(),
    id,
  );
  const actor = body.audit?.actor?.trim() || body.actor?.trim() || 'owner';
  const ip = body.audit?.ip !== undefined ? body.audit.ip : (body.ip ?? null);
  await recordAudit(
    store,
    'identity.updated',
    actor,
    { identityId: id, status: nextStatus, ...(body.audit?.detail ?? {}) },
    ip,
  );
  const updated = store.db.all<IdentityRow>('SELECT * FROM identities WHERE id = ?', id)[0];
  return { ok: true, identity: toIdentity(updated) };
}

export async function updateIdentity(
  store: AccountStore,
  id: string,
  body: {
    status?: AliasStatus;
    label?: string;
    actor?: string;
    ip?: string | null;
    audit?: IdentityAuditInput;
  },
): Promise<Response> {
  const result = await updateIdentityResult(store, id, body);
  if (!result.ok || !result.identity) {
    return internalError(
      result.status ?? 400,
      result.code ?? 'invalid_request',
      result.error ?? 'Failed to update identity',
    );
  }
  return internalJson(result.identity);
}

export function deleteIdentity(store: AccountStore, id: string): Response {
  store.db.exec('DELETE FROM identities WHERE id = ?', id);
  return internalJson({ ok: true });
}

export function resolveAliasResult(
  store: AccountStore,
  rawLocalPart: unknown,
  rawDomain: unknown,
): { identity: IdentityDTO | null } {
  const localPart = typeof rawLocalPart === 'string' ? rawLocalPart.trim().toLowerCase() : '';
  const domain = typeof rawDomain === 'string' ? rawDomain.trim().toLowerCase() : '';
  if (!localPart || !domain) return { identity: null };
  const row = store.db.all<IdentityRow>(
    'SELECT * FROM identities WHERE alias_local_part = ? AND alias = ?',
    localPart,
    `${localPart}@${domain}`,
  )[0];
  return { identity: row ? toIdentity(row) : null };
}

export function resolveAlias(
  store: AccountStore,
  body: { localPart?: string; domain?: string },
): Response {
  return internalJson(resolveAliasResult(store, body?.localPart, body?.domain));
}

export function lookupIdentityResult(
  store: AccountStore,
  rawOrigin: unknown,
  rawRegistrableDomain: unknown,
): { ok: boolean; match?: 'exact' | 'registrable' | 'none'; identity?: IdentityDTO | null; error?: string } {
  const origin = typeof rawOrigin === 'string' ? rawOrigin.trim() : '';
  const registrableDomain = typeof rawRegistrableDomain === 'string' ? rawRegistrableDomain.trim() : '';
  if (!origin || !registrableDomain) {
    return { ok: false, error: 'origin and registrableDomain are required' };
  }
  const exact = store.db.all<IdentityRow>('SELECT * FROM identities WHERE origin = ? LIMIT 1', origin)[0];
  if (exact) return { ok: true, match: 'exact', identity: toIdentity(exact) };
  const sibling = store.db.all<IdentityRow>(
    `SELECT * FROM identities
     WHERE registrable_domain = ? AND status != 'revoked'
     ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, updated_at DESC
     LIMIT 1`,
    registrableDomain,
  )[0];
  if (sibling) return { ok: true, match: 'registrable', identity: toIdentity(sibling) };
  return { ok: true, match: 'none', identity: null };
}

export function lookupIdentity(store: AccountStore, url: URL): Response {
  const result = lookupIdentityResult(
    store,
    url.searchParams.get('origin'),
    url.searchParams.get('registrableDomain'),
  );
  if (!result.ok) {
    return internalError(400, 'invalid_request', result.error ?? 'origin and registrableDomain are required');
  }
  return internalJson({ match: result.match, identity: result.identity ?? null });
}

export function recordMailStatsResult(
  store: AccountStore,
  rawId: unknown,
  rawReceivedAt?: unknown,
): { ok: boolean } {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false };
  const receivedAt =
    typeof rawReceivedAt === 'string' && rawReceivedAt.trim() ? rawReceivedAt : nowIso();
  store.db.exec(
    `UPDATE identities
     SET message_count = message_count + 1,
         last_received_at = CASE
           WHEN last_received_at IS NULL OR last_received_at < ? THEN ?
           ELSE last_received_at
         END
     WHERE id = ?`,
    receivedAt,
    receivedAt,
    id,
  );
  return { ok: true };
}

export function recordMailStats(
  store: AccountStore,
  id: string,
  body: { receivedAt?: string },
): Response {
  return internalJson(recordMailStatsResult(store, id, body?.receivedAt));
}

function applyMailStatsUpdate(
  store: AccountStore,
  id: string,
  messageCount: number,
  lastReceivedAt: string | null,
): void {
  store.db.exec(
    'UPDATE identities SET message_count = ?, last_received_at = ? WHERE id = ?',
    messageCount,
    lastReceivedAt,
    id,
  );
}

export function syncMailStats(
  store: AccountStore,
  id: string,
  body: { messageCount?: number; lastReceivedAt?: string | null },
): Response {
  const count =
    Number.isInteger(body.messageCount) && (body.messageCount ?? -1) >= 0
      ? (body.messageCount as number)
      : 0;
  const lastReceivedAt = typeof body.lastReceivedAt === 'string' ? body.lastReceivedAt : null;
  applyMailStatsUpdate(store, id, count, lastReceivedAt);
  return internalJson({ ok: true });
}

export const MAIL_STATS_SYNC_BATCH_LIMIT = 500;

export interface MailStatsSyncEntry {
  id: string;
  messageCount: number;
  lastReceivedAt: string | null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function syncMailStatsBatch(store: AccountStore, body: unknown): Response {
  if (!isPlainObject(body) || !Array.isArray(body.entries)) {
    return internalError(400, 'invalid_request', 'entries must be an array');
  }
  if (body.entries.length > MAIL_STATS_SYNC_BATCH_LIMIT) {
    return internalError(
      400,
      'invalid_request',
      `entries exceeds max batch size of ${MAIL_STATS_SYNC_BATCH_LIMIT}`,
    );
  }

  const normalized: MailStatsSyncEntry[] = [];
  for (const raw of body.entries) {
    if (!isPlainObject(raw)) {
      return internalError(400, 'invalid_request', 'each entry must be an object');
    }
    const id = typeof raw.id === 'string' ? raw.id.trim() : '';
    if (!id) {
      return internalError(400, 'invalid_request', 'entry.id must be a non-empty string');
    }
    if (
      typeof raw.messageCount !== 'number' ||
      !Number.isInteger(raw.messageCount) ||
      raw.messageCount < 0
    ) {
      return internalError(
        400,
        'invalid_request',
        'entry.messageCount must be a non-negative integer',
      );
    }
    if (
      raw.lastReceivedAt !== undefined &&
      raw.lastReceivedAt !== null &&
      typeof raw.lastReceivedAt !== 'string'
    ) {
      return internalError(
        400,
        'invalid_request',
        'entry.lastReceivedAt must be a string or null',
      );
    }
    normalized.push({
      id,
      messageCount: raw.messageCount,
      lastReceivedAt: typeof raw.lastReceivedAt === 'string' ? raw.lastReceivedAt : null,
    });
  }

  if (normalized.length === 0) {
    return internalJson({ ok: true, updated: 0 });
  }

  store.storage.transactionSync(() => {
    for (const entry of normalized) {
      applyMailStatsUpdate(store, entry.id, entry.messageCount, entry.lastReceivedAt);
    }
  });

  return internalJson({ ok: true, updated: normalized.length });
}

export function recordVaultCountResult(
  store: AccountStore,
  rawId: unknown,
  rawCount: unknown,
): { ok: boolean } {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false };
  const count = typeof rawCount === 'number' && Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : 0;
  store.db.exec('UPDATE identities SET vault_item_count = ? WHERE id = ?', count, id);
  return { ok: true };
}

export function recordVaultCount(
  store: AccountStore,
  id: string,
  body: { count?: number },
): Response {
  return internalJson(recordVaultCountResult(store, id, body?.count));
}
