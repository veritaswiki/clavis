import {
  EXTENSION_TOKEN_TTL_SECONDS,
  PAIRING_TTL_SECONDS,
  REALTIME_TICKET_TTL_SECONDS,
  type AuditEntryDTO,
  type PairedDeviceDTO,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { safeJsonParse } from '../../lib/http';
import {
  futureIso,
  generatePairingCode,
  normalizePairingCode,
  nowIso,
  randomToken,
  sha256Hex,
} from '../../lib/ids';
import { recordAudit } from './audit-ledger';
import {
  getOwner,
  sanitizeLabel,
  SESSION_LIMIT,
  type AccountStore,
  type AuditRow,
  type ExtensionTokenRow,
  type PairingRow,
} from './types';

export const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const MAX_EXTENSION_TOKENS = 100;

export function isExpiredIso(iso: string | null | undefined, nowMs: number): boolean {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  return !Number.isFinite(ms) || ms <= nowMs;
}

function clampAuditLimit(rawLimit: number | string | null | undefined): number {
  if (rawLimit === null || rawLimit === undefined || rawLimit === '') return 50;
  const parsed = typeof rawLimit === 'number' ? rawLimit : Number(rawLimit);
  if (!Number.isFinite(parsed)) return 50;
  return Math.min(100, Math.max(1, Math.trunc(parsed)));
}

export function listExtensionTokens(store: AccountStore): PairedDeviceDTO[] {
  return store.db
    .all<ExtensionTokenRow>(
      'SELECT * FROM extension_tokens WHERE revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT ?',
      nowIso(),
      MAX_EXTENSION_TOKENS,
    )
    .map((row) => ({
      id: row.id,
      label: row.label,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
    }));
}

export async function revokeExtensionToken(
  store: AccountStore,
  body: { id?: string } | null | undefined,
): Promise<Response> {
  const id = typeof body?.id === 'string' ? body.id.trim() : '';
  if (!id || id.length > 80 || CONTROL_CHAR_RE.test(id)) {
    return internalError(400, 'invalid_request', 'Token id is required');
  }
  const revokedAt = nowIso();
  const revoked = store.storage.transactionSync(() => {
    const existing = store.db.one<{ id: string }>(
      'SELECT id FROM extension_tokens WHERE id = ? AND revoked_at IS NULL',
      id,
    );
    if (!existing) return false;
    store.db.exec(
      'UPDATE extension_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL',
      revokedAt,
      id,
    );
    return true;
  });
  if (revoked) {
    await recordAudit(store, 'auth.extension_revoked', 'owner', { tokenId: id }, null);
  }
  return internalJson({ ok: true });
}

function hashPairingCode(code: string): Promise<string> {
  return sha256Hex(`pairing:${code}`);
}

export async function createPairing(store: AccountStore): Promise<Response> {
  const code = generatePairingCode();
  const codeHash = await hashPairingCode(normalizePairingCode(code));
  const now = nowIso();
  const cutoff = new Date(Date.now() - 60_000).toISOString();
  const expiresAt = futureIso(PAIRING_TTL_SECONDS);
  store.storage.transactionSync(() => {
    store.db.exec('DELETE FROM pairing_codes WHERE expires_at <= ? OR used_at IS NOT NULL', cutoff);
    store.db.exec(
      'INSERT INTO pairing_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)',
      codeHash,
      now,
      expiresAt,
    );
  });
  await recordAudit(store, 'auth.pairing_created', 'owner', {}, null);
  return internalJson({ code, expiresAt });
}

export async function consumePairing(
  store: AccountStore,
  body: { code?: string; label?: string; ip?: string } | null | undefined,
): Promise<Response> {
  const ip = typeof body?.ip === 'string' && body.ip ? body.ip : 'unknown';
  const rate = store.rateLimiter.check(`pair:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(429, 'rate_limited', `Too many attempts. Try again in ${rate.retryAfter} seconds.`);
  }
  const code = normalizePairingCode(typeof body?.code === 'string' ? body.code : '');
  const label = sanitizeLabel(body?.label) ?? 'Chrome extension';
  if (code.length !== 8) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  const codeHash = await hashPairingCode(code);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const expiresAt = futureIso(EXTENSION_TOKEN_TTL_SECONDS);
  const id = crypto.randomUUID();
  let ownerEmail: string | null = null;

  store.storage.transactionSync(() => {
    const row = store.db.all<PairingRow>(
      'SELECT * FROM pairing_codes WHERE code_hash = ?',
      codeHash,
    )[0];
    const owner = getOwner(store);
    if (!row || !owner || row.used_at || isExpiredIso(row.expires_at, nowMs)) return;
    store.db.exec(
      'UPDATE pairing_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL',
      now,
      codeHash,
    );
    store.db.exec(
      'INSERT INTO extension_tokens (id, token_hash, label, created_at, expires_at) VALUES (?, ?, ?, ?, ?)',
      id,
      tokenHash,
      label,
      now,
      expiresAt,
    );
    ownerEmail = owner.email;
  });

  if (!ownerEmail) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    await recordAudit(store, 'auth.pairing_failed', 'anonymous', {}, ip);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  await recordAudit(store, 'auth.paired', 'owner', { label, tokenId: id }, ip);
  store.rateLimiter.clear(`pair:${ip}`);
  return internalJson({ token, expiresAt, label, ownerEmail });
}

export function listAuditResult(
  store: AccountStore,
  rawLimit?: number | string | null,
): AuditEntryDTO[] {
  const limit = clampAuditLimit(rawLimit);
  return store.db
    .all<AuditRow>('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?', limit)
    .map((row) => ({
      id: row.id,
      event: row.event,
      actor: row.actor,
      detail: safeJsonParse(row.detail_json),
      ip: row.ip,
      createdAt: row.created_at,
    }));
}

export function listAudit(store: AccountStore, url: URL): AuditEntryDTO[] {
  return listAuditResult(store, url.searchParams.get('limit'));
}

export async function addAuditResult(
  store: AccountStore,
  body: { event?: unknown; actor?: unknown; detail?: unknown; ip?: unknown } | null | undefined,
): Promise<{ ok: boolean }> {
  const event = typeof body?.event === 'string' ? body.event.trim().slice(0, 80) : '';
  if (!event) return { ok: false };
  const actor = typeof body?.actor === 'string' ? body.actor.slice(0, 80) : 'system';
  const detail =
    body?.detail && typeof body.detail === 'object' && !Array.isArray(body.detail)
      ? (body.detail as Record<string, unknown>)
      : {};
  const ip = typeof body?.ip === 'string' ? body.ip : null;
  await recordAudit(store, event, actor, detail, ip);
  return { ok: true };
}

export async function addAudit(
  store: AccountStore,
  body: { event?: string; actor?: string; detail?: unknown; ip?: string },
): Promise<Response> {
  const result = await addAuditResult(store, body);
  if (!result.ok) return internalError(400, 'invalid_event', 'Audit event is required');
  return internalJson(result);
}

export async function createRealtimeTicketResult(
  store: AccountStore,
): Promise<{ ticket: string; expiresAt: string }> {
  const ticket = randomToken(24);
  const hash = await sha256Hex(`realtime:${ticket}`);
  const now = nowIso();
  const expiresAt = futureIso(REALTIME_TICKET_TTL_SECONDS);
  store.storage.transactionSync(() => {
    store.db.exec('DELETE FROM realtime_tickets WHERE expires_at <= ? OR used_at IS NOT NULL', now);
    store.db.exec('INSERT INTO realtime_tickets (ticket_hash, expires_at) VALUES (?, ?)', hash, expiresAt);
  });
  return { ticket, expiresAt };
}

export async function createRealtimeTicket(store: AccountStore): Promise<Response> {
  return internalJson(await createRealtimeTicketResult(store));
}

export async function consumeRealtimeTicketResult(
  store: AccountStore,
  rawTicket: unknown,
): Promise<{ ok: boolean }> {
  const ticket = typeof rawTicket === 'string' ? rawTicket : '';
  if (!ticket || ticket.length > 256 || CONTROL_CHAR_RE.test(ticket)) return { ok: false };
  const hash = await sha256Hex(`realtime:${ticket}`);
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const ok = store.storage.transactionSync(() => {
    const row = store.db.all<{ ticket_hash: string; expires_at: string; used_at: string | null }>(
      'SELECT * FROM realtime_tickets WHERE ticket_hash = ?',
      hash,
    )[0];
    if (!row || row.used_at || isExpiredIso(row.expires_at, nowMs)) return false;
    store.db.exec(
      'UPDATE realtime_tickets SET used_at = ? WHERE ticket_hash = ? AND used_at IS NULL',
      now,
      hash,
    );
    return true;
  });
  return { ok };
}

export async function consumeRealtimeTicket(
  store: AccountStore,
  body: { ticket?: string } | null | undefined,
): Promise<Response> {
  const result = await consumeRealtimeTicketResult(store, body?.ticket);
  if (!result.ok) {
    return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
  return internalJson(result);
}
