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
import {
  getOwner,
  recordAudit,
  sanitizeLabel,
  SESSION_LIMIT,
  type AccountStore,
  type AuditRow,
  type ExtensionTokenRow,
  type PairingRow,
  type SessionRow,
  type SessionValidation,
} from './types';

/**
 * AccountDO session validation/revocation, Chrome extension pairing codes & tokens,
 * audit log queries, and short-lived WebSocket realtime tickets.
 */

export async function validateSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  const token = typeof body.token === 'string' ? body.token : '';
  if (!token || token.length > 256) return internalJson({ valid: false } satisfies SessionValidation);
  const hash = await sha256Hex(token);
  const now = Date.now();
  const session = store.db.all<SessionRow>('SELECT * FROM sessions WHERE token_hash = ?', hash)[0];
  if (session && Date.parse(session.expires_at) > now) {
    store.db.exec('UPDATE sessions SET last_used_at = ? WHERE token_hash = ?', nowIso(), hash);
    return internalJson({
      valid: true,
      kind: 'web',
      scope: 'web',
      tokenId: hash.slice(0, 16),
      label: null,
    } satisfies SessionValidation);
  }
  const extension = store.db.all<ExtensionTokenRow>(
    'SELECT * FROM extension_tokens WHERE token_hash = ? AND revoked_at IS NULL',
    hash,
  )[0];
  if (extension && Date.parse(extension.expires_at) > now) {
    store.db.exec('UPDATE extension_tokens SET last_used_at = ? WHERE id = ?', nowIso(), extension.id);
    return internalJson({
      valid: true,
      kind: 'extension',
      scope: 'extension',
      tokenId: extension.id,
      label: extension.label,
    } satisfies SessionValidation);
  }
  store.db.exec('DELETE FROM sessions WHERE expires_at <= ?', new Date(now).toISOString());
  return internalJson({ valid: false } satisfies SessionValidation);
}

export async function revokeSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  const token = typeof body.token === 'string' ? body.token : '';
  if (token) {
    const hash = await sha256Hex(token);
    store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
    store.db.exec(
      'UPDATE extension_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
      nowIso(),
      hash,
    );
  }
  return internalJson({ ok: true });
}

export function listExtensionTokens(store: AccountStore): PairedDeviceDTO[] {
  return store.db
    .all<ExtensionTokenRow>(
      'SELECT * FROM extension_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC',
    )
    .map((row) => ({
      id: row.id,
      label: row.label,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
    }));
}

export function revokeExtensionToken(store: AccountStore, body: { id?: string }): Response {
  const id = typeof body.id === 'string' ? body.id : '';
  if (!id) return internalError(400, 'invalid_request', 'Token id is required');
  store.db.exec('UPDATE extension_tokens SET revoked_at = ? WHERE id = ?', nowIso(), id);
  recordAudit(store, 'auth.extension_revoked', 'owner', { tokenId: id }, null);
  return internalJson({ ok: true });
}

async function hashPairingCode(code: string): Promise<string> {
  return sha256Hex(`pairing:${code}`);
}

export async function createPairing(store: AccountStore): Promise<Response> {
  store.db.exec(
    'DELETE FROM pairing_codes WHERE expires_at <= ? OR used_at IS NOT NULL',
    new Date(Date.now() - 60_000).toISOString(),
  );
  const code = generatePairingCode();
  const codeHash = await hashPairingCode(normalizePairingCode(code));
  const now = nowIso();
  const expiresAt = futureIso(PAIRING_TTL_SECONDS);
  store.db.exec(
    'INSERT INTO pairing_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)',
    codeHash,
    now,
    expiresAt,
  );
  recordAudit(store, 'auth.pairing_created', 'owner', {}, null);
  return internalJson({ code, expiresAt });
}

export async function consumePairing(
  store: AccountStore,
  body: { code?: string; label?: string; ip?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`pair:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(429, 'rate_limited', `Too many attempts. Try again in ${rate.retryAfter} seconds.`);
  }
  const code = normalizePairingCode(typeof body.code === 'string' ? body.code : '');
  const label = sanitizeLabel(body.label) ?? 'Chrome extension';
  if (code.length !== 8) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  const codeHash = await hashPairingCode(code);
  // Precompute extension token hash before touching SQLite so no await separates code check and consumption.
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  const expiresAt = futureIso(EXTENSION_TOKEN_TTL_SECONDS);
  const id = crypto.randomUUID();
  let ownerEmail: string | null = null;

  store.storage.transactionSync(() => {
    const row = store.db.all<PairingRow>(
      'SELECT * FROM pairing_codes WHERE code_hash = ?',
      codeHash,
    )[0];
    const owner = getOwner(store);
    if (!row || !owner || row.used_at || Date.parse(row.expires_at) <= Date.now()) {
      return;
    }
    store.db.exec(
      'UPDATE pairing_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL',
      now,
      codeHash,
    );
    store.db.exec(
      `INSERT INTO extension_tokens (id, token_hash, label, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?)`,
      id,
      tokenHash,
      label,
      now,
      expiresAt,
    );
    recordAudit(store, 'auth.paired', 'owner', { label, tokenId: id }, ip);
    ownerEmail = owner.email;
  });

  if (!ownerEmail) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    recordAudit(store, 'auth.pairing_failed', 'anonymous', {}, ip);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  store.rateLimiter.clear(`pair:${ip}`);
  return internalJson({ token, expiresAt, label, ownerEmail });
}

export function listAudit(store: AccountStore, url: URL): AuditEntryDTO[] {
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') ?? 50) || 50));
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

export function addAudit(
  store: AccountStore,
  body: { event?: string; actor?: string; detail?: unknown; ip?: string },
): Response {
  const event = typeof body.event === 'string' ? body.event.slice(0, 80) : '';
  if (!event) return internalError(400, 'invalid_event', 'Audit event is required');
  const actor = typeof body.actor === 'string' ? body.actor.slice(0, 80) : 'system';
  const detail =
    body.detail && typeof body.detail === 'object' ? (body.detail as Record<string, unknown>) : {};
  recordAudit(store, event, actor, detail, body.ip ?? null);
  return internalJson({ ok: true });
}

export async function createRealtimeTicket(store: AccountStore): Promise<Response> {
  store.db.exec('DELETE FROM realtime_tickets WHERE expires_at <= ? OR used_at IS NOT NULL', nowIso());
  const ticket = randomToken(24);
  const hash = await sha256Hex(`realtime:${ticket}`);
  const expiresAt = futureIso(REALTIME_TICKET_TTL_SECONDS);
  store.db.exec('INSERT INTO realtime_tickets (ticket_hash, expires_at) VALUES (?, ?)', hash, expiresAt);
  return internalJson({ ticket, expiresAt });
}

export async function consumeRealtimeTicket(
  store: AccountStore,
  body: { ticket?: string },
): Promise<Response> {
  const ticket = typeof body.ticket === 'string' ? body.ticket : '';
  if (!ticket) return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid');
  const hash = await sha256Hex(`realtime:${ticket}`);
  const row = store.db.all<{ ticket_hash: string; expires_at: string; used_at: string | null }>(
    'SELECT * FROM realtime_tickets WHERE ticket_hash = ?',
    hash,
  )[0];
  if (!row || row.used_at || Date.parse(row.expires_at) <= Date.now()) {
    return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
  store.db.exec('UPDATE realtime_tickets SET used_at = ? WHERE ticket_hash = ?', nowIso(), hash);
  return internalJson({ ok: true });
}
