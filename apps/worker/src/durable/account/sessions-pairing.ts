import {
  EXTENSION_TOKEN_TTL_SECONDS,
  PAIRING_TTL_SECONDS,
  REALTIME_TICKET_TTL_SECONDS,
  SESSION_IDLE_TTL_SECONDS,
  timingSafeEqualAsync,
  type ActiveSessionDTO,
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
  type SessionRow,
  type SessionValidation,
} from './types';

const MAX_ACTIVE_SESSIONS = 100;
const MAX_EXTENSION_TOKENS = 100;

function isExpiredIso(iso: string | null | undefined, nowMs: number): boolean {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  return !Number.isFinite(ms) || ms <= nowMs;
}

function clampAuditLimit(rawLimit: number | string | null | undefined): number {
  if (rawLimit === null || rawLimit === undefined || rawLimit === '') return 50;
  const parsed = typeof rawLimit === 'number' ? rawLimit : Number(rawLimit);
  if (!Number.isFinite(parsed)) return 50;
  return Math.min(100, Math.max(1, Math.trunc(parsed)));
}

function pruneExpiredSessions(store: AccountStore, nowMs = Date.now()): void {
  const nowStr = new Date(nowMs).toISOString();
  const idleCutoff = new Date(nowMs - SESSION_IDLE_TTL_SECONDS * 1000).toISOString();
  store.db.exec(
    'DELETE FROM sessions WHERE expires_at <= ? OR COALESCE(last_used_at, created_at) <= ?',
    nowStr,
    idleCutoff,
  );
}

export async function validateSessionResult(
  store: AccountStore,
  rawToken: unknown,
): Promise<SessionValidation> {
  const token = typeof rawToken === 'string' ? rawToken : '';
  if (!token || token.length > 256 || /[\u0000-\u001f\u007f]/.test(token)) {
    return { valid: false };
  }
  const hash = await sha256Hex(token);
  const now = Date.now();
  const session = store.db.all<SessionRow>('SELECT * FROM sessions WHERE token_hash = ?', hash)[0];
  if (session) {
    const hashMatches = await timingSafeEqualAsync(session.token_hash, hash);
    const absExpMs = Date.parse(session.expires_at);
    const lastActivityMs = Date.parse(session.last_used_at ?? session.created_at);
    const idleExpMs = lastActivityMs + SESSION_IDLE_TTL_SECONDS * 1000;
    if (
      hashMatches &&
      Number.isFinite(absExpMs) &&
      Number.isFinite(lastActivityMs) &&
      absExpMs > now &&
      idleExpMs > now
    ) {
      const sessionId = session.id || crypto.randomUUID();
      store.db.exec(
        'UPDATE sessions SET id = COALESCE(id, ?), last_used_at = ? WHERE token_hash = ?',
        sessionId,
        nowIso(),
        hash,
      );
      return {
        valid: true,
        kind: 'web',
        scope: 'web',
        tokenId: sessionId,
        label: null,
      };
    }
    store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
    return { valid: false };
  }
  const extension = store.db.all<ExtensionTokenRow>(
    'SELECT * FROM extension_tokens WHERE token_hash = ? AND revoked_at IS NULL',
    hash,
  )[0];
  if (
    extension &&
    (await timingSafeEqualAsync(extension.token_hash, hash)) &&
    !isExpiredIso(extension.expires_at, now)
  ) {
    store.db.exec('UPDATE extension_tokens SET last_used_at = ? WHERE id = ?', nowIso(), extension.id);
    return {
      valid: true,
      kind: 'extension',
      scope: 'extension',
      tokenId: extension.id,
      label: extension.label,
    };
  }
  pruneExpiredSessions(store, now);
  return { valid: false };
}

export async function validateSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  return internalJson(await validateSessionResult(store, body?.token));
}

export function listActiveSessions(
  store: AccountStore,
  currentSessionId: string | null,
): ActiveSessionDTO[] {
  pruneExpiredSessions(store);
  const rows = store.db.all<SessionRow>(
    'SELECT * FROM sessions ORDER BY COALESCE(last_used_at, created_at) DESC LIMIT ?',
    MAX_ACTIVE_SESSIONS,
  );
  return rows.map((row) => {
    let id = row.id;
    if (!id) {
      id = crypto.randomUUID();
      store.db.exec(
        'UPDATE sessions SET id = ? WHERE token_hash = ? AND id IS NULL',
        id,
        row.token_hash,
      );
    }
    const lastActivityMs = Date.parse(row.last_used_at ?? row.created_at);
    const absExpMs = Date.parse(row.expires_at);
    const idleExpMs = Math.min(absExpMs, lastActivityMs + SESSION_IDLE_TTL_SECONDS * 1000);
    return {
      id,
      current: Boolean(currentSessionId && id === currentSessionId),
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
      idleExpiresAt: Number.isFinite(idleExpMs) ? new Date(idleExpMs).toISOString() : row.expires_at,
      ip: row.ip ?? null,
      userAgent: row.user_agent ?? null,
      reauthenticatedAt: row.reauthenticated_at ?? null,
    };
  });
}

export function countActiveSessions(store: AccountStore): number {
  pruneExpiredSessions(store);
  return store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM sessions')?.count ?? 0;
}

export async function revokeSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  const token = typeof body.token === 'string' ? body.token : '';
  if (token) {
    const hash = await sha256Hex(token);
    const revokedAt = nowIso();
    store.storage.transactionSync(() => {
      store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
      store.db.exec(
        'UPDATE extension_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
        revokedAt,
        hash,
      );
    });
  }
  return internalJson({ ok: true });
}

export async function revokeSessionById(
  store: AccountStore,
  body: { id?: string; currentSessionId?: string; ip?: string | null },
): Promise<Response> {
  const id = typeof body.id === 'string' ? body.id.trim() : '';
  if (!id || id.length > 80) {
    return internalError(400, 'invalid_session', 'Session id is required');
  }
  const existing = store.db.one<{ id: string }>('SELECT id FROM sessions WHERE id = ?', id);
  if (existing) {
    store.db.exec('DELETE FROM sessions WHERE id = ?', id);
    await recordAudit(
      store,
      'auth.session_revoked',
      'owner',
      { sessionId: id, isCurrent: id === body.currentSessionId },
      body.ip ?? null,
    );
  }
  return internalJson({ ok: true });
}

export async function revokeOtherSessions(
  store: AccountStore,
  body: { currentSessionId?: string; includeExtensions?: boolean; ip?: string | null },
): Promise<Response> {
  const currentSessionId =
    typeof body.currentSessionId === 'string' ? body.currentSessionId.trim() : '';
  if (!currentSessionId) {
    return internalError(400, 'invalid_session', 'Current session id is required');
  }
  const includeExtensions = body.includeExtensions === true;
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();

  const { revokedSessions, revokedExtensions } = store.storage.transactionSync(() => {
    pruneExpiredSessions(store, nowMs);
    const otherCount =
      store.db.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM sessions WHERE id != ?',
        currentSessionId,
      )?.count ?? 0;
    store.db.exec('DELETE FROM sessions WHERE id != ?', currentSessionId);

    let extCount = 0;
    if (includeExtensions) {
      extCount =
        store.db.one<{ count: number }>(
          'SELECT COUNT(*) AS count FROM extension_tokens WHERE revoked_at IS NULL AND expires_at > ?',
          now,
        )?.count ?? 0;
      store.db.exec(
        'UPDATE extension_tokens SET revoked_at = ? WHERE revoked_at IS NULL',
        now,
      );
    }
    return { revokedSessions: otherCount, revokedExtensions: extCount };
  });

  await recordAudit(
    store,
    'auth.sessions_revoked_all',
    'owner',
    { revokedSessions, revokedExtensions, includeExtensions },
    body.ip ?? null,
  );
  return internalJson({ ok: true, revokedSessions, revokedExtensions });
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
  body: { id?: string },
): Promise<Response> {
  const id = typeof body.id === 'string' ? body.id : '';
  if (!id) return internalError(400, 'invalid_request', 'Token id is required');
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

async function hashPairingCode(code: string): Promise<string> {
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
    if (!row || !owner || row.used_at || isExpiredIso(row.expires_at, nowMs)) {
      return;
    }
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
  if (!ticket || ticket.length > 256) return { ok: false };
  const hash = await sha256Hex(`realtime:${ticket}`);
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const ok = store.storage.transactionSync(() => {
    const row = store.db.all<{ ticket_hash: string; expires_at: string; used_at: string | null }>(
      'SELECT * FROM realtime_tickets WHERE ticket_hash = ?',
      hash,
    )[0];
    if (!row || row.used_at || isExpiredIso(row.expires_at, nowMs)) {
      return false;
    }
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
  body: { ticket?: string },
): Promise<Response> {
  const result = await consumeRealtimeTicketResult(store, body?.ticket);
  if (!result.ok) {
    return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
  return internalJson(result);
}
