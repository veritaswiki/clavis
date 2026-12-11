import { SESSION_IDLE_TTL_SECONDS, timingSafeEqualAsync, type ActiveSessionDTO } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { nowIso, sha256Hex } from '../../lib/ids';
import { recordAudit } from './audit-ledger';
import { CONTROL_CHAR_RE, isExpiredIso } from './pairing-tickets';
import type { AccountStore, ExtensionTokenRow, SessionRow, SessionValidation } from './types';

export {
  addAudit, addAuditResult, consumePairing, consumeRealtimeTicket, consumeRealtimeTicketResult,
  createPairing, createRealtimeTicket, createRealtimeTicketResult, listAudit, listAuditResult,
  listExtensionTokens, revokeExtensionToken,
} from './pairing-tickets';

const MAX_ACTIVE_SESSIONS = 100;

function pruneExpiredSessions(store: AccountStore, nowMs = Date.now()): void {
  const nowStr = new Date(nowMs).toISOString();
  const idleCutoff = new Date(nowMs - SESSION_IDLE_TTL_SECONDS * 1000).toISOString();
  store.db.exec('DELETE FROM sessions WHERE expires_at <= ? OR COALESCE(last_used_at, created_at) <= ?', nowStr, idleCutoff);
}

export async function validateSessionResult(store: AccountStore, rawToken: unknown): Promise<SessionValidation> {
  const token = typeof rawToken === 'string' ? rawToken : '';
  if (!token || token.length > 256 || CONTROL_CHAR_RE.test(token)) return { valid: false };
  const hash = await sha256Hex(token);
  const now = Date.now();
  const session = store.db.all<SessionRow>('SELECT * FROM sessions WHERE token_hash = ?', hash)[0];
  if (session) {
    const hashMatches = await timingSafeEqualAsync(session.token_hash, hash);
    const absExpMs = Date.parse(session.expires_at);
    const lastActivityMs = Date.parse(session.last_used_at ?? session.created_at);
    if (hashMatches && Number.isFinite(absExpMs) && Number.isFinite(lastActivityMs) && absExpMs > now && lastActivityMs + SESSION_IDLE_TTL_SECONDS * 1000 > now) {
      const sessionId = session.id || crypto.randomUUID();
      store.db.exec('UPDATE sessions SET id = COALESCE(id, ?), last_used_at = ? WHERE token_hash = ?', sessionId, nowIso(), hash);
      return { valid: true, kind: 'web', scope: 'web', tokenId: sessionId, label: null };
    }
    store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
    return { valid: false };
  }
  const extension = store.db.all<ExtensionTokenRow>('SELECT * FROM extension_tokens WHERE token_hash = ? AND revoked_at IS NULL', hash)[0];
  if (extension && (await timingSafeEqualAsync(extension.token_hash, hash)) && !isExpiredIso(extension.expires_at, now)) {
    store.db.exec('UPDATE extension_tokens SET last_used_at = ? WHERE id = ?', nowIso(), extension.id);
    return { valid: true, kind: 'extension', scope: 'extension', tokenId: extension.id, label: extension.label };
  }
  pruneExpiredSessions(store, now);
  return { valid: false };
}

export async function validateSession(store: AccountStore, body: { token?: string } | null | undefined): Promise<Response> {
  return internalJson(await validateSessionResult(store, body?.token));
}

export function listActiveSessions(store: AccountStore, currentSessionId: string | null): ActiveSessionDTO[] {
  return store.storage.transactionSync(() => {
    pruneExpiredSessions(store);
    const rows = store.db.all<SessionRow>('SELECT * FROM sessions ORDER BY COALESCE(last_used_at, created_at) DESC LIMIT ?', MAX_ACTIVE_SESSIONS);
    return rows.map((row) => {
      let id = row.id;
      if (!id) {
        id = crypto.randomUUID();
        store.db.exec('UPDATE sessions SET id = ? WHERE token_hash = ? AND id IS NULL', id, row.token_hash);
      }
      const lastActivityMs = Date.parse(row.last_used_at ?? row.created_at);
      const idleExpMs = Math.min(Date.parse(row.expires_at), lastActivityMs + SESSION_IDLE_TTL_SECONDS * 1000);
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
  });
}

export function countActiveSessions(store: AccountStore): number {
  pruneExpiredSessions(store);
  return store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM sessions')?.count ?? 0;
}

export async function revokeSession(store: AccountStore, body: { token?: string } | null | undefined): Promise<Response> {
  const token = typeof body?.token === 'string' ? body.token : '';
  if (token && token.length <= 256 && !CONTROL_CHAR_RE.test(token)) {
    const hash = await sha256Hex(token);
    const revokedAt = nowIso();
    store.storage.transactionSync(() => {
      store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
      store.db.exec('UPDATE extension_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL', revokedAt, hash);
    });
  }
  return internalJson({ ok: true });
}

export async function revokeSessionById(
  store: AccountStore,
  body: { id?: string; currentSessionId?: string; ip?: string | null } | null | undefined,
): Promise<Response> {
  const id = typeof body?.id === 'string' ? body.id.trim() : '';
  if (!id || id.length > 80 || CONTROL_CHAR_RE.test(id)) {
    return internalError(400, 'invalid_session', 'Session id is required');
  }
  const deleted = store.storage.transactionSync(() => {
    if (!store.db.one<{ id: string }>('SELECT id FROM sessions WHERE id = ?', id)) return false;
    store.db.exec('DELETE FROM sessions WHERE id = ?', id);
    return true;
  });
  if (deleted) {
    await recordAudit(store, 'auth.session_revoked', 'owner', { sessionId: id, isCurrent: id === body?.currentSessionId }, body?.ip ?? null);
  }
  return internalJson({ ok: true });
}

export async function revokeOtherSessions(
  store: AccountStore,
  body: { currentSessionId?: string; includeExtensions?: boolean; ip?: string | null } | null | undefined,
): Promise<Response> {
  const currentSessionId = typeof body?.currentSessionId === 'string' ? body.currentSessionId.trim() : '';
  if (!currentSessionId || currentSessionId.length > 80 || CONTROL_CHAR_RE.test(currentSessionId)) {
    return internalError(400, 'invalid_session', 'Current session id is required');
  }
  const includeExtensions = body?.includeExtensions === true;
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const { revokedSessions, revokedExtensions } = store.storage.transactionSync(() => {
    pruneExpiredSessions(store, nowMs);
    const otherCount = store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM sessions WHERE id != ?', currentSessionId)?.count ?? 0;
    store.db.exec('DELETE FROM sessions WHERE id != ?', currentSessionId);
    let extCount = 0;
    if (includeExtensions) {
      extCount = store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM extension_tokens WHERE revoked_at IS NULL AND expires_at > ?', now)?.count ?? 0;
      store.db.exec('UPDATE extension_tokens SET revoked_at = ? WHERE revoked_at IS NULL', now);
    }
    return { revokedSessions: otherCount, revokedExtensions: extCount };
  });
  await recordAudit(store, 'auth.sessions_revoked_all', 'owner', { revokedSessions, revokedExtensions, includeExtensions }, body?.ip ?? null);
  return internalJson({ ok: true, revokedSessions, revokedExtensions });
}
