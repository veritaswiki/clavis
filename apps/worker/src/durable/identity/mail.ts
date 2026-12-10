import {
  base64UrlToBytes,
  bytesToBase64Url,
  MAX_TEXT_BODY_CHARS,
  type MagicLinkDTO,
  type MailAttachmentDTO,
  type MailDetailDTO,
  type MailSummaryDTO,
  type MailView,
  type TraceSenderDTO,
} from '@clavis/shared';
import type { InboundMailRecord } from '../../email/types';
import { internalError, internalJson } from '../../lib/do';
import type {
  GetMailRpcResult,
  InsertMailRpcResult,
  ListMailRpcInput,
  MarkReadRpcResult,
} from '../rpc-contracts';
import { nowIso } from '../../lib/ids';
import { mailR2Keys } from '../../lib/r2-keys';
import type { IdentityStore } from './vault';

const MAX_MAIL_PAGE = 50;
const MAX_PURGE_LIMIT = 500;
const MAX_CURSOR_LEN = 512;

interface MessageRow {
  id: string;
  identity_id: string;
  rfc_message_id: string | null;
  message_id_hash: string;
  from_addr: string;
  from_name: string | null;
  reply_to: string | null;
  to_addr: string;
  subject: string;
  received_at: string;
  spf: string;
  dkim: string;
  dmarc: string;
  auth_json: string;
  trust: string;
  sender_alignment: string;
  otp_code: string | null;
  otp_confidence: number | null;
  links_json: string;
  r2_key: string;
  images_key: string | null;
  size: number;
  snippet: string;
  has_html: number;
  text_body: string;
  read_at: string | null;
  archived_at: string | null;
  attachments_json: string | null;
  created_at: string;
}

interface TraceRow {
  from_addr: string;
  count: number;
  verified_count: number;
  first_seen: string;
  last_seen: string;
}

function clampSqlLimit(raw: unknown, fallback: number, max: number): number {
  if (raw === null || raw === undefined || raw === '') return fallback;
  const parsed = typeof raw === 'number' ? raw : Number(raw);
  return Number.isFinite(parsed) ? Math.min(max, Math.max(1, Math.trunc(parsed))) : fallback;
}

function findMessage(store: IdentityStore, identityId: string, id: string): MessageRow | undefined {
  return store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ? AND identity_id = ?', id, identityId)[0];
}

function parseAttachmentsColumn(value: string | null | undefined): MailAttachmentDTO[] {
  if (!value) return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? (parsed as MailAttachmentDTO[]) : [];
  } catch {
    return [];
  }
}

function r2KeysForRow(row: Pick<MessageRow, 'identity_id' | 'id' | 'r2_key' | 'images_key' | 'has_html'>): string[] {
  const keys = new Set<string>();
  if (row.r2_key) keys.add(row.r2_key);
  const canonical = mailR2Keys(row.identity_id, row.id);
  keys.add(canonical.raw);
  if (row.has_html === 1) {
    keys.add(canonical.html);
    keys.add(row.images_key ?? canonical.imagesHtml);
  }
  return [...keys];
}

function recomputeIdentityStats(
  store: IdentityStore,
  identityId: string,
): { messageCount: number; lastReceivedAt: string | null } {
  const stats = store.db.all<{ count: number; last_received_at: string | null }>(
    'SELECT COUNT(*) AS count, MAX(received_at) AS last_received_at FROM messages WHERE identity_id = ?',
    identityId,
  )[0];
  const messageCount = stats?.count ?? 0;
  const lastReceivedAt = stats?.last_received_at ?? null;
  store.db.exec('UPDATE identity SET message_count = ?, last_received_at = ? WHERE id = ?', messageCount, lastReceivedAt, identityId);
  return { messageCount, lastReceivedAt };
}

function toSummary(row: MessageRow | undefined): MailSummaryDTO {
  if (!row) throw new Error('Message row missing');
  const auth = JSON.parse(row.auth_json) as MailSummaryDTO['auth'];
  const links = JSON.parse(row.links_json) as MagicLinkDTO[];
  const attachments = parseAttachmentsColumn(row.attachments_json);
  return {
    id: row.id,
    identityId: row.identity_id,
    from: { address: row.from_addr, name: row.from_name },
    to: row.to_addr,
    subject: row.subject,
    receivedAt: row.received_at,
    trust: row.trust as MailSummaryDTO['trust'],
    auth,
    senderAlignment: row.sender_alignment as MailSummaryDTO['senderAlignment'],
    otp: row.otp_code ? { code: row.otp_code, confidence: row.otp_confidence ?? 0 } : null,
    linkCount: links.length,
    links,
    snippet: row.snippet,
    readAt: row.read_at,
    archivedAt: row.archived_at ?? null,
    hasHtml: row.has_html === 1,
    attachmentCount: attachments.length,
  };
}

function toDetail(row: MessageRow): MailDetailDTO & { attachmentsIndexed: boolean } {
  const summary = toSummary(row);
  return {
    ...summary,
    links: summary.links ?? [],
    replyTo: row.reply_to,
    textBody: row.text_body,
    attachments: parseAttachmentsColumn(row.attachments_json),
    attachmentsIndexed: row.attachments_json !== null,
    size: row.size,
    rfcMessageId: row.rfc_message_id,
  };
}

function encodeCursor(row: MessageRow): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ receivedAt: row.received_at, id: row.id })));
}

function decodeCursor(value: string | null): { receivedAt: string; id: string } | null {
  if (!value || value.length > MAX_CURSOR_LEN) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(value))) as {
      receivedAt?: unknown;
      id?: unknown;
    };
    if (
      typeof parsed.receivedAt !== 'string' ||
      typeof parsed.id !== 'string' ||
      !parsed.id ||
      parsed.id.length > 128 ||
      !Number.isFinite(Date.parse(parsed.receivedAt))
    ) {
      return null;
    }
    return { receivedAt: parsed.receivedAt, id: parsed.id };
  } catch {
    return null;
  }
}

function isValidInboundMail(raw: unknown, identityId: string): raw is InboundMailRecord {
  const m = raw as InboundMailRecord | null | undefined;
  return Boolean(
    m &&
      typeof m === 'object' &&
      typeof m.id === 'string' && m.id &&
      typeof m.messageIdHash === 'string' && m.messageIdHash &&
      m.identityId === identityId &&
      typeof m.fromAddress === 'string' &&
      typeof m.toAddress === 'string' &&
      typeof m.subject === 'string' &&
      typeof m.receivedAt === 'string' && Number.isFinite(Date.parse(m.receivedAt)) &&
      m.auth && typeof m.auth === 'object' &&
      typeof m.auth.spf === 'string' && typeof m.auth.dkim === 'string' && typeof m.auth.dmarc === 'string' &&
      typeof m.trust === 'string' && m.trust &&
      typeof m.senderAlignment === 'string' && m.senderAlignment &&
      Array.isArray(m.links) &&
      typeof m.r2Key === 'string' &&
      typeof m.size === 'number' && Number.isFinite(m.size) && m.size >= 0 &&
      typeof m.snippet === 'string' &&
      typeof m.textBody === 'string',
  );
}

export function insertMailResult(store: IdentityStore, rawMessage: unknown): InsertMailRpcResult {
  const identity = store.identityRow();
  if (!identity) return { ok: false, status: 404, code: 'identity_not_found', error: 'Identity is not initialized' };
  if (!isValidInboundMail(rawMessage, identity.id)) {
    return { ok: false, status: 400, code: 'invalid_mail', error: 'Mail record is incomplete' };
  }
  if (identity.status !== 'active') return { ok: false, status: 409, code: 'alias_inactive', error: 'Alias is not active' };
  const m = rawMessage;
  const now = nowIso();
  const outcome = store.storage.transactionSync(() => {
    const duplicate = store.db.all<MessageRow>(
      'SELECT * FROM messages WHERE message_id_hash = ? AND identity_id = ?',
      m.messageIdHash, identity.id,
    )[0];
    if (duplicate) return { duplicate: true, row: duplicate };
    store.db.exec(
      `INSERT INTO messages (
        id, identity_id, rfc_message_id, message_id_hash, from_addr, from_name, reply_to,
        to_addr, subject, received_at, spf, dkim, dmarc, auth_json, trust, sender_alignment,
        otp_code, otp_confidence, links_json, attachments_json, r2_key, images_key, size,
        snippet, has_html, text_body, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      m.id, m.identityId, m.rfcMessageId, m.messageIdHash, m.fromAddress, m.fromName, m.replyTo,
      m.toAddress, m.subject, m.receivedAt, m.auth.spf, m.auth.dkim, m.auth.dmarc, JSON.stringify(m.auth),
      m.trust, m.senderAlignment, m.otpCode, m.otpConfidence, JSON.stringify(m.links),
      JSON.stringify(m.attachments ?? []), m.r2Key, m.imagesKey, m.size, m.snippet, m.hasHtml ? 1 : 0,
      m.textBody.slice(0, MAX_TEXT_BODY_CHARS), now,
    );
    store.db.exec(
      `UPDATE identity SET message_count = message_count + 1,
        last_received_at = CASE WHEN last_received_at IS NULL OR last_received_at < ? THEN ? ELSE last_received_at END
       WHERE id = ?`,
      m.receivedAt, m.receivedAt, identity.id,
    );
    return { duplicate: false, row: findMessage(store, identity.id, m.id) };
  });

  return {
    ok: true,
    duplicate: outcome.duplicate,
    message: toSummary(outcome.row),
    identity: store.toIdentity(store.identityRow()),
  };
}

export function insertMail(store: IdentityStore, body: { message?: InboundMailRecord }): Response {
  const result = insertMailResult(store, body?.message);
  if (!result.ok) {
    return internalError(result.status ?? 400, result.code ?? 'invalid_mail', result.error ?? 'Mail record is incomplete');
  }
  return internalJson(
    { duplicate: Boolean(result.duplicate), message: result.message, identity: result.identity },
    result.duplicate ? 200 : 201,
  );
}

export function listMailResult(
  store: IdentityStore,
  options?: ListMailRpcInput | null,
): { items: MailSummaryDTO[]; nextCursor: string | null } {
  const identity = store.identityRow();
  if (!identity) return { items: [], nextCursor: null };
  const limit = clampSqlLimit(options?.limit, 20, MAX_MAIL_PAGE);
  const cursor = decodeCursor(typeof options?.cursor === 'string' ? options.cursor : null);
  const view: MailView = options?.view === 'archived' || options?.view === 'all' ? options.view : 'inbox';

  const clauses: string[] = ['identity_id = ?'];
  const params: Array<string | number> = [identity.id];
  if (view === 'inbox') clauses.push('archived_at IS NULL');
  else if (view === 'archived') clauses.push('archived_at IS NOT NULL');
  if (cursor) {
    clauses.push('(received_at < ? OR (received_at = ? AND id < ?))');
    params.push(cursor.receivedAt, cursor.receivedAt, cursor.id);
  }
  const rows = store.db.all<MessageRow>(
    `SELECT * FROM messages WHERE ${clauses.join(' AND ')} ORDER BY received_at DESC, id DESC LIMIT ?`,
    ...params, limit + 1,
  );
  const hasMore = rows.length > limit;
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return { items: items.map(toSummary), nextCursor: hasMore && last ? encodeCursor(last) : null };
}

export function listMail(store: IdentityStore, url: URL): { items: MailSummaryDTO[]; nextCursor: string | null } {
  return listMailResult(store, {
    limit: url.searchParams.get('limit'),
    cursor: url.searchParams.get('cursor'),
    view: url.searchParams.get('view'),
  });
}

export function getMailResult(store: IdentityStore, rawId: unknown): GetMailRpcResult {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false, status: 400, code: 'invalid_request', error: 'Message id is required' };
  const identity = store.identityRow();
  const row = identity ? findMessage(store, identity.id, id) : undefined;
  return row ? { ok: true, detail: toDetail(row) } : { ok: false, status: 404, code: 'mail_not_found', error: 'Message not found' };
}

export function getMail(store: IdentityStore, id: string): Response {
  const result = getMailResult(store, id);
  return result.ok && result.detail
    ? internalJson(result.detail)
    : internalError(result.status ?? 404, result.code ?? 'mail_not_found', result.error ?? 'Message not found');
}

export function latestOtp(store: IdentityStore): MailSummaryDTO | null {
  const identity = store.identityRow();
  if (!identity) return null;
  const row = store.db.all<MessageRow>(
    'SELECT * FROM messages WHERE identity_id = ? AND otp_code IS NOT NULL ORDER BY received_at DESC, id DESC LIMIT 1',
    identity.id,
  )[0];
  return row ? toSummary(row) : null;
}

export function markReadResult(store: IdentityStore, rawId: unknown): MarkReadRpcResult {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) return { ok: false, status: 400, code: 'invalid_request', error: 'Message id is required' };
  const identity = store.identityRow();
  if (!identity) return { ok: false, status: 404, code: 'mail_not_found', error: 'Message not found' };
  const updated = store.storage.transactionSync(() => {
    if (!findMessage(store, identity.id, id)) return null;
    store.db.exec('UPDATE messages SET read_at = COALESCE(read_at, ?) WHERE id = ? AND identity_id = ?', nowIso(), id, identity.id);
    return findMessage(store, identity.id, id) ?? null;
  });
  return updated ? { ok: true, message: toSummary(updated) } : { ok: false, status: 404, code: 'mail_not_found', error: 'Message not found' };
}

export function markRead(store: IdentityStore, id: string): Response {
  const result = markReadResult(store, id);
  return result.ok && result.message
    ? internalJson(result.message)
    : internalError(result.status ?? 404, result.code ?? 'mail_not_found', result.error ?? 'Message not found');
}

export function setMailArchived(store: IdentityStore, id: string, body: { archived?: boolean }): Response {
  const identity = store.identityRow();
  if (!identity) return internalError(404, 'mail_not_found', 'Message not found');
  const archived = body.archived !== false;
  const updated = store.storage.transactionSync(() => {
    const row = findMessage(store, identity.id, id);
    if (!row) return null;
    store.db.exec(
      'UPDATE messages SET archived_at = ? WHERE id = ? AND identity_id = ?',
      archived ? row.archived_at ?? nowIso() : null, id, identity.id,
    );
    return findMessage(store, identity.id, id) ?? null;
  });
  return updated ? internalJson(toSummary(updated)) : internalError(404, 'mail_not_found', 'Message not found');
}

export function deleteMail(store: IdentityStore, id: string): Response {
  const identity = store.identityRow();
  if (!identity) return internalError(404, 'mail_not_found', 'Message not found');
  const outcome = store.storage.transactionSync(() => {
    const row = findMessage(store, identity.id, id);
    if (!row) return null;
    store.db.exec('DELETE FROM messages WHERE id = ? AND identity_id = ?', id, identity.id);
    return { r2Keys: r2KeysForRow(row), stats: recomputeIdentityStats(store, identity.id) };
  });
  if (!outcome) return internalError(404, 'mail_not_found', 'Message not found');
  return internalJson({
    ok: true,
    deletedId: id,
    r2Keys: outcome.r2Keys,
    messageCount: outcome.stats.messageCount,
    lastReceivedAt: outcome.stats.lastReceivedAt,
  });
}

export function purgeMailBefore(store: IdentityStore, body: { cutoffIso?: string; limit?: number }): Response {
  const cutoffIso = typeof body.cutoffIso === 'string' ? body.cutoffIso.trim() : '';
  if (!cutoffIso || !Number.isFinite(Date.parse(cutoffIso))) {
    return internalError(400, 'invalid_cutoff', 'Valid ISO cutoff timestamp is required');
  }
  const limit = clampSqlLimit(body.limit, 200, MAX_PURGE_LIMIT);
  const identity = store.identityRow();
  if (!identity) {
    return internalJson({ deletedCount: 0, deletedIds: [], r2Keys: [], messageCount: 0, lastReceivedAt: null });
  }
  const outcome = store.storage.transactionSync(() => {
    const rows = store.db.all<MessageRow>(
      'SELECT * FROM messages WHERE identity_id = ? AND received_at < ? ORDER BY received_at ASC LIMIT ?',
      identity.id, cutoffIso, limit,
    );
    if (rows.length === 0) {
      return {
        deletedIds: [] as string[],
        r2Keys: [] as string[],
        stats: { messageCount: identity.message_count, lastReceivedAt: identity.last_received_at },
      };
    }
    const deletedIds = rows.map((r) => r.id);
    for (const id of deletedIds) {
      store.db.exec('DELETE FROM messages WHERE id = ? AND identity_id = ?', id, identity.id);
    }
    return {
      deletedIds,
      r2Keys: [...new Set(rows.flatMap((r) => r2KeysForRow(r)))],
      stats: recomputeIdentityStats(store, identity.id),
    };
  });
  return internalJson({
    deletedCount: outcome.deletedIds.length,
    deletedIds: outcome.deletedIds,
    r2Keys: outcome.r2Keys,
    messageCount: outcome.stats.messageCount,
    lastReceivedAt: outcome.stats.lastReceivedAt,
  });
}

export function traceSenders(store: IdentityStore): TraceSenderDTO[] {
  const identity = store.identityRow();
  if (!identity) return [];
  return store.db
    .all<TraceRow>(
      `SELECT from_addr, COUNT(*) AS count,
              SUM(CASE WHEN trust = 'verified' THEN 1 ELSE 0 END) AS verified_count,
              MIN(received_at) AS first_seen, MAX(received_at) AS last_seen
       FROM messages WHERE identity_id = ? GROUP BY from_addr ORDER BY count DESC, last_seen DESC LIMIT 50`,
      identity.id,
    )
    .map((row) => ({
      address: row.from_addr,
      count: row.count,
      verifiedCount: row.verified_count,
      firstSeenAt: row.first_seen,
      lastSeenAt: row.last_seen,
    }));
}
