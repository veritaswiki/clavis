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

function recomputeIdentityStats(store: IdentityStore, identityId: string): {
  messageCount: number;
  lastReceivedAt: string | null;
} {
  const stats = store.db.all<{ count: number; last_received_at: string | null }>(
    'SELECT COUNT(*) AS count, MAX(received_at) AS last_received_at FROM messages',
  )[0];
  const messageCount = stats?.count ?? 0;
  const lastReceivedAt = stats?.last_received_at ?? null;
  store.db.exec(
    'UPDATE identity SET message_count = ?, last_received_at = ? WHERE id = ?',
    messageCount,
    lastReceivedAt,
    identityId,
  );
  return { messageCount, lastReceivedAt };
}

interface TraceRow {
  from_addr: string;
  count: number;
  verified_count: number;
  first_seen: string;
  last_seen: string;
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
  const attachments = parseAttachmentsColumn(row.attachments_json);
  return {
    ...toSummary(row),
    replyTo: row.reply_to,
    textBody: row.text_body,
    links: JSON.parse(row.links_json) as MagicLinkDTO[],
    attachments,
    attachmentsIndexed: row.attachments_json !== null,
    size: row.size,
    rfcMessageId: row.rfc_message_id,
  };
}

function encodeCursor(row: MessageRow): string {
  return bytesToBase64Url(
    new TextEncoder().encode(JSON.stringify({ receivedAt: row.received_at, id: row.id })),
  );
}

function decodeCursor(value: string | null): { receivedAt: string; id: string } | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(value))) as {
      receivedAt?: unknown;
      id?: unknown;
    };
    if (typeof parsed.receivedAt !== 'string' || typeof parsed.id !== 'string') return null;
    if (Number.isNaN(Date.parse(parsed.receivedAt))) return null;
    return { receivedAt: parsed.receivedAt, id: parsed.id };
  } catch {
    return null;
  }
}

export function insertMailResult(
  store: IdentityStore,
  rawMessage: unknown,
): InsertMailRpcResult {
  const identity = store.identityRow();
  if (!identity) {
    return {
      ok: false,
      status: 404,
      code: 'identity_not_found',
      error: 'Identity is not initialized',
    };
  }
  const message = rawMessage as InboundMailRecord | null | undefined;
  if (
    !message ||
    typeof message !== 'object' ||
    typeof message.id !== 'string' ||
    !message.id ||
    typeof message.messageIdHash !== 'string' ||
    !message.messageIdHash ||
    message.identityId !== identity.id ||
    typeof message.fromAddress !== 'string' ||
    typeof message.toAddress !== 'string' ||
    typeof message.subject !== 'string' ||
    typeof message.receivedAt !== 'string' ||
    !message.auth ||
    typeof message.auth !== 'object' ||
    typeof message.auth.spf !== 'string' ||
    typeof message.auth.dkim !== 'string' ||
    typeof message.auth.dmarc !== 'string' ||
    typeof message.trust !== 'string' ||
    !message.trust ||
    typeof message.senderAlignment !== 'string' ||
    !message.senderAlignment ||
    !Array.isArray(message.links) ||
    typeof message.r2Key !== 'string' ||
    typeof message.size !== 'number' ||
    !Number.isFinite(message.size) ||
    message.size < 0 ||
    typeof message.snippet !== 'string' ||
    typeof message.textBody !== 'string'
  ) {
    return {
      ok: false,
      status: 400,
      code: 'invalid_mail',
      error: 'Mail record is incomplete',
    };
  }
  if (identity.status !== 'active') {
    return {
      ok: false,
      status: 409,
      code: 'alias_inactive',
      error: 'Alias is not active',
    };
  }
  const duplicate = store.db.all<MessageRow>(
    'SELECT * FROM messages WHERE message_id_hash = ?',
    message.messageIdHash,
  )[0];
  if (duplicate) {
    return {
      ok: true,
      duplicate: true,
      message: toSummary(duplicate),
      identity: store.toIdentity(identity),
    };
  }

  const now = nowIso();
  store.storage.transactionSync(() => {
    store.db.exec(
      `INSERT INTO messages (
        id, identity_id, rfc_message_id, message_id_hash, from_addr, from_name, reply_to,
        to_addr, subject, received_at, spf, dkim, dmarc, auth_json, trust, sender_alignment,
        otp_code, otp_confidence, links_json, attachments_json, r2_key, images_key, size,
        snippet, has_html, text_body, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      message.id,
      message.identityId,
      message.rfcMessageId,
      message.messageIdHash,
      message.fromAddress,
      message.fromName,
      message.replyTo,
      message.toAddress,
      message.subject,
      message.receivedAt,
      message.auth.spf,
      message.auth.dkim,
      message.auth.dmarc,
      JSON.stringify(message.auth),
      message.trust,
      message.senderAlignment,
      message.otpCode,
      message.otpConfidence,
      JSON.stringify(message.links),
      JSON.stringify(message.attachments ?? []),
      message.r2Key,
      message.imagesKey,
      message.size,
      message.snippet,
      message.hasHtml ? 1 : 0,
      message.textBody.slice(0, MAX_TEXT_BODY_CHARS),
      now,
    );
    store.db.exec(
      `UPDATE identity SET message_count = message_count + 1,
        last_received_at = CASE
          WHEN last_received_at IS NULL OR last_received_at < ? THEN ?
          ELSE last_received_at END
       WHERE id = ?`,
      message.receivedAt,
      message.receivedAt,
      identity.id,
    );
  });

  const row = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', message.id)[0];
  return {
    ok: true,
    duplicate: false,
    message: toSummary(row),
    identity: store.toIdentity(store.identityRow()),
  };
}

export function insertMail(store: IdentityStore, body: { message?: InboundMailRecord }): Response {
  const result = insertMailResult(store, body?.message);
  if (!result.ok) {
    return internalError(
      result.status ?? 400,
      result.code ?? 'invalid_mail',
      result.error ?? 'Mail record is incomplete',
    );
  }
  return internalJson(
    {
      duplicate: Boolean(result.duplicate),
      message: result.message,
      identity: result.identity,
    },
    result.duplicate ? 200 : 201,
  );
}

export function listMailResult(
  store: IdentityStore,
  options?: ListMailRpcInput | null,
): { items: MailSummaryDTO[]; nextCursor: string | null } {
  const rawLimit = options?.limit;
  const limit = Math.min(MAX_MAIL_PAGE, Math.max(1, Number(rawLimit ?? 20) || 20));
  const cursor = decodeCursor(typeof options?.cursor === 'string' ? options.cursor : null);
  const rawView = options?.view;
  const view: MailView =
    rawView === 'archived' || rawView === 'all' ? rawView : 'inbox';

  const clauses: string[] = [];
  const params: Array<string | number> = [];
  if (view === 'inbox') clauses.push('archived_at IS NULL');
  else if (view === 'archived') clauses.push('archived_at IS NOT NULL');

  if (cursor) {
    clauses.push('(received_at < ? OR (received_at = ? AND id < ?))');
    params.push(cursor.receivedAt, cursor.receivedAt, cursor.id);
  }
  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = store.db.all<MessageRow>(
    `SELECT * FROM messages ${where} ORDER BY received_at DESC, id DESC LIMIT ?`,
    ...params,
    limit + 1,
  );
  const hasMore = rows.length > limit;
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return {
    items: items.map(toSummary),
    nextCursor: hasMore && last ? encodeCursor(last) : null,
  };
}

export function listMail(
  store: IdentityStore,
  url: URL,
): { items: MailSummaryDTO[]; nextCursor: string | null } {
  return listMailResult(store, {
    limit: url.searchParams.get('limit'),
    cursor: url.searchParams.get('cursor'),
    view: url.searchParams.get('view'),
  });
}

export function getMailResult(store: IdentityStore, rawId: unknown): GetMailRpcResult {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) {
    return { ok: false, status: 400, code: 'invalid_request', error: 'Message id is required' };
  }
  const row = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  if (!row) {
    return { ok: false, status: 404, code: 'mail_not_found', error: 'Message not found' };
  }
  return { ok: true, detail: toDetail(row) };
}

export function getMail(store: IdentityStore, id: string): Response {
  const result = getMailResult(store, id);
  if (!result.ok || !result.detail) {
    return internalError(
      result.status ?? 404,
      result.code ?? 'mail_not_found',
      result.error ?? 'Message not found',
    );
  }
  return internalJson(result.detail);
}

export function latestOtp(store: IdentityStore): MailSummaryDTO | null {
  const row = store.db.all<MessageRow>(
    `SELECT * FROM messages WHERE otp_code IS NOT NULL
     ORDER BY received_at DESC, id DESC LIMIT 1`,
  )[0];
  return row ? toSummary(row) : null;
}

export function markReadResult(store: IdentityStore, rawId: unknown): MarkReadRpcResult {
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!id) {
    return { ok: false, status: 400, code: 'invalid_request', error: 'Message id is required' };
  }
  const row = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  if (!row) {
    return { ok: false, status: 404, code: 'mail_not_found', error: 'Message not found' };
  }
  store.db.exec('UPDATE messages SET read_at = COALESCE(read_at, ?) WHERE id = ?', nowIso(), id);
  const updated = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  return { ok: true, message: toSummary(updated) };
}

export function markRead(store: IdentityStore, id: string): Response {
  const result = markReadResult(store, id);
  if (!result.ok || !result.message) {
    return internalError(
      result.status ?? 404,
      result.code ?? 'mail_not_found',
      result.error ?? 'Message not found',
    );
  }
  return internalJson(result.message);
}

export function setMailArchived(
  store: IdentityStore,
  id: string,
  body: { archived?: boolean },
): Response {
  const row = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  if (!row) return internalError(404, 'mail_not_found', 'Message not found');
  const archived = body.archived !== false;
  store.db.exec(
    'UPDATE messages SET archived_at = ? WHERE id = ?',
    archived ? row.archived_at ?? nowIso() : null,
    id,
  );
  const updated = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  return internalJson(toSummary(updated));
}

export function deleteMail(store: IdentityStore, id: string): Response {
  const identity = store.identityRow();
  const row = store.db.all<MessageRow>('SELECT * FROM messages WHERE id = ?', id)[0];
  if (!row) return internalError(404, 'mail_not_found', 'Message not found');
  const r2Keys = r2KeysForRow(row);
  let stats = { messageCount: 0, lastReceivedAt: null as string | null };
  store.storage.transactionSync(() => {
    store.db.exec('DELETE FROM messages WHERE id = ?', id);
    if (identity) {
      stats = recomputeIdentityStats(store, identity.id);
    }
  });
  return internalJson({
    ok: true,
    deletedId: id,
    r2Keys,
    messageCount: stats.messageCount,
    lastReceivedAt: stats.lastReceivedAt,
  });
}

export function purgeMailBefore(
  store: IdentityStore,
  body: { cutoffIso?: string; limit?: number },
): Response {
  const cutoffIso = typeof body.cutoffIso === 'string' ? body.cutoffIso.trim() : '';
  if (!cutoffIso || Number.isNaN(Date.parse(cutoffIso))) {
    return internalError(400, 'invalid_cutoff', 'Valid ISO cutoff timestamp is required');
  }
  const limit = Math.min(500, Math.max(1, Number(body.limit ?? 200) || 200));
  const identity = store.identityRow();
  const rows = store.db.all<MessageRow>(
    'SELECT * FROM messages WHERE received_at < ? ORDER BY received_at ASC LIMIT ?',
    cutoffIso,
    limit,
  );
  if (rows.length === 0) {
    return internalJson({
      deletedCount: 0,
      deletedIds: [],
      r2Keys: [],
      messageCount: identity?.message_count ?? 0,
      lastReceivedAt: identity?.last_received_at ?? null,
    });
  }
  const deletedIds = rows.map((r) => r.id);
  const r2Keys = [...new Set(rows.flatMap((r) => r2KeysForRow(r)))];
  let stats = { messageCount: 0, lastReceivedAt: null as string | null };
  store.storage.transactionSync(() => {
    for (const id of deletedIds) {
      store.db.exec('DELETE FROM messages WHERE id = ?', id);
    }
    if (identity) {
      stats = recomputeIdentityStats(store, identity.id);
    }
  });
  return internalJson({
    deletedCount: deletedIds.length,
    deletedIds,
    r2Keys,
    messageCount: stats.messageCount,
    lastReceivedAt: stats.lastReceivedAt,
  });
}

export function traceSenders(store: IdentityStore): TraceSenderDTO[] {
  return store.db
    .all<TraceRow>(
      `SELECT from_addr, COUNT(*) AS count,
              SUM(CASE WHEN trust = 'verified' THEN 1 ELSE 0 END) AS verified_count,
              MIN(received_at) AS first_seen, MAX(received_at) AS last_seen
       FROM messages GROUP BY from_addr ORDER BY count DESC, last_seen DESC LIMIT 50`,
    )
    .map((row) => ({
      address: row.from_addr,
      count: row.count,
      verifiedCount: row.verified_count,
      firstSeenAt: row.first_seen,
      lastSeenAt: row.last_seen,
    }));
}
