import type { MailDraftDTO, MailDraftStatus } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import type { MailDraftRpcResult } from '../rpc-contracts';
import { toMailDraftDto, type MailDraftRow } from './types';

/**
 * Mail draft lifecycle storage for GatewayDO (`mail.draft` MCP tool + Owner Console).
 */
export class MailDraftStore {
  constructor(private readonly sql: DoSql) {}

  listDraftsResult(statusFilter?: string | null): { items: MailDraftDTO[] } {
    const rows =
      statusFilter === 'draft' || statusFilter === 'sent' || statusFilter === 'discarded'
        ? this.sql.all<MailDraftRow>(
            'SELECT * FROM mail_drafts WHERE status = ? ORDER BY updated_at DESC, created_at DESC LIMIT 100',
            statusFilter,
          )
        : this.sql.all<MailDraftRow>(
            'SELECT * FROM mail_drafts ORDER BY updated_at DESC, created_at DESC LIMIT 100',
          );
    return { items: rows.map(toMailDraftDto) };
  }

  listDrafts(statusFilter: string | null): Response {
    return internalJson(this.listDraftsResult(statusFilter));
  }

  getDraftResult(rawId: unknown): MailDraftRpcResult {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const row = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!row) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    return { ok: true, draft: toMailDraftDto(row) };
  }

  getDraft(id: string): Response {
    const res = this.getDraftResult(id);
    if (!res.ok || !res.draft) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'draft_not_found',
        res.error ?? 'Mail draft not found',
      );
    }
    return internalJson(res.draft);
  }

  createDraftResult(rawBody: unknown): MailDraftRpcResult {
    const input = (rawBody && typeof rawBody === 'object' ? rawBody : null) as {
      agentId?: unknown;
      identityId?: unknown;
      toAddress?: unknown;
      subject?: unknown;
      body?: unknown;
    } | null;
    const identityId = typeof input?.identityId === 'string' ? input.identityId.trim() : '';
    const toAddress = typeof input?.toAddress === 'string' ? input.toAddress.trim() : '';
    const subject = typeof input?.subject === 'string' ? input.subject.trim() : '';
    if (!identityId || !toAddress || !subject) {
      return { ok: false, status: 400, code: 'invalid_draft', error: 'Mail draft fields are required' };
    }
    const id = crypto.randomUUID();
    const now = nowIso();
    this.sql.exec(
      `INSERT INTO mail_drafts (
        id, agent_id, identity_id, to_address, subject, body,
        status, sent_via, sent_at, send_error, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'draft', NULL, NULL, NULL, ?, ?)`,
      id,
      typeof input?.agentId === 'string' && input.agentId ? input.agentId : 'owner-console',
      identityId,
      toAddress,
      subject,
      typeof input?.body === 'string' ? input.body : '',
      now,
      now,
    );
    const row = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id)!;
    return { ok: true, draft: toMailDraftDto(row) };
  }

  createDraft(body: unknown): Response {
    const res = this.createDraftResult(body);
    if (!res.ok || !res.draft) {
      return internalError(
        res.status ?? 400,
        res.code ?? 'invalid_draft',
        res.error ?? 'Mail draft fields are required',
      );
    }
    return internalJson(res.draft, 201);
  }

  updateDraftResult(rawId: unknown, rawBody: unknown): MailDraftRpcResult {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const existing = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!existing) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const input = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
      identityId?: string;
      toAddress?: string;
      subject?: string;
      body?: string;
      status?: MailDraftStatus;
    };
    const now = nowIso();
    this.sql.exec(
      `UPDATE mail_drafts
       SET identity_id = ?, to_address = ?, subject = ?, body = ?, status = ?, updated_at = ?
       WHERE id = ?`,
      input.identityId ?? existing.identity_id,
      input.toAddress !== undefined ? input.toAddress.trim() : existing.to_address,
      input.subject !== undefined ? input.subject.trim() : existing.subject,
      input.body !== undefined ? input.body : existing.body,
      input.status ?? existing.status ?? 'draft',
      now,
      id,
    );
    const updated = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id)!;
    return { ok: true, draft: toMailDraftDto(updated) };
  }

  updateDraft(id: string, body: unknown): Response {
    const res = this.updateDraftResult(id, body);
    if (!res.ok || !res.draft) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'draft_not_found',
        res.error ?? 'Mail draft not found',
      );
    }
    return internalJson(res.draft);
  }

  deleteDraftResult(rawId: unknown): { ok: boolean; status?: 404; code?: string; error?: string } {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const existing = this.sql.one<MailDraftRow>('SELECT id FROM mail_drafts WHERE id = ?', id);
    if (!existing) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    this.sql.exec('DELETE FROM mail_drafts WHERE id = ?', id);
    return { ok: true };
  }

  deleteDraft(id: string): Response {
    const res = this.deleteDraftResult(id);
    if (!res.ok) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'draft_not_found',
        res.error ?? 'Mail draft not found',
      );
    }
    return internalJson({ ok: true });
  }

  recordSendStatusResult(rawId: unknown, rawBody: unknown): MailDraftRpcResult {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const existing = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!existing) return { ok: false, status: 404, code: 'draft_not_found', error: 'Mail draft not found' };
    const input = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
      ok?: unknown;
      sentVia?: unknown;
      error?: unknown;
    };
    const now = nowIso();
    if (input.ok === true) {
      this.sql.exec(
        `UPDATE mail_drafts
         SET status = 'sent', sent_via = ?, sent_at = ?, send_error = NULL, updated_at = ?
         WHERE id = ?`,
        typeof input.sentVia === 'string' && input.sentVia ? input.sentVia : 'manual',
        now,
        now,
        id,
      );
    } else {
      const errMsg =
        typeof input.error === 'string' && input.error ? input.error : 'Failed to send mail draft';
      this.sql.exec(
        `UPDATE mail_drafts SET send_error = ?, updated_at = ? WHERE id = ?`,
        errMsg.slice(0, 400),
        now,
        id,
      );
    }
    const updated = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id)!;
    return { ok: true, draft: toMailDraftDto(updated) };
  }

  recordSendStatus(id: string, body: unknown): Response {
    const res = this.recordSendStatusResult(id, body);
    if (!res.ok || !res.draft) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'draft_not_found',
        res.error ?? 'Mail draft not found',
      );
    }
    return internalJson(res.draft);
  }
}
