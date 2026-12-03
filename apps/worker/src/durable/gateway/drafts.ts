import type { MailDraftStatus } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import { toMailDraftDto, type MailDraftRow } from './types';

/**
 * Mail draft lifecycle storage for GatewayDO (`mail.draft` MCP tool + Owner Console).
 */
export class MailDraftStore {
  constructor(private readonly sql: DoSql) {}

  listDrafts(statusFilter: string | null): Response {
    const rows =
      statusFilter === 'draft' || statusFilter === 'sent' || statusFilter === 'discarded'
        ? this.sql.all<MailDraftRow>(
            'SELECT * FROM mail_drafts WHERE status = ? ORDER BY updated_at DESC, created_at DESC LIMIT 100',
            statusFilter,
          )
        : this.sql.all<MailDraftRow>(
            'SELECT * FROM mail_drafts ORDER BY updated_at DESC, created_at DESC LIMIT 100',
          );
    return internalJson({ items: rows.map(toMailDraftDto) });
  }

  getDraft(id: string): Response {
    const row = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!row) return internalError(404, 'draft_not_found', 'Mail draft not found');
    return internalJson(toMailDraftDto(row));
  }

  createDraft(body: unknown): Response {
    const input = body as {
      agentId?: string;
      identityId: string;
      toAddress: string;
      subject: string;
      body?: string;
    };
    const id = crypto.randomUUID();
    const now = nowIso();
    this.sql.exec(
      `INSERT INTO mail_drafts (
        id, agent_id, identity_id, to_address, subject, body,
        status, sent_via, sent_at, send_error, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'draft', NULL, NULL, NULL, ?, ?)`,
      id,
      input.agentId ?? 'owner-console',
      input.identityId,
      input.toAddress.trim(),
      input.subject.trim(),
      input.body ?? '',
      now,
      now,
    );
    const row = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id)!;
    return internalJson(toMailDraftDto(row), 201);
  }

  updateDraft(id: string, body: unknown): Response {
    const existing = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!existing) return internalError(404, 'draft_not_found', 'Mail draft not found');
    const input = body as {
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
    return internalJson(toMailDraftDto(updated));
  }

  deleteDraft(id: string): Response {
    const existing = this.sql.one<MailDraftRow>('SELECT id FROM mail_drafts WHERE id = ?', id);
    if (!existing) return internalError(404, 'draft_not_found', 'Mail draft not found');
    this.sql.exec('DELETE FROM mail_drafts WHERE id = ?', id);
    return internalJson({ ok: true });
  }

  recordSendStatus(id: string, body: unknown): Response {
    const existing = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id);
    if (!existing) return internalError(404, 'draft_not_found', 'Mail draft not found');
    const input = body as {
      ok: boolean;
      sentVia?: string | null;
      error?: string | null;
    };
    const now = nowIso();
    if (input.ok) {
      this.sql.exec(
        `UPDATE mail_drafts
         SET status = 'sent', sent_via = ?, sent_at = ?, send_error = NULL, updated_at = ?
         WHERE id = ?`,
        input.sentVia ?? 'manual',
        now,
        now,
        id,
      );
    } else {
      this.sql.exec(
        `UPDATE mail_drafts SET send_error = ?, updated_at = ? WHERE id = ?`,
        (input.error ?? 'Failed to send mail draft').slice(0, 400),
        now,
        id,
      );
    }
    const updated = this.sql.one<MailDraftRow>('SELECT * FROM mail_drafts WHERE id = ?', id)!;
    return internalJson(toMailDraftDto(updated));
  }
}
