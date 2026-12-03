import { isValidCipherString } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { isUuid, nowIso } from '../../lib/ids';
import { bwAttachmentR2Key } from '../../lib/r2-keys';
import { toCipherDto } from './cipher-codec';
import type { AttachmentRow, CipherRow, VaultDb } from './context';

/**
 * Encrypted Bitwarden cipher attachment metadata store in VaultDO.
 * Coordinates canonical revision bumps across `bw_attachments`, `bw_ciphers`,
 * and `native_vault_items`.
 */
export class BwAttachmentService {
  constructor(private readonly db: VaultDb) {}

  addAttachment(
    cipherId: string,
    body: {
      id?: string;
      fileName?: unknown;
      key?: unknown;
      size?: number;
      r2Key?: string;
      origin?: string;
    },
  ): Response {
    const cipher = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', cipherId);
    if (!cipher) return internalError(404, 'cipher_not_found', 'Cipher not found');
    if (!isValidCipherString(body.fileName)) {
      return internalError(400, 'invalid_cipherstring', 'Attachment fileName must be a CipherString');
    }
    if (body.key != null && !isValidCipherString(body.key)) {
      return internalError(400, 'invalid_cipherstring', 'Attachment key must be a CipherString');
    }
    const id = typeof body.id === 'string' && isUuid(body.id) ? body.id : crypto.randomUUID();
    const size = typeof body.size === 'number' && body.size >= 0 ? Math.trunc(body.size) : 0;
    const r2Key = typeof body.r2Key === 'string' ? body.r2Key : bwAttachmentR2Key(cipherId, id);
    const now = nowIso();
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `INSERT INTO bw_attachments (id, cipher_id, file_name, key, size, r2_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        id,
        cipherId,
        String(body.fileName),
        typeof body.key === 'string' ? body.key : null,
        size,
        r2Key,
        now,
      );
      this.db.sql.exec(
        'UPDATE bw_ciphers SET revision = ?, revision_date = ? WHERE id = ?',
        rev,
        now,
        cipherId,
      );
      this.db.sql.exec(
        'UPDATE native_vault_items SET revision = ?, updated_at = ? WHERE id = ?',
        rev,
        now,
        cipherId,
      );
    });
    const updated = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', cipherId);
    const attachments = this.db.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE cipher_id = ? ORDER BY created_at ASC',
      cipherId,
    );
    return internalJson(
      {
        attachmentId: id,
        r2Key,
        cipher: toCipherDto(updated ?? undefined, attachments, body.origin ?? ''),
        revision: rev,
      },
      201,
    );
  }

  getAttachment(cipherId: string, attachmentId: string): Response {
    const row = this.db.sql.one<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE id = ? AND cipher_id = ?',
      attachmentId,
      cipherId,
    );
    if (!row) return internalError(404, 'attachment_not_found', 'Attachment not found');
    return internalJson({
      id: row.id,
      cipherId: row.cipher_id,
      fileName: row.file_name,
      key: row.key,
      size: row.size,
      r2Key: row.r2_key,
    });
  }

  deleteAttachment(cipherId: string, attachmentId: string): Response {
    const row = this.db.sql.one<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE id = ? AND cipher_id = ?',
      attachmentId,
      cipherId,
    );
    if (!row) return internalError(404, 'attachment_not_found', 'Attachment not found');
    const now = nowIso();
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec('DELETE FROM bw_attachments WHERE id = ? AND cipher_id = ?', attachmentId, cipherId);
      this.db.sql.exec(
        'UPDATE bw_ciphers SET revision = ?, revision_date = ? WHERE id = ?',
        rev,
        now,
        cipherId,
      );
      this.db.sql.exec(
        'UPDATE native_vault_items SET revision = ?, updated_at = ? WHERE id = ?',
        rev,
        now,
        cipherId,
      );
    });
    return internalJson({ ok: true, r2Key: row.r2_key, revision: rev });
  }
}
