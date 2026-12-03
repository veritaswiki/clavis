import {
  isValidCipherString,
  type BwCipherDTO,
  type BwFolderDTO,
  type BwProfileDTO,
  type BwSyncResponse,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { isUuid, nowIso } from '../../lib/ids';
import { bwAttachmentR2Key } from '../../lib/r2-keys';
import {
  checkCipherPrecondition,
  toCipherDto,
  toFolderDto,
  validateCipherInput,
} from './cipher-codec';
import type {
  AttachmentRow,
  CipherRow,
  FolderRow,
  NativeItemRow,
  VaultDb,
} from './context';

/**
 * Bitwarden-compatible sync, folders, ciphers, and encrypted attachment CRUD.
 * Coordinates atomically with linked `native_vault_items` rows in the shared
 * VaultDO SQLite database to preserve single-writer revision invariants (F3).
 */
export class BwStoreService {
  constructor(private readonly db: VaultDb) {}

  revisionInfo(): Response {
    const acc = this.db.account();
    if (!acc) return internalError(404, 'vault_not_configured', 'Vault not configured');
    return internalJson({
      revision: acc.revision,
      revisionDateMs: Date.parse(acc.updated_at),
      updatedAt: acc.updated_at,
    });
  }

  sync(url: URL): Response {
    const acc = this.db.account();
    if (!acc) return internalError(404, 'vault_not_configured', 'Vault not configured');
    const origin = url.searchParams.get('origin') ?? '';
    const profile: BwProfileDTO = {
      id: acc.user_id,
      name: acc.name,
      email: acc.email,
      emailVerified: true,
      premium: true,
      masterPasswordHint: null,
      culture: 'en-US',
      twoFactorEnabled: false,
      key: acc.enc_key,
      privateKey: acc.enc_private_key,
      securityStamp: acc.security_stamp,
      forcePasswordReset: false,
      usesKeyConnector: false,
      organizations: [],
      object: 'profile',
    };
    const payload: BwSyncResponse = {
      profile,
      folders: this.listFolders(),
      collections: [],
      ciphers: this.listCiphersWithOrigin(origin),
      domains: {
        equivalentDomains: [],
        globalEquivalentDomains: [],
        object: 'domains',
      },
      policies: [],
      sends: [],
      object: 'sync',
    };
    return internalJson({ sync: payload, revision: acc.revision, updatedAt: acc.updated_at });
  }

  // ---------------------------------------------------------------- folders

  listFolders(): BwFolderDTO[] {
    return this.db.sql.all<FolderRow>('SELECT * FROM bw_folders ORDER BY created_at ASC').map(toFolderDto);
  }

  getFolder(id: string): Response {
    const row = this.db.sql.one<FolderRow>('SELECT * FROM bw_folders WHERE id = ?', id);
    if (!row) return internalError(404, 'folder_not_found', 'Folder not found');
    return internalJson(toFolderDto(row));
  }

  createFolder(body: { name?: unknown }): Response {
    if (!isValidCipherString(body.name)) {
      return internalError(400, 'invalid_cipherstring', 'Folder name must be a valid CipherString');
    }
    const id = crypto.randomUUID();
    const now = nowIso();
    const rev = this.db.bumpCanonicalRevision(now);
    this.db.sql.exec(
      'INSERT INTO bw_folders (id, name, revision, revision_date, created_at) VALUES (?, ?, ?, ?, ?)',
      id,
      body.name,
      rev,
      now,
      now,
    );
    const row = this.db.sql.one<FolderRow>('SELECT * FROM bw_folders WHERE id = ?', id);
    return internalJson({ folder: toFolderDto(row ?? undefined), revision: rev }, 201);
  }

  updateFolder(id: string, body: { name?: unknown }): Response {
    const existing = this.db.sql.one<FolderRow>('SELECT * FROM bw_folders WHERE id = ?', id);
    if (!existing) return internalError(404, 'folder_not_found', 'Folder not found');
    if (!isValidCipherString(body.name)) {
      return internalError(400, 'invalid_cipherstring', 'Folder name must be a valid CipherString');
    }
    const now = nowIso();
    const rev = this.db.bumpCanonicalRevision(now);
    this.db.sql.exec(
      'UPDATE bw_folders SET name = ?, revision = ?, revision_date = ? WHERE id = ?',
      body.name,
      rev,
      now,
      id,
    );
    const updated = this.db.sql.one<FolderRow>('SELECT * FROM bw_folders WHERE id = ?', id);
    return internalJson({ folder: toFolderDto(updated ?? undefined), revision: rev });
  }

  deleteFolder(id: string): Response {
    const existing = this.db.sql.one<FolderRow>('SELECT * FROM bw_folders WHERE id = ?', id);
    if (!existing) return internalError(404, 'folder_not_found', 'Folder not found');
    const now = nowIso();
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec('UPDATE bw_ciphers SET folder_id = NULL WHERE folder_id = ?', id);
      this.db.sql.exec('DELETE FROM bw_folders WHERE id = ?', id);
    });
    return internalJson({ ok: true, revision: rev });
  }

  // ---------------------------------------------------------------- ciphers

  listCiphers(url: URL): { data: BwCipherDTO[]; revision: number } {
    const origin = url.searchParams.get('origin') ?? '';
    const acc = this.db.account();
    return {
      data: this.listCiphersWithOrigin(origin),
      revision: acc?.revision ?? 0,
    };
  }

  private listCiphersWithOrigin(origin: string): BwCipherDTO[] {
    const rows = this.db.sql.all<CipherRow>('SELECT * FROM bw_ciphers ORDER BY revision_date DESC');
    const byCipher = this.db.attachmentsByCipherMap();
    return rows.map((row) => toCipherDto(row, byCipher.get(row.id) ?? [], origin));
  }

  getCipher(id: string, url: URL): Response {
    const row = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (!row) return internalError(404, 'cipher_not_found', 'Cipher not found');
    const attachments = this.db.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE cipher_id = ? ORDER BY created_at ASC',
      id,
    );
    return internalJson(toCipherDto(row, attachments, url.searchParams.get('origin') ?? ''));
  }

  createCipher(body: Record<string, unknown>): Response {
    const parsed = validateCipherInput(body);
    if (!parsed.ok) return internalError(400, 'invalid_cipher', parsed.error);
    const id = typeof body.id === 'string' && isUuid(body.id) ? body.id : crypto.randomUUID();
    const existing = this.db.sql.one<{ id: string }>('SELECT id FROM bw_ciphers WHERE id = ?', id);
    if (existing) return internalError(409, 'cipher_exists', 'Cipher already exists');

    if (parsed.value.folderId) {
      const folder = this.db.sql.one<{ id: string }>(
        'SELECT id FROM bw_folders WHERE id = ?',
        parsed.value.folderId,
      );
      if (!folder) return internalError(400, 'folder_not_found', 'Folder does not exist');
    }

    const now = nowIso();
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `INSERT INTO bw_ciphers
          (id, folder_id, type, name, payload_json, revision, revision_date, creation_date, deleted_date)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
        id,
        parsed.value.folderId,
        parsed.value.type,
        parsed.value.name,
        JSON.stringify(parsed.value.payload),
        rev,
        now,
        now,
      );
      this.db.sql.exec('DELETE FROM bw_tombstones WHERE id = ?', id);
    });
    const row = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    const origin = typeof body.origin === 'string' ? body.origin : '';
    return internalJson({ cipher: toCipherDto(row ?? undefined, [], origin), revision: rev }, 201);
  }

  updateCipher(id: string, body: Record<string, unknown>, url: URL): Response {
    const existing = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (!existing) return internalError(404, 'cipher_not_found', 'Cipher not found');

    const linkedNative = this.db.sql.one<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE id = ?',
      id,
    );
    const effectiveRev = Math.max(existing.revision, linkedNative?.revision ?? 0);
    const precondError = checkCipherPrecondition(
      { ...existing, revision: effectiveRev },
      body,
      url,
      true,
    );
    if (precondError) return precondError;

    const parsed = validateCipherInput(body);
    if (!parsed.ok) return internalError(400, 'invalid_cipher', parsed.error);

    if (parsed.value.folderId) {
      const folder = this.db.sql.one<{ id: string }>(
        'SELECT id FROM bw_folders WHERE id = ?',
        parsed.value.folderId,
      );
      if (!folder) return internalError(400, 'folder_not_found', 'Folder does not exist');
    }

    const now = nowIso();
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `UPDATE bw_ciphers
         SET folder_id = ?, type = ?, name = ?, payload_json = ?, revision = ?, revision_date = ?
         WHERE id = ?`,
        parsed.value.folderId,
        parsed.value.type,
        parsed.value.name,
        JSON.stringify(parsed.value.payload),
        rev,
        now,
        id,
      );
      if (linkedNative) {
        this.db.sql.exec(
          `UPDATE native_vault_items
           SET revision = ?, native_stale = 1, updated_at = ?
           WHERE id = ?`,
          rev,
          now,
          id,
        );
      }
    });
    const updated = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    const attachments = this.db.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE cipher_id = ? ORDER BY created_at ASC',
      id,
    );
    const origin = typeof body.origin === 'string' ? body.origin : '';
    return internalJson({ cipher: toCipherDto(updated ?? undefined, attachments, origin), revision: rev });
  }

  softDeleteCipher(id: string, url: URL, body: Record<string, unknown>): Response {
    const existing = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (!existing) return internalError(404, 'cipher_not_found', 'Cipher not found');
    const linkedNative = this.db.sql.one<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE id = ?',
      id,
    );
    const effectiveRev = Math.max(existing.revision, linkedNative?.revision ?? 0);
    const precondError = checkCipherPrecondition(
      { ...existing, revision: effectiveRev },
      body,
      url,
      true,
    );
    if (precondError) return precondError;
    const now = nowIso();
    let rev = 0;
    let affectedIdentityId: string | null = null;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        'UPDATE bw_ciphers SET deleted_date = ?, revision = ?, revision_date = ? WHERE id = ?',
        now,
        rev,
        now,
        id,
      );
      if (linkedNative) {
        affectedIdentityId = linkedNative.identity_id;
        this.db.sql.exec(
          'UPDATE native_vault_items SET deleted_at = ?, revision = ?, native_stale = 1, updated_at = ? WHERE id = ?',
          now,
          rev,
          now,
          id,
        );
        this.db.sql.exec(
          `INSERT INTO native_vault_tombstones (id, identity_id, revision, deleted_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
          id,
          linkedNative.identity_id,
          rev,
          now,
        );
      }
    });
    const nativeCount = affectedIdentityId
      ? this.db.activeNativeCountForIdentity(affectedIdentityId)
      : null;
    return internalJson({ ok: true, revision: rev, affectedIdentityId, nativeCount });
  }

  restoreCipher(id: string, url: URL, body: Record<string, unknown>): Response {
    const existing = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (!existing) return internalError(404, 'cipher_not_found', 'Cipher not found');
    const linkedNative = this.db.sql.one<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE id = ?',
      id,
    );
    const effectiveRev = Math.max(existing.revision, linkedNative?.revision ?? 0);
    const precondError = checkCipherPrecondition(
      { ...existing, revision: effectiveRev },
      body,
      url,
      true,
    );
    if (precondError) return precondError;
    const now = nowIso();
    let rev = 0;
    let affectedIdentityId: string | null = null;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        'UPDATE bw_ciphers SET deleted_date = NULL, revision = ?, revision_date = ? WHERE id = ?',
        rev,
        now,
        id,
      );
      if (linkedNative) {
        affectedIdentityId = linkedNative.identity_id;
        this.db.sql.exec(
          'UPDATE native_vault_items SET deleted_at = NULL, revision = ?, native_stale = 1, updated_at = ? WHERE id = ?',
          rev,
          now,
          id,
        );
        this.db.sql.exec('DELETE FROM native_vault_tombstones WHERE id = ?', id);
      }
    });
    const updated = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    const attachments = this.db.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE cipher_id = ? ORDER BY created_at ASC',
      id,
    );
    const nativeCount = affectedIdentityId
      ? this.db.activeNativeCountForIdentity(affectedIdentityId)
      : null;
    const origin = typeof body.origin === 'string' ? body.origin : '';
    return internalJson({
      cipher: toCipherDto(updated ?? undefined, attachments, origin),
      revision: rev,
      affectedIdentityId,
      nativeCount,
    });
  }

  hardDeleteCipher(id: string, url: URL, body: Record<string, unknown>): Response {
    const existing = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (!existing) return internalError(404, 'cipher_not_found', 'Cipher not found');
    const linkedNative = this.db.sql.one<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE id = ?',
      id,
    );
    const effectiveRev = Math.max(existing.revision, linkedNative?.revision ?? 0);
    const precondError = checkCipherPrecondition(
      { ...existing, revision: effectiveRev },
      body,
      url,
      true,
    );
    if (precondError) return precondError;
    const attachments = this.db.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments WHERE cipher_id = ?',
      id,
    );
    const now = nowIso();
    let rev = 0;
    let affectedIdentityId: string | null = null;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec('DELETE FROM bw_attachments WHERE cipher_id = ?', id);
      this.db.sql.exec('DELETE FROM bw_ciphers WHERE id = ?', id);
      this.db.sql.exec(
        `INSERT INTO bw_tombstones (id, revision, deleted_at) VALUES (?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
        id,
        rev,
        now,
      );
      if (linkedNative) {
        affectedIdentityId = linkedNative.identity_id;
        this.db.sql.exec('DELETE FROM native_vault_items WHERE id = ?', id);
        this.db.sql.exec(
          `INSERT INTO native_vault_tombstones (id, identity_id, revision, deleted_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
          id,
          linkedNative.identity_id,
          rev,
          now,
        );
      }
    });
    const nativeCount = affectedIdentityId
      ? this.db.activeNativeCountForIdentity(affectedIdentityId)
      : null;
    return internalJson({
      ok: true,
      revision: rev,
      removedR2Keys: attachments.map((a) => a.r2_key),
      affectedIdentityId,
      nativeCount,
    });
  }

  // ---------------------------------------------------------------- attachments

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
