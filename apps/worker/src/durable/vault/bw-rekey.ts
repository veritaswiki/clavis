import { isValidCipherString, type VaultBlobDTO } from '@clavis/shared';
import { internalError } from '../../lib/do';
import { validateCompleteIdSet } from './cipher-codec';
import { isRecord, validateCipherInput } from './cipher-validation';
import type {
  AccountRow,
  AttachmentRow,
  CipherPayload,
  CipherRow,
  FolderRow,
  VaultDb,
} from './context';

/**
 * Full-vault Bitwarden `rekey` batch validation and atomic SQLite update helpers (R1).
 */

export interface RekeyCipherItem {
  id: string;
  folderId: string | null;
  type: number;
  name: string;
  payload: CipherPayload;
}

export interface RekeyFolderItem {
  id: string;
  name: string;
}

export interface RekeyAttachmentItem {
  id: string;
  cipherId: string;
  fileName: string;
  key: string | null;
}

export interface ParsedRekeyBatch {
  ciphers: RekeyCipherItem[];
  folders: RekeyFolderItem[];
  attachments: RekeyAttachmentItem[];
}

export interface RekeyBatchInput {
  expectedRevision?: number;
  privateKey?: string | null;
  ciphers?: Array<Record<string, unknown>>;
  folders?: Array<{ id: string; name: string }>;
  attachments?: Array<{ cipherId: string; id: string; fileName: string; key?: string | null }>;
}

export function validateRekeyBatch(
  db: VaultDb,
  acc: AccountRow,
  body: RekeyBatchInput,
  validatedBridge: VaultBlobDTO | null | undefined,
): { ok: true; batch: ParsedRekeyBatch } | { ok: false; response: Response } {
  const currentRev = db.canonicalRevision();
  if (typeof body.expectedRevision !== 'number' || body.expectedRevision !== currentRev) {
    return {
      ok: false,
      response: internalError(
        409,
        'revision_conflict',
        `Vault revision changed during key rotation (current ${currentRev})`,
      ),
    };
  }
  if (acc.enc_private_key && !body.privateKey) {
    return {
      ok: false,
      response: internalError(
        400,
        'private_key_migration_required',
        'Re-encrypted private key must be supplied during full data-key rotation',
      ),
    };
  }
  if (db.getBridgeKey() && validatedBridge === undefined) {
    return {
      ok: false,
      response: internalError(
        400,
        'bridge_key_migration_required',
        'Re-wrapped bridgeKey (or null to clear) must be supplied during full data-key rotation',
      ),
    };
  }

  const existingCiphers = db.sql.all<CipherRow>('SELECT * FROM bw_ciphers');
  const cipherCheck = validateCompleteIdSet({
    existingIds: new Set(existingCiphers.map((c) => c.id)),
    supplied: Array.isArray(body.ciphers) ? body.ciphers : [],
    getKey: (raw) => (isRecord(raw) && typeof raw.id === 'string' ? raw.id : null),
    parseEntry: (raw, id) => {
      const parsed = validateCipherInput(raw);
      return parsed.ok
        ? { ok: true, value: { id, ...parsed.value } }
        : { ok: false, code: 'invalid_cipher', error: parsed.error };
    },
    entityLabel: 'cipher',
    incompleteMessage: 'Full key rotation must include every existing cipher atomically',
    incompleteUniqueMessage: 'Full key rotation must include every unique cipher',
    invalidCode: 'invalid_migration_cipher',
    invalidMessage: 'Unknown or missing cipher in migration batch',
  });
  if (!cipherCheck.ok) return { ok: false, response: cipherCheck.response };

  const existingFolders = db.sql.all<FolderRow>('SELECT * FROM bw_folders');
  const folderCheck = validateCompleteIdSet({
    existingIds: new Set(existingFolders.map((f) => f.id)),
    supplied: Array.isArray(body.folders) ? body.folders : [],
    getKey: (f) => (f && typeof f.id === 'string' ? f.id : null),
    parseEntry: (f, id) =>
      isValidCipherString(f.name)
        ? { ok: true, value: { id, name: f.name } }
        : { ok: false, error: 'Invalid folder in migration batch' },
    entityLabel: 'folder',
    incompleteMessage: 'Full key rotation must include every existing folder atomically',
    incompleteUniqueMessage: 'Full key rotation must include every unique folder',
    invalidCode: 'invalid_migration_folder',
    invalidMessage: 'Invalid folder in migration batch',
  });
  if (!folderCheck.ok) return { ok: false, response: folderCheck.response };

  const existingAttachments = db.sql.all<AttachmentRow>('SELECT * FROM bw_attachments');
  const attCheck = validateCompleteIdSet({
    existingIds: new Set(existingAttachments.map((a) => `${a.cipher_id}:${a.id}`)),
    supplied: Array.isArray(body.attachments) ? body.attachments : [],
    getKey: (a) => (a ? `${a.cipherId}:${a.id}` : null),
    parseEntry: (a) =>
      isValidCipherString(a.fileName) &&
      (a.key === undefined || a.key === null || isValidCipherString(a.key))
        ? { ok: true, value: { id: a.id, cipherId: a.cipherId, fileName: a.fileName, key: a.key ?? null } }
        : { ok: false, error: 'Invalid attachment in migration batch' },
    entityLabel: 'attachment',
    incompleteMessage: 'Full key rotation must include every existing attachment atomically',
    incompleteUniqueMessage: 'Full key rotation must include every unique attachment',
    invalidCode: 'invalid_migration_attachment',
    invalidMessage: 'Invalid attachment in migration batch',
  });
  if (!attCheck.ok) return { ok: false, response: attCheck.response };

  return {
    ok: true,
    batch: {
      ciphers: cipherCheck.items,
      folders: folderCheck.items,
      attachments: attCheck.items,
    },
  };
}

export function applyRekeyBatch(
  db: VaultDb,
  batch: ParsedRekeyBatch,
  nextRevision: number,
  now: string,
): void {
  for (const c of batch.ciphers) {
    db.sql.exec(
      'UPDATE bw_ciphers SET folder_id = ?, type = ?, name = ?, payload_json = ?, revision = ?, revision_date = ? WHERE id = ?',
      c.folderId,
      c.type,
      c.name,
      JSON.stringify(c.payload),
      nextRevision,
      now,
      c.id,
    );
    db.sql.exec(
      'UPDATE native_vault_items SET revision = ?, updated_at = ? WHERE id = ?',
      nextRevision,
      now,
      c.id,
    );
  }
  for (const f of batch.folders) {
    db.sql.exec(
      'UPDATE bw_folders SET name = ?, revision = ?, revision_date = ? WHERE id = ?',
      f.name,
      nextRevision,
      now,
      f.id,
    );
  }
  for (const a of batch.attachments) {
    db.sql.exec(
      'UPDATE bw_attachments SET file_name = ?, key = ? WHERE id = ? AND cipher_id = ?',
      a.fileName,
      a.key,
      a.id,
      a.cipherId,
    );
  }
}
