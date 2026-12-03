import type {
  BwCipherDTO,
  VaultBlobDTO,
  VaultItemDTO,
  VaultItemKind,
  VaultSyncDeltaDTO,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { isUuid, nowIso } from '../../lib/ids';
import { sanitizeVaultBlob } from '../../lib/vault-validation';
import { isRecord, toCipherDto, toNativeItemDto, validateCipherInput } from './cipher-codec';
import type {
  AttachmentRow,
  CipherRow,
  NativeItemRow,
  NativeTombstoneRow,
  VaultDb,
} from './context';

/**
 * Authoritative native zero-knowledge vault item store (F3 + N2):
 * list, incremental delta sync with tombstones, and atomic dual-write CRUD
 * coordinated with `bw_ciphers`.
 */
export class NativeVaultStore {
  constructor(private readonly db: VaultDb) {}

  private hydrateNativeRows(rows: NativeItemRow[]): VaultItemDTO[] {
    if (rows.length === 0) return [];
    const bwRows = this.db.sql.all<CipherRow>('SELECT * FROM bw_ciphers');
    const bwById = new Map(bwRows.map((c) => [c.id, c]));
    let attsByCipher: Map<string, AttachmentRow[]> | null = null;
    return rows.map((row) => {
      const bw = bwById.get(row.id);
      const isStale = row.native_stale === 1;
      let syncCipher: BwCipherDTO | null | undefined;
      if (isStale && bw) {
        if (!attsByCipher) attsByCipher = this.db.attachmentsByCipherMap();
        syncCipher = toCipherDto(bw, attsByCipher.get(bw.id) ?? [], '');
      }
      return toNativeItemDto(row, {
        bwSynced: Boolean(bw && bw.deleted_date === null),
        syncCipher,
      });
    });
  }

  listNativeItems(url: URL): { items: VaultItemDTO[]; revision: number } {
    const identityId = url.searchParams.get('identityId');
    const rows = identityId
      ? this.db.sql.all<NativeItemRow>(
          'SELECT * FROM native_vault_items WHERE identity_id = ? AND deleted_at IS NULL ORDER BY updated_at DESC',
          identityId,
        )
      : this.db.sql.all<NativeItemRow>(
          'SELECT * FROM native_vault_items WHERE deleted_at IS NULL ORDER BY updated_at DESC',
        );
    return { items: this.hydrateNativeRows(rows), revision: this.db.canonicalRevision() };
  }

  deltaNativeItems(url: URL): VaultSyncDeltaDTO {
    const identityId = url.searchParams.get('identityId');
    const includePending = !identityId || url.searchParams.get('includePending') === '1';
    const sinceRaw = Number.parseInt(url.searchParams.get('since') ?? '0', 10);
    const since = Number.isFinite(sinceRaw) && sinceRaw >= 0 ? sinceRaw : 0;
    const itemRows = identityId
      ? this.db.sql.all<NativeItemRow>(
          'SELECT * FROM native_vault_items WHERE identity_id = ? AND deleted_at IS NULL AND revision > ? ORDER BY revision ASC',
          identityId,
          since,
        )
      : this.db.sql.all<NativeItemRow>(
          'SELECT * FROM native_vault_items WHERE deleted_at IS NULL AND revision > ? ORDER BY revision ASC',
          since,
        );
    const tombRows = identityId
      ? this.db.sql.all<NativeTombstoneRow>(
          'SELECT * FROM native_vault_tombstones WHERE identity_id = ? AND revision > ? ORDER BY revision ASC',
          identityId,
          since,
        )
      : this.db.sql.all<NativeTombstoneRow>(
          'SELECT * FROM native_vault_tombstones WHERE revision > ? ORDER BY revision ASC',
          since,
        );
    let pendingSyncCiphers: Array<{ cipher: BwCipherDTO; revision: number }> | undefined;
    if (includePending) {
      const pendingRows = this.db.sql.all<CipherRow>(
        `SELECT c.* FROM bw_ciphers c
         LEFT JOIN native_vault_items n ON n.id = c.id AND n.deleted_at IS NULL
         WHERE c.deleted_date IS NULL AND c.revision > ? AND n.id IS NULL
         ORDER BY c.revision ASC`,
        since,
      );
      if (pendingRows.length > 0) {
        pendingSyncCiphers = pendingRows.map((c) => ({
          cipher: toCipherDto(c, [], ''),
          revision: c.revision,
        }));
      }
    }
    let maxRev = Math.max(since, this.db.canonicalRevision());
    for (const r of itemRows) if (r.revision > maxRev) maxRev = r.revision;
    for (const t of tombRows) if (t.revision > maxRev) maxRev = t.revision;
    return {
      revision: maxRev,
      items: this.hydrateNativeRows(itemRows),
      deletedIds: tombRows.map((t) => t.id),
      ...(pendingSyncCiphers ? { pendingSyncCiphers } : {}),
    };
  }

  nativeCounts(): Record<string, number> {
    const rows = this.db.sql.all<{ identity_id: string; count: number }>(
      'SELECT identity_id, COUNT(*) AS count FROM native_vault_items WHERE deleted_at IS NULL GROUP BY identity_id',
    );
    const out: Record<string, number> = {};
    for (const row of rows) out[row.identity_id] = row.count;
    return out;
  }

  createNativeItem(body: {
    id?: string;
    identityId?: string;
    kind?: VaultItemKind;
    blob?: VaultBlobDTO;
    syncCipher?: Record<string, unknown> | null;
    reconcileFromCipher?: boolean;
    baseRevision?: number;
  }): Response {
    const id = typeof body.id === 'string' && isUuid(body.id) ? body.id : null;
    const identityId =
      typeof body.identityId === 'string' && isUuid(body.identityId) ? body.identityId : null;
    const kind = body.kind === 'password' || body.kind === 'passkey' ? body.kind : null;
    const blob = sanitizeVaultBlob(body.blob);
    if (!id || !identityId || !kind || !blob) {
      return internalError(400, 'invalid_vault_item', 'Vault item payload is invalid');
    }
    const existing = this.db.sql.one<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE id = ? AND deleted_at IS NULL',
      id,
    );
    if (existing) return internalError(409, 'vault_item_exists', 'Vault item already exists');

    const bwExisting = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    if (body.reconcileFromCipher) {
      if (!bwExisting || bwExisting.deleted_date !== null) {
        return internalError(404, 'cipher_not_found', 'Source mobile cipher not found or deleted');
      }
      if (typeof body.baseRevision !== 'number' || body.baseRevision !== bwExisting.revision) {
        return Response.json(
          {
            error: {
              code: 'revision_conflict',
              message: `Mobile cipher changed before reconciliation (current revision ${bwExisting.revision})`,
              currentRevision: bwExisting.revision,
            },
          },
          { status: 409 },
        );
      }
    } else if (bwExisting && bwExisting.deleted_date === null) {
      return internalError(
        409,
        'vault_item_exists',
        'A mobile cipher with this ID already exists; reconcile it instead of creating a duplicate',
      );
    }

    let parsedCipher: ReturnType<typeof validateCipherInput> | null = null;
    if (!body.reconcileFromCipher && body.syncCipher !== undefined && body.syncCipher !== null) {
      if (!isRecord(body.syncCipher)) {
        return internalError(400, 'invalid_cipher', 'syncCipher must be an object');
      }
      parsedCipher = validateCipherInput(body.syncCipher);
      if (!parsedCipher.ok) return internalError(400, 'invalid_cipher', parsedCipher.error);
    }

    const now = nowIso();
    let rev = 0;
    let bwSynced = false;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `INSERT INTO native_vault_items
          (id, identity_id, kind, blob_json, revision, native_stale, deleted_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
          identity_id = excluded.identity_id,
          kind = excluded.kind,
          blob_json = excluded.blob_json,
          revision = excluded.revision,
          native_stale = 0,
          deleted_at = NULL,
          updated_at = excluded.updated_at`,
        id,
        identityId,
        kind,
        JSON.stringify(blob),
        rev,
        now,
        now,
      );
      this.db.sql.exec('DELETE FROM native_vault_tombstones WHERE id = ?', id);
      if (body.reconcileFromCipher && bwExisting) {
        this.db.sql.exec(
          'UPDATE bw_ciphers SET revision = ?, revision_date = ? WHERE id = ?',
          rev,
          now,
          id,
        );
        bwSynced = true;
      } else if (parsedCipher && parsedCipher.ok && this.db.account()) {
        this.upsertBwCipher(id, parsedCipher.value, rev, now);
        bwSynced = true;
      }
    });
    const row = this.db.sql.one<NativeItemRow>('SELECT * FROM native_vault_items WHERE id = ?', id)!;
    const count = this.db.activeNativeCountForIdentity(identityId);
    return internalJson(
      { item: this.hydrateNativeRows([row])[0]!, count, revision: rev, bwSynced },
      201,
    );
  }

  updateNativeItem(
    id: string,
    body: {
      identityId?: string;
      kind?: VaultItemKind;
      blob?: VaultBlobDTO;
      baseRevision?: number;
      syncCipher?: Record<string, unknown> | null;
      reconcileOnly?: boolean;
    },
  ): Response {
    const existing = this.db.sql.one<NativeItemRow>('SELECT * FROM native_vault_items WHERE id = ?', id);
    if (!existing) return internalError(404, 'vault_item_not_found', 'Vault item not found');
    if (body.identityId && body.identityId !== existing.identity_id) {
      return internalError(404, 'vault_item_not_found', 'Vault item does not belong to this identity');
    }
    const bwExisting = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    const currentRev = Math.max(existing.revision, bwExisting?.revision ?? 0);
    const hydratedCurrent = this.hydrateNativeRows([existing])[0]!;

    if (typeof body.baseRevision !== 'number' || !Number.isInteger(body.baseRevision)) {
      return conflictResponse(
        'precondition_required',
        'baseRevision is required when updating a vault item',
        hydratedCurrent,
        currentRev,
      );
    }
    if (existing.deleted_at !== null || body.baseRevision !== currentRev) {
      return conflictResponse(
        'revision_conflict',
        existing.deleted_at !== null
          ? 'Vault item was deleted on another device. Refresh before saving.'
          : 'Vault item was modified on another device. Refresh and merge before saving.',
        hydratedCurrent,
        currentRev,
      );
    }
    const blob = sanitizeVaultBlob(body.blob);
    if (!blob) return internalError(400, 'invalid_blob', 'Vault blob is invalid or too large');
    const kind = body.kind ?? existing.kind;
    if (kind !== 'password' && kind !== 'passkey') {
      return internalError(400, 'invalid_kind', 'Vault item kind must be password or passkey');
    }
    let parsedCipher: ReturnType<typeof validateCipherInput> | null = null;
    if (!body.reconcileOnly && body.syncCipher !== undefined && body.syncCipher !== null) {
      if (!isRecord(body.syncCipher)) {
        return internalError(400, 'invalid_cipher', 'syncCipher must be an object');
      }
      parsedCipher = validateCipherInput(body.syncCipher);
      if (!parsedCipher.ok) return internalError(400, 'invalid_cipher', parsedCipher.error);
    }

    // N2: Fail closed on bridge-less desktop edit of a mobile-synced item.
    const bwActive = Boolean(bwExisting && bwExisting.deleted_date === null && this.db.account());
    if (!body.reconcileOnly && (existing.native_stale === 1 || bwActive) && !parsedCipher) {
      return conflictResponse(
        'bridge_reconciliation_required',
        'This item is synced with your mobile vault. Unlock or link the mobile sync bridge before editing it from desktop.',
        hydratedCurrent,
        currentRev,
      );
    }

    const now = nowIso();
    let rev = currentRev;
    let bwSynced = false;
    this.db.transaction(() => {
      if (body.reconcileOnly) {
        this.db.sql.exec(
          'UPDATE native_vault_items SET kind = ?, blob_json = ?, revision = ?, native_stale = 0, updated_at = ? WHERE id = ?',
          kind,
          JSON.stringify(blob),
          currentRev,
          now,
          id,
        );
        bwSynced = Boolean(bwExisting && bwExisting.deleted_date === null);
        return;
      }
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        'UPDATE native_vault_items SET kind = ?, blob_json = ?, revision = ?, native_stale = 0, updated_at = ? WHERE id = ?',
        kind,
        JSON.stringify(blob),
        rev,
        now,
        id,
      );
      if (parsedCipher && parsedCipher.ok && this.db.account()) {
        this.upsertBwCipher(id, parsedCipher.value, rev, now);
        bwSynced = true;
      }
    });
    const updated = this.db.sql.one<NativeItemRow>('SELECT * FROM native_vault_items WHERE id = ?', id)!;
    const count = this.db.activeNativeCountForIdentity(existing.identity_id);
    return internalJson({
      item: this.hydrateNativeRows([updated])[0]!,
      count,
      revision: rev,
      bwSynced,
    });
  }

  deleteNativeItem(id: string, url: URL, body: Record<string, unknown>): Response {
    const existing = this.db.sql.one<NativeItemRow>('SELECT * FROM native_vault_items WHERE id = ?', id);
    if (!existing) return internalError(404, 'vault_item_not_found', 'Vault item not found');
    const identityId = url.searchParams.get('identityId');
    if (identityId && identityId !== existing.identity_id) {
      return internalError(404, 'vault_item_not_found', 'Vault item does not belong to this identity');
    }
    const bwExisting = this.db.sql.one<CipherRow>('SELECT * FROM bw_ciphers WHERE id = ?', id);
    const currentRev = Math.max(existing.revision, bwExisting?.revision ?? 0);
    const hydratedCurrent = this.hydrateNativeRows([existing])[0]!;

    const baseRevRaw =
      typeof body.baseRevision === 'number'
        ? body.baseRevision
        : url.searchParams.get('baseRevision')
          ? Number.parseInt(url.searchParams.get('baseRevision')!, 10)
          : NaN;
    if (!Number.isInteger(baseRevRaw)) {
      return conflictResponse(
        'precondition_required',
        'baseRevision is required when deleting a vault item',
        hydratedCurrent,
        currentRev,
      );
    }
    if (existing.deleted_at !== null || baseRevRaw !== currentRev) {
      return conflictResponse(
        'revision_conflict',
        'Vault item was modified on another device before deletion. Refresh and retry.',
        hydratedCurrent,
        currentRev,
      );
    }

    const attachments = bwExisting
      ? this.db.sql.all<AttachmentRow>('SELECT * FROM bw_attachments WHERE cipher_id = ?', id)
      : [];

    const now = nowIso();
    let rev = 0;
    let bwSynced = false;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec('DELETE FROM native_vault_items WHERE id = ?', id);
      this.db.sql.exec(
        `INSERT INTO native_vault_tombstones (id, identity_id, revision, deleted_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
        id,
        existing.identity_id,
        rev,
        now,
      );
      if (bwExisting) {
        this.db.sql.exec('DELETE FROM bw_attachments WHERE cipher_id = ?', id);
        this.db.sql.exec('DELETE FROM bw_ciphers WHERE id = ?', id);
        this.db.sql.exec(
          `INSERT INTO bw_tombstones (id, revision, deleted_at) VALUES (?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
          id,
          rev,
          now,
        );
        bwSynced = true;
      }
    });
    const count = this.db.activeNativeCountForIdentity(existing.identity_id);
    return internalJson({
      ok: true,
      count,
      revision: rev,
      bwSynced,
      removedR2Keys: attachments.map((a) => a.r2_key),
    });
  }

  private upsertBwCipher(
    id: string,
    cipher: { folderId: string | null; type: number; name: string; payload: unknown },
    rev: number,
    now: string,
  ): void {
    this.db.sql.exec(
      `INSERT INTO bw_ciphers
        (id, folder_id, type, name, payload_json, revision, revision_date, creation_date, deleted_date)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
       ON CONFLICT(id) DO UPDATE SET
        folder_id = excluded.folder_id,
        type = excluded.type,
        name = excluded.name,
        payload_json = excluded.payload_json,
        revision = excluded.revision,
        revision_date = excluded.revision_date,
        deleted_date = NULL`,
      id,
      cipher.folderId,
      cipher.type,
      cipher.name,
      JSON.stringify(cipher.payload),
      rev,
      now,
      now,
    );
    this.db.sql.exec('DELETE FROM bw_tombstones WHERE id = ?', id);
  }
}

function conflictResponse(
  code: string,
  message: string,
  currentItem: VaultItemDTO,
  currentRevision: number,
): Response {
  return Response.json(
    {
      error: {
        code,
        message,
        currentItem,
        currentRevision,
      },
    },
    { status: 409 },
  );
}
