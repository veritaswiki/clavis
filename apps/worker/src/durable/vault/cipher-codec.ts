import {
  formatBytes,
  type BwAttachmentDTO,
  type BwCipherDTO,
  type BwFolderDTO,
  type VaultBlobDTO,
  type VaultItemDTO,
} from '@clavis/shared';
import { internalError } from '../../lib/do';
import type {
  AttachmentRow,
  CipherPayload,
  CipherRow,
  FolderRow,
  NativeItemRow,
} from './context';

/**
 * Pure optimistic-concurrency precondition checks, atomic ID-set migration
 * validation, and Bitwarden/native DTO serialization helpers for VaultDO.
 */

export interface CompleteIdSetOptions<TInput, TOutput> {
  existingIds: ReadonlySet<string>;
  supplied: readonly TInput[];
  getKey: (entry: TInput) => string | null;
  parseEntry: (
    entry: TInput,
    key: string,
  ) => { ok: true; value: TOutput } | { ok: false; code?: string; error: string };
  entityLabel: string;
  incompleteMessage: string;
  incompleteUniqueMessage: string;
  invalidCode: string;
  invalidMessage: string;
}

/**
 * Validate that an atomic migration/rekey batch covers every existing ID exactly once
 * with zero missing, unknown, or duplicate entries.
 */
export function validateCompleteIdSet<TInput, TOutput>(
  opts: CompleteIdSetOptions<TInput, TOutput>,
): { ok: true; items: TOutput[] } | { ok: false; response: Response } {
  if (opts.supplied.length !== opts.existingIds.size) {
    return {
      ok: false,
      response: internalError(409, 'incomplete_migration', opts.incompleteMessage),
    };
  }
  const seen = new Set<string>();
  const items: TOutput[] = [];
  for (const entry of opts.supplied) {
    const key = opts.getKey(entry);
    if (!key || !opts.existingIds.has(key)) {
      return {
        ok: false,
        response: internalError(400, opts.invalidCode, opts.invalidMessage),
      };
    }
    if (seen.has(key)) {
      return {
        ok: false,
        response: internalError(
          400,
          'duplicate_migration_id',
          `Duplicate ${opts.entityLabel} ID in migration batch: ${key}`,
        ),
      };
    }
    seen.add(key);
    const parsed = opts.parseEntry(entry, key);
    if (!parsed.ok) {
      return {
        ok: false,
        response: internalError(400, parsed.code ?? opts.invalidCode, parsed.error),
      };
    }
    items.push(parsed.value);
  }
  if (seen.size !== opts.existingIds.size) {
    return {
      ok: false,
      response: internalError(409, 'incomplete_migration', opts.incompleteUniqueMessage),
    };
  }
  return { ok: true, items };
}

export function checkCipherPrecondition(
  existing: CipherRow,
  body: Record<string, unknown>,
  url: URL,
  requirePrecondition = true,
): Response | null {
  const baseRevBody =
    typeof body.baseRevision === 'number' && Number.isInteger(body.baseRevision)
      ? body.baseRevision
      : null;
  const baseRevQuery = url.searchParams.get('baseRevision');
  const baseRev =
    baseRevBody ??
    (baseRevQuery && /^-?\d+$/.test(baseRevQuery) ? Number.parseInt(baseRevQuery, 10) : null);

  const lastKnownBody =
    typeof body.lastKnownRevisionDate === 'string' && body.lastKnownRevisionDate.trim()
      ? body.lastKnownRevisionDate.trim()
      : null;
  const lastKnownQuery = url.searchParams.get('lastKnownRevisionDate')?.trim() || null;
  const lastKnown = lastKnownBody ?? lastKnownQuery;

  if (requirePrecondition && baseRev === null && lastKnown === null) {
    return Response.json(
      {
        error: {
          code: 'precondition_required',
          message: 'Provide lastKnownRevisionDate or baseRevision when modifying a cipher',
          currentRevision: existing.revision,
          currentRevisionDate: existing.revision_date,
        },
      },
      { status: 409 },
    );
  }

  if (baseRev !== null && baseRev !== existing.revision) {
    return Response.json(
      {
        error: {
          code: 'revision_conflict',
          message: `Cipher was modified at revision ${existing.revision} (expected ${baseRev})`,
          currentRevision: existing.revision,
          currentRevisionDate: existing.revision_date,
        },
      },
      { status: 409 },
    );
  }

  if (lastKnown !== null) {
    const suppliedMs = Date.parse(lastKnown);
    const existingMs = Date.parse(existing.revision_date);
    const matches =
      Number.isFinite(suppliedMs) && Number.isFinite(existingMs)
        ? suppliedMs === existingMs
        : lastKnown === existing.revision_date;
    if (!matches) {
      return Response.json(
        {
          error: {
            code: 'revision_conflict',
            message: `Cipher revision date changed (current ${existing.revision_date}, expected ${lastKnown})`,
            currentRevision: existing.revision,
            currentRevisionDate: existing.revision_date,
          },
        },
        { status: 409 },
      );
    }
  }

  return null;
}

export function toFolderDto(row: FolderRow | undefined): BwFolderDTO {
  if (!row) throw new Error('Missing folder row');
  return {
    id: row.id,
    name: row.name,
    revisionDate: row.revision_date,
    object: 'folder',
  };
}

export function toAttachmentDto(row: AttachmentRow, origin: string): BwAttachmentDTO {
  return {
    id: row.id,
    url: origin
      ? `${origin}/api/ciphers/${encodeURIComponent(row.cipher_id)}/attachment/${encodeURIComponent(row.id)}`
      : null,
    fileName: row.file_name,
    size: String(row.size),
    sizeName: formatBytes(row.size),
    key: row.key,
    object: 'attachment',
  };
}

export function toCipherDto(
  row: CipherRow | undefined,
  attachments: AttachmentRow[],
  origin: string,
): BwCipherDTO {
  if (!row) throw new Error('Missing cipher row');
  const payload = JSON.parse(row.payload_json) as CipherPayload;
  return {
    id: row.id,
    organizationId: null,
    folderId: row.folder_id,
    type: row.type,
    name: row.name,
    notes: payload.notes,
    favorite: payload.favorite,
    reprompt: payload.reprompt,
    key: payload.key ?? null,
    login: payload.login,
    secureNote: payload.secureNote,
    card: payload.card,
    identity: payload.identity,
    sshKey: payload.sshKey ?? null,
    fields: payload.fields,
    passwordHistory: payload.passwordHistory,
    attachments: attachments.length > 0 ? attachments.map((a) => toAttachmentDto(a, origin)) : null,
    organizationUseTotp: false,
    edit: true,
    viewPassword: true,
    revisionDate: row.revision_date,
    creationDate: row.creation_date,
    deletedDate: row.deleted_date,
    collectionIds: [],
    object: 'cipherDetails',
    clavisRevision: row.revision,
  };
}

export function toNativeItemDto(
  row: NativeItemRow | undefined,
  extra?: { bwSynced?: boolean; syncCipher?: BwCipherDTO | null },
): VaultItemDTO {
  if (!row) throw new Error('Missing native vault item row');
  return {
    id: row.id,
    identityId: row.identity_id,
    kind: row.kind,
    blob: JSON.parse(row.blob_json) as VaultBlobDTO,
    revision: row.revision,
    ...(row.native_stale === 1 ? { nativeStale: true } : {}),
    ...(extra?.bwSynced !== undefined ? { bwSynced: extra.bwSynced } : {}),
    ...(extra?.syncCipher !== undefined ? { syncCipher: extra.syncCipher } : {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
