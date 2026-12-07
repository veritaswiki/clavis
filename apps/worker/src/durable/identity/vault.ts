import type { AliasStatus, IdentityDTO, VaultBlobDTO, VaultItemDTO, VaultItemKind } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { isUuid, nowIso } from '../../lib/ids';
import { sanitizeVaultBlob } from '../../lib/vault-validation';

export interface IdentityRow {
  id: string;
  label: string;
  site: string;
  origin: string;
  registrable_domain: string;
  alias: string;
  status: AliasStatus;
  created_at: string;
  updated_at: string;
  message_count: number;
  last_received_at: string | null;
}

export interface IdentityStore {
  readonly db: DoSql;
  readonly storage: DurableObjectStorage;
  identityRow(): IdentityRow | null;
  toIdentity(row: IdentityRow | null): IdentityDTO;
  vaultCount(): number;
}

interface VaultRow {
  id: string;
  kind: VaultItemKind;
  blob_json: string;
  revision: number;
  created_at: string;
  updated_at: string;
}

interface TombstoneRow {
  id: string;
  revision: number;
  deleted_at: string;
}

function toVaultItem(identityId: string, row: VaultRow | undefined): VaultItemDTO {
  if (!row) throw new Error('Vault row missing');
  return {
    id: row.id,
    identityId,
    kind: row.kind,
    blob: JSON.parse(row.blob_json) as VaultBlobDTO,
    revision: row.revision ?? 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function exportLegacyVault(store: IdentityStore): {
  identityId: string | null;
  items: VaultItemDTO[];
  tombstones: Array<{ id: string; revision: number; deletedAt: string }>;
} {
  const identity = store.identityRow();
  if (!identity) return { identityId: null, items: [], tombstones: [] };
  const items = store.db
    .all<VaultRow>('SELECT * FROM vault_items ORDER BY revision ASC, created_at ASC')
    .map((row) => toVaultItem(identity.id, row));
  const tombstones = store.db
    .all<TombstoneRow>('SELECT * FROM vault_tombstones ORDER BY revision ASC')
    .map((row) => ({
      id: row.id,
      revision: row.revision,
      deletedAt: row.deleted_at,
    }));
  return { identityId: identity.id, items, tombstones };
}

export function createVaultItem(
  store: IdentityStore,
  body: {
    id?: string;
    kind?: VaultItemKind;
    blob?: VaultBlobDTO;
    revision?: number;
  },
): Response {
  const identity = store.identityRow();
  if (!identity) return internalError(404, 'identity_not_found', 'Identity is not initialized');
  const id = typeof body.id === 'string' ? body.id : '';
  if (!isUuid(id)) return internalError(400, 'invalid_item_id', 'Vault item id must be a UUID');
  const kind = body.kind;
  if (kind !== 'password' && kind !== 'passkey') {
    return internalError(400, 'invalid_kind', 'Vault item kind must be password or passkey');
  }
  const blob = sanitizeVaultBlob(body.blob);
  if (!blob) return internalError(400, 'invalid_blob', 'Vault blob is invalid or too large');
  const revision =
    typeof body.revision === 'number' && Number.isInteger(body.revision) && body.revision > 0
      ? body.revision
      : 1;
  const blobJson = JSON.stringify(blob);
  const result = store.storage.transactionSync(() => {
    const existing = store.db.all<{ id: string }>('SELECT id FROM vault_items WHERE id = ?', id)[0];
    if (existing) return null;
    const now = nowIso();
    store.db.exec(
      'INSERT INTO vault_items (id, kind, blob_json, revision, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      id,
      kind,
      blobJson,
      revision,
      now,
      now,
    );
    store.db.exec('DELETE FROM vault_tombstones WHERE id = ?', id);
    const row = store.db.all<VaultRow>('SELECT * FROM vault_items WHERE id = ?', id)[0];
    return { item: toVaultItem(identity.id, row), count: store.vaultCount() };
  });
  if (!result) return internalError(409, 'vault_item_exists', 'Vault item already exists');
  return internalJson(result, 201);
}

export function deleteVaultItem(store: IdentityStore, id: string, url: URL): Response {
  const revParam = Number.parseInt(url.searchParams.get('revision') ?? '', 10);
  const count = store.storage.transactionSync(() => {
    const existing = store.db.all<VaultRow>('SELECT * FROM vault_items WHERE id = ?', id)[0];
    store.db.exec('DELETE FROM vault_items WHERE id = ?', id);
    if (existing) {
      const rev = Number.isFinite(revParam) && revParam > 0 ? revParam : (existing.revision ?? 1) + 1;
      store.db.exec(
        `INSERT INTO vault_tombstones (id, revision, deleted_at)
         VALUES (?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, deleted_at = excluded.deleted_at`,
        id,
        rev,
        nowIso(),
      );
    }
    return store.vaultCount();
  });
  return internalJson({ ok: true, count });
}
