import type { VaultBlobDTO, VaultItemDTO, VaultKdf, VaultKeyDTO } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { isUuid, nowIso } from '../../lib/ids';
import { sanitizeVaultBlob, sanitizeVaultKdf } from '../../lib/vault-validation';
import { validateCompleteIdSet } from './cipher-codec';
import type { NativeItemRow, VaultDb } from './context';

const LEGACY_MIGRATION_COMPLETE_META_KEY = 'legacy_migration_complete';

/**
 * Native vault key lifecycle, idempotent v0.1.0 legacy IdentityDO import (F2),
 * and atomic native KDF migration (F1 + F4).
 */
export class NativeVaultMigrations {
  private legacyCompleteCache: boolean | null = null;

  constructor(private readonly db: VaultDb) {}

  isLegacyMigrationComplete(): boolean {
    if (this.legacyCompleteCache !== null) return this.legacyCompleteCache;
    this.legacyCompleteCache = this.db.getMeta(LEGACY_MIGRATION_COMPLETE_META_KEY) === '1';
    return this.legacyCompleteCache;
  }

  isIdentityLegacyMigrated(identityId?: string | null): boolean {
    if (this.isLegacyMigrationComplete()) return true;
    if (!identityId || !isUuid(identityId)) return false;
    return Boolean(
      this.db.sql.one<{ identity_id: string }>(
        'SELECT identity_id FROM legacy_imports WHERE identity_id = ?',
        identityId,
      ),
    );
  }

  markLegacyMigrationComplete(): Response {
    this.db.setMeta(LEGACY_MIGRATION_COMPLETE_META_KEY, '1');
    this.legacyCompleteCache = true;
    return internalJson({ ok: true, legacyMigrationComplete: true });
  }

  resetLegacyMigrationStateResult(identityId?: unknown): { ok: boolean } {
    this.db.transaction(() => {
      this.db.deleteMeta(LEGACY_MIGRATION_COMPLETE_META_KEY);
      if (typeof identityId === 'string' && isUuid(identityId)) {
        this.db.sql.exec('DELETE FROM legacy_imports WHERE identity_id = ?', identityId);
      }
    });
    this.legacyCompleteCache = false;
    return { ok: true };
  }

  resetLegacyMigrationState(body?: { identityId?: string }): Response {
    return internalJson(this.resetLegacyMigrationStateResult(body?.identityId));
  }

  private readKeyRecord(): {
    accountId?: string;
    kdf: VaultKdf;
    check: VaultBlobDTO;
    createdAt: string;
  } | null {
    const kdfRaw = this.db.getMeta('native_kdf_json');
    const checkRaw = this.db.getMeta('native_check_json');
    if (!kdfRaw || !checkRaw) return null;
    try {
      const accountId = this.db.getMeta('native_account_id') ?? undefined;
      return {
        ...(accountId ? { accountId } : {}),
        kdf: JSON.parse(kdfRaw) as VaultKdf,
        check: JSON.parse(checkRaw) as VaultBlobDTO,
        createdAt: this.db.getMeta('native_key_created_at') ?? nowIso(),
      };
    } catch {
      return null;
    }
  }

  getNativeVaultKeyResult(): {
    ok: boolean;
    status?: 404;
    code?: string;
    error?: string;
    key?: VaultKeyDTO & { revision?: number };
  } {
    const rec = this.readKeyRecord();
    if (!rec) {
      return {
        ok: false,
        status: 404,
        code: 'vault_key_missing',
        error: 'Vault key has not been configured',
      };
    }
    return {
      ok: true,
      key: {
        ...rec,
        bridgeKey: this.db.getBridgeKey(),
        revision: this.db.canonicalRevision(),
      },
    };
  }

  getNativeVaultKey(): Response {
    const res = this.getNativeVaultKeyResult();
    if (!res.ok || !res.key) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'vault_key_missing',
        res.error ?? 'Vault key has not been configured',
      );
    }
    return internalJson(res.key);
  }

  setNativeVaultKey(body: {
    accountId?: string;
    kdf?: VaultKdf;
    check?: VaultBlobDTO;
    createdAt?: string;
    seedIfMissing?: boolean;
  }): Response {
    const existing = this.readKeyRecord();
    if (existing) {
      if (body.seedIfMissing) {
        if (!existing.accountId && typeof body.accountId === 'string' && body.accountId) {
          this.db.setMeta('native_account_id', body.accountId);
          existing.accountId = body.accountId;
        }
        return internalJson({
          ...existing,
          bridgeKey: this.db.getBridgeKey(),
          revision: this.db.canonicalRevision(),
        });
      }
      return internalError(409, 'vault_key_exists', 'The vault key is already configured');
    }
    const kdf = sanitizeVaultKdf(body.kdf);
    if (!kdf) {
      return internalError(400, 'invalid_kdf', 'Vault KDF parameters are invalid');
    }
    const check = sanitizeVaultBlob(body.check);
    if (!check) {
      return internalError(400, 'invalid_vault_key', 'Vault key check blob is invalid');
    }
    const createdAt = typeof body.createdAt === 'string' && body.createdAt ? body.createdAt : nowIso();
    const accountId = typeof body.accountId === 'string' && body.accountId ? body.accountId : undefined;
    this.db.transaction(() => {
      if (accountId) this.db.setMeta('native_account_id', accountId);
      this.db.setMeta('native_kdf_json', JSON.stringify(kdf));
      this.db.setMeta('native_check_json', JSON.stringify(check));
      this.db.setMeta('native_key_created_at', createdAt);
    });
    return internalJson(
      {
        ...(accountId ? { accountId } : {}),
        kdf,
        check,
        createdAt,
        bridgeKey: this.db.getBridgeKey(),
        revision: this.db.canonicalRevision(),
      },
      201,
    );
  }

  pendingLegacyImports(body: { identityIds?: string[]; unscoped?: boolean }): {
    pending: string[];
    legacyMigrationComplete: boolean;
  } {
    if (this.isLegacyMigrationComplete()) {
      return { pending: [], legacyMigrationComplete: true };
    }
    const ids = Array.isArray(body.identityIds)
      ? body.identityIds.filter((id): id is string => typeof id === 'string' && isUuid(id))
      : [];
    if (ids.length === 0) {
      if (body.unscoped) {
        this.db.setMeta(LEGACY_MIGRATION_COMPLETE_META_KEY, '1');
        this.legacyCompleteCache = true;
        return { pending: [], legacyMigrationComplete: true };
      }
      return { pending: [], legacyMigrationComplete: false };
    }
    const imported = new Set(
      this.db.sql.all<{ identity_id: string }>('SELECT identity_id FROM legacy_imports').map(
        (r) => r.identity_id,
      ),
    );
    const pending = ids.filter((id) => !imported.has(id));
    if (body.unscoped && pending.length === 0) {
      this.db.setMeta(LEGACY_MIGRATION_COMPLETE_META_KEY, '1');
      this.legacyCompleteCache = true;
      return { pending: [], legacyMigrationComplete: true };
    }
    return { pending, legacyMigrationComplete: false };
  }

  importLegacyVault(body: {
    identityId?: string;
    items?: VaultItemDTO[];
    tombstones?: Array<{ id: string; revision: number; deletedAt: string }>;
  }): Response {
    const identityId =
      typeof body.identityId === 'string' && isUuid(body.identityId) ? body.identityId : null;
    if (!identityId) return internalError(400, 'invalid_identity_id', 'Identity ID must be a UUID');

    const items = Array.isArray(body.items) ? body.items : [];
    const tombstones = Array.isArray(body.tombstones) ? body.tombstones : [];
    const now = nowIso();
    let importedItems = 0;
    let importedTombstones = 0;

    this.db.transaction(() => {
      const already = this.db.sql.one<{ identity_id: string }>(
        'SELECT identity_id FROM legacy_imports WHERE identity_id = ?',
        identityId,
      );
      if (already) return;

      for (const item of items) {
        if (!item || typeof item.id !== 'string' || !isUuid(item.id)) continue;
        if (item.kind !== 'password' && item.kind !== 'passkey') continue;
        const blob = sanitizeVaultBlob(item.blob);
        if (!blob) continue;
        const exists = this.db.sql.one<{ id: string }>(
          'SELECT id FROM native_vault_items WHERE id = ?',
          item.id,
        );
        if (exists) continue;
        const rev = this.db.bumpCanonicalRevision(now);
        const createdAt = typeof item.createdAt === 'string' && item.createdAt ? item.createdAt : now;
        const updatedAt = typeof item.updatedAt === 'string' && item.updatedAt ? item.updatedAt : createdAt;
        this.db.sql.exec(
          `INSERT INTO native_vault_items
            (id, identity_id, kind, blob_json, revision, native_stale, deleted_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
          item.id,
          identityId,
          item.kind,
          JSON.stringify(blob),
          rev,
          createdAt,
          updatedAt,
        );
        this.db.sql.exec('DELETE FROM native_vault_tombstones WHERE id = ?', item.id);
        importedItems += 1;
      }

      for (const tomb of tombstones) {
        if (!tomb || typeof tomb.id !== 'string' || !isUuid(tomb.id)) continue;
        const existsActive = this.db.sql.one<{ id: string }>(
          'SELECT id FROM native_vault_items WHERE id = ? AND deleted_at IS NULL',
          tomb.id,
        );
        if (existsActive) continue;
        const existsTomb = this.db.sql.one<{ id: string }>(
          'SELECT id FROM native_vault_tombstones WHERE id = ?',
          tomb.id,
        );
        if (existsTomb) continue;
        const rev = this.db.bumpCanonicalRevision(now);
        const deletedAt = typeof tomb.deletedAt === 'string' && tomb.deletedAt ? tomb.deletedAt : now;
        this.db.sql.exec(
          `INSERT INTO native_vault_tombstones (id, identity_id, revision, deleted_at)
           VALUES (?, ?, ?, ?)`,
          tomb.id,
          identityId,
          rev,
          deletedAt,
        );
        importedTombstones += 1;
      }

      this.db.sql.exec(
        'INSERT OR IGNORE INTO legacy_imports (identity_id, imported_at) VALUES (?, ?)',
        identityId,
        now,
      );
    });

    const count = this.db.activeNativeCountForIdentity(identityId);
    return internalJson({
      importedItems,
      importedTombstones,
      count,
      revision: this.db.canonicalRevision(),
    });
  }

  migrateNativeKdf(body: {
    kdf?: VaultKdf;
    check?: VaultBlobDTO;
    expectedRevision?: number;
    items?: Array<{ id: string; blob: VaultBlobDTO }>;
    bridgeKey?: VaultBlobDTO | null;
  }): Response {
    const kdf = sanitizeVaultKdf(body.kdf);
    if (!kdf) {
      return internalError(400, 'invalid_kdf', 'Target vault KDF parameters are invalid');
    }
    const validatedCheck = sanitizeVaultBlob(body.check);
    if (!validatedCheck) {
      return internalError(400, 'invalid_vault_key', 'Target vault key check blob is invalid');
    }
    const currentRev = this.db.canonicalRevision();
    if (typeof body.expectedRevision !== 'number' || body.expectedRevision !== currentRev) {
      return internalError(
        409,
        'revision_conflict',
        `Vault revision changed during KDF migration (current ${currentRev})`,
      );
    }
    const existing = this.db.sql.all<NativeItemRow>(
      'SELECT * FROM native_vault_items WHERE deleted_at IS NULL',
    );
    const itemCheck = validateCompleteIdSet({
      existingIds: new Set(existing.map((r) => r.id)),
      supplied: Array.isArray(body.items) ? body.items : [],
      getKey: (entry) => (entry && typeof entry.id === 'string' ? entry.id : null),
      parseEntry: (entry, id) => {
        const blob = sanitizeVaultBlob(entry.blob);
        return blob
          ? { ok: true, value: { id, blob } }
          : { ok: false, code: 'invalid_blob', error: 'Re-encrypted vault blob is invalid' };
      },
      entityLabel: 'vault item',
      incompleteMessage: 'KDF migration must include every existing vault item atomically',
      incompleteUniqueMessage: 'KDF migration must include every unique vault item atomically',
      invalidCode: 'invalid_migration_item',
      invalidMessage: 'Unknown or missing vault item ID',
    });
    if (!itemCheck.ok) return itemCheck.response;
    const validated = itemCheck.items;
    let validatedBridge: VaultBlobDTO | null | undefined;
    if (body.bridgeKey !== undefined) {
      if (body.bridgeKey === null) validatedBridge = null;
      else {
        const b = sanitizeVaultBlob(body.bridgeKey);
        if (!b) return internalError(400, 'invalid_bridge_key', 'Re-encrypted bridge key is invalid');
        validatedBridge = b;
      }
    } else if (this.db.getBridgeKey()) {
      return internalError(
        400,
        'bridge_key_migration_required',
        'Re-encrypted bridgeKey (or null to clear) must be supplied during KDF migration',
      );
    }

    const now = nowIso();
    const createdAt = this.db.getMeta('native_key_created_at') ?? now;
    let rev = 0;
    this.db.transaction(() => {
      rev = this.db.bumpCanonicalRevision(now);
      for (const entry of validated) {
        this.db.sql.exec(
          'UPDATE native_vault_items SET blob_json = ?, revision = ?, updated_at = ? WHERE id = ?',
          JSON.stringify(entry.blob),
          rev,
          now,
          entry.id,
        );
      }
      // Mark soft-deleted items as stale so if restored from mobile sync later they re-encrypt under the new key.
      this.db.sql.exec(
        'UPDATE native_vault_items SET native_stale = 1, revision = ? WHERE deleted_at IS NOT NULL',
        rev,
      );
      if (validatedBridge !== undefined) {
        if (validatedBridge === null) this.db.deleteMeta('bridge_key_json');
        else this.db.setMeta('bridge_key_json', JSON.stringify(validatedBridge));
      }
      this.db.setMeta('native_kdf_json', JSON.stringify(kdf));
      this.db.setMeta('native_check_json', JSON.stringify(validatedCheck));
      this.db.setMeta('native_key_created_at', createdAt);
    });
    return internalJson({
      ok: true,
      revision: rev,
      migratedCount: validated.length,
      vaultKey: {
        kdf,
        check: validatedCheck,
        createdAt,
        bridgeKey: this.db.getBridgeKey(),
      },
    });
  }
}
