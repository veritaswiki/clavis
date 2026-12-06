import { Hono, type Context } from 'hono';
import { z } from 'zod';
import type {
  IdentityDTO,
  VaultItemDTO,
  VaultKeyDTO,
  VaultSyncDeltaDTO,
} from '@clavis/shared';
import type { AppEnv, Env } from '../env';
import {
  getAccountStub,
  getIdentityStub,
  getVaultStub,
  requestIp,
  requireIdentity,
} from '../lib/account';
import { DOError, doRpc, doRpcJson } from '../lib/do';
import { broadcastRealtime, recordAudit, syncIdentityVaultCount } from '../lib/effects';
import { ApiError } from '../lib/http';
import { isUuid } from '../lib/ids';
import { parseJson } from '../lib/validate';
import {
  VaultBlobSchema,
  VaultKdfSchema,
  assertValidVaultKdf,
  parseIfMatchRevision,
} from '../lib/vault-validation';
import { requireAuth, requireWeb } from '../middleware';

const vault = new Hono<AppEnv>();

const CreateSchema = z.object({
  identityId: z.string().uuid(),
  id: z.string().uuid(),
  kind: z.enum(['password', 'passkey']),
  blob: VaultBlobSchema,
  /** Optional client-encrypted mobile sync cipher committed atomically in VaultDO. */
  syncCipher: z.record(z.string(), z.unknown()).optional().nullable(),
  /** True when adopting an existing phone-created mobile cipher into a native vault item. */
  reconcileFromCipher: z.boolean().optional(),
  baseRevision: z.number().int().min(1).optional(),
});

const UpdateSchema = z.object({
  identityId: z.string().uuid(),
  kind: z.enum(['password', 'passkey']).optional(),
  blob: VaultBlobSchema,
  baseRevision: z.number().int().min(1).optional(),
  syncCipher: z.record(z.string(), z.unknown()).optional().nullable(),
  /** True when reconciling a phone-edited cipher back into native ciphertext without overwriting the cipher. */
  reconcileOnly: z.boolean().optional(),
});

const BridgeKeySchema = z.object({
  bridgeKey: VaultBlobSchema.nullable(),
});

const MigrateKdfSchema = z.object({
  kdf: VaultKdfSchema,
  check: VaultBlobSchema,
  expectedRevision: z.number().int().min(0),
  items: z.array(
    z.object({
      id: z.string().uuid(),
      blob: VaultBlobSchema,
    }),
  ),
  bridgeKey: VaultBlobSchema.nullable().optional(),
});

vault.use('*', requireAuth);

vault.get('/key', async (c) => {
  const key = await ensureNativeVaultKey(c.env);
  return c.json(key);
});

vault.put('/bridge-key', requireWeb, async (c) => {
  const body = await parseJson(c, BridgeKeySchema);
  const res = await doRpcJson<{ ok: boolean; hasBridgeKey: boolean }>('vault.setBridgeKey', () =>
    getVaultStub(c.env).setBridgeKeyRpc(JSON.stringify(body)),
  );
  await recordAudit(c.env, {
    event: 'vault.bridge_updated',
    detail: { hasBridgeKey: res.hasBridgeKey },
    ip: requestIp(c),
  });
  return c.json(res);
});

vault.post('/migrate-kdf', requireWeb, async (c) => {
  const body = await parseJson(c, MigrateKdfSchema);
  assertValidVaultKdf(body.kdf);
  const existingKey = await ensureNativeVaultKey(c.env);
  // Single authoritative transaction inside VaultDO commits re-encrypted items, bridgeKey,
  // KDF descriptor, and check blob atomically (F1).
  const migrated = await withLegacyMigrationRetry(c.env, undefined, () =>
    doRpcJson<{
      ok: boolean;
      revision: number;
      migratedCount: number;
      vaultKey: VaultKeyDTO;
    }>('vault.migrateNativeKdf', () =>
      getVaultStub(c.env).migrateNativeKdfRpc(
        JSON.stringify({
          kdf: body.kdf,
          check: body.check,
          expectedRevision: body.expectedRevision,
          items: body.items,
          bridgeKey: body.bridgeKey,
          requireLegacyMigrated: true,
        }),
      ),
    ),
  );
  await broadcastVaultChange(c.env, migrated.revision, undefined, false);
  await recordAudit(c.env, {
    event: 'vault.kdf_migrated',
    detail: { kdf: body.kdf.name, migratedCount: migrated.migratedCount },
    ip: requestIp(c),
  });
  return c.json({
    ok: migrated.ok,
    revision: migrated.revision,
    migratedCount: migrated.migratedCount,
    vaultKey: {
      ...migrated.vaultKey,
      accountId: existingKey.accountId,
    } satisfies VaultKeyDTO,
  });
});

vault.get('/', async (c) => {
  const identityId = c.req.query('identityId');
  if (identityId) {
    await requireIdentity(c, identityId);
  }
  let raw = await doRpcJson<{ items: VaultItemDTO[]; revision: number; legacyMigrated?: boolean }>(
    'vault.listNativeItems',
    () => getVaultStub(c.env).listNativeItemsRpc(identityId ?? null),
  );
  if (raw.legacyMigrated !== true) {
    await ensureLegacyVaultMigrated(c.env, identityId ?? undefined);
    raw = await doRpcJson<{ items: VaultItemDTO[]; revision: number; legacyMigrated?: boolean }>(
      'vault.listNativeItems',
      () => getVaultStub(c.env).listNativeItemsRpc(identityId ?? null),
    );
  }
  const result = { items: raw.items, revision: raw.revision };
  const scopeTag = identityId ?? 'all';
  const etag = `W/"vault-${scopeTag}-${result.revision}-${result.items.length}"`;
  if (c.req.header('if-none-match') === etag) {
    return c.body(null, 304, { ETag: etag, 'Cache-Control': 'private, no-cache' });
  }
  c.header('ETag', etag);
  c.header('Cache-Control', 'private, no-cache');
  return c.json(result);
});

vault.get('/delta', async (c) => {
  const identityId = c.req.query('identityId');
  if (identityId) {
    await requireIdentity(c, identityId);
  }
  const since = c.req.query('since') ?? '0';
  const qs = new URLSearchParams({ since });
  if (identityId) qs.set('identityId', identityId);
  if (c.req.query('includePending') === '1') qs.set('includePending', '1');
  const queryString = qs.toString();
  let raw = await doRpcJson<VaultSyncDeltaDTO & { legacyMigrated?: boolean }>(
    'vault.deltaNativeItems',
    () => getVaultStub(c.env).deltaNativeItemsRpc(queryString),
  );
  if (raw.legacyMigrated !== true) {
    await ensureLegacyVaultMigrated(c.env, identityId ?? undefined);
    raw = await doRpcJson<VaultSyncDeltaDTO & { legacyMigrated?: boolean }>(
      'vault.deltaNativeItems',
      () => getVaultStub(c.env).deltaNativeItemsRpc(queryString),
    );
  }
  const { legacyMigrated: _legacyMigrated, ...delta } = raw;
  const scopeTag = identityId ?? 'all';
  const etag = `W/"vault-delta-${scopeTag}-${delta.revision}"`;
  if (
    c.req.header('if-none-match') === etag &&
    delta.items.length === 0 &&
    delta.deletedIds.length === 0 &&
    (!delta.pendingSyncCiphers || delta.pendingSyncCiphers.length === 0)
  ) {
    return c.body(null, 304, { ETag: etag, 'Cache-Control': 'private, no-cache' });
  }
  c.header('ETag', etag);
  c.header('Cache-Control', 'private, no-cache');
  return c.json(delta);
});

vault.post('/', async (c) => {
  const body = await parseJson(c, CreateSchema);
  const identity = await requireIdentity(c, body.identityId);
  const result = await withLegacyMigrationRetry(c.env, identity.id, () =>
    doRpcJson<{
      item: VaultItemDTO;
      count: number;
      revision: number;
      bwSynced: boolean;
    }>('vault.createNativeItem', () =>
      getVaultStub(c.env).createNativeItemRpc(
        JSON.stringify({
          id: body.id,
          identityId: identity.id,
          kind: body.kind,
          blob: body.blob,
          syncCipher: body.syncCipher ?? null,
          reconcileFromCipher: body.reconcileFromCipher ?? false,
          baseRevision: body.baseRevision,
          requireLegacyMigrated: true,
        }),
      ),
    ),
  );
  await syncIdentityVaultCount(c.env, identity.id, result.count);
  await broadcastVaultChange(c.env, result.revision, body.id, result.bwSynced);
  await recordAudit(c.env, {
    event: 'vault.item_created',
    detail: { identityId: identity.id, itemId: body.id, kind: body.kind, bwSynced: result.bwSynced },
    ip: requestIp(c),
  });
  return c.json({ item: result.item, count: result.count }, 201);
});

async function handleUpdateItem(c: Context<AppEnv, '/:id'>) {
  const id = c.req.param('id');
  if (!isUuid(id)) throw new ApiError(400, 'invalid_item_id', 'Vault item id must be a UUID');
  const body = await parseJson(c, UpdateSchema);
  const identity = await requireIdentity(c, body.identityId);
  const ifMatchRev = parseIfMatchRevision(c.req.header('if-match'));
  const baseRevision = body.baseRevision ?? ifMatchRev ?? undefined;
  const result = await withLegacyMigrationRetry(c.env, identity.id, () =>
    doRpcJson<{
      item: VaultItemDTO;
      count: number;
      revision: number;
      bwSynced: boolean;
    }>('vault.updateNativeItem', () =>
      getVaultStub(c.env).updateNativeItemRpc(
        id,
        JSON.stringify({
          identityId: identity.id,
          kind: body.kind,
          blob: body.blob,
          baseRevision,
          syncCipher: body.syncCipher ?? null,
          reconcileOnly: body.reconcileOnly ?? false,
          requireLegacyMigrated: true,
        }),
      ),
    ),
  );
  await syncIdentityVaultCount(c.env, identity.id, result.count);
  if (!body.reconcileOnly) {
    await broadcastVaultChange(c.env, result.revision, id, result.bwSynced);
  }
  await recordAudit(c.env, {
    event: 'vault.item_updated',
    detail: { identityId: identity.id, itemId: id, bwSynced: result.bwSynced },
    ip: requestIp(c),
  });
  return c.json({ item: result.item, count: result.count });
}

vault.patch('/:id', handleUpdateItem);
vault.put('/:id', handleUpdateItem);

vault.delete('/:id', async (c) => {
  const id = c.req.param('id');
  if (!isUuid(id)) throw new ApiError(400, 'invalid_item_id', 'Vault item id must be a UUID');
  const identityId = c.req.query('identityId');
  if (!identityId) {
    throw new ApiError(400, 'identity_required', 'identityId query parameter is required');
  }
  const identity = await requireIdentity(c, identityId);
  const baseRevParam = c.req.query('baseRevision');
  const ifMatchRev = parseIfMatchRevision(c.req.header('if-match'));
  const qs = new URLSearchParams({ identityId: identity.id, requireLegacyMigrated: '1' });
  if (baseRevParam) {
    qs.set('baseRevision', baseRevParam);
  } else if (ifMatchRev !== null) {
    qs.set('baseRevision', String(ifMatchRev));
  }
  const result = await withLegacyMigrationRetry(c.env, identity.id, () =>
    doRpcJson<{
      ok: boolean;
      count: number;
      revision: number;
      bwSynced: boolean;
      removedR2Keys?: string[];
    }>('vault.deleteNativeItem', () =>
      getVaultStub(c.env).deleteNativeItemRpc(id, qs.toString()),
    ),
  );
  if (c.env.MAIL_BUCKET) {
    for (const r2Key of result.removedR2Keys ?? []) {
      await c.env.MAIL_BUCKET.delete(r2Key).catch(() => undefined);
    }
  }
  await syncIdentityVaultCount(c.env, identity.id, result.count);
  await broadcastVaultChange(c.env, result.revision, id, result.bwSynced);
  await recordAudit(c.env, {
    event: 'vault.item_deleted',
    detail: { identityId: identity.id, itemId: id, bwSynced: result.bwSynced },
    ip: requestIp(c),
  });
  return c.json({ ok: result.ok, count: result.count });
});

async function ensureNativeVaultKey(env: Env): Promise<VaultKeyDTO> {
  try {
    const key = await doRpcJson<VaultKeyDTO>('vault.getNativeVaultKey', () =>
      getVaultStub(env).getNativeVaultKeyRpc(),
    );
    if (key.accountId) return key;
    const accountState = await doRpc('account.getAccountState', () =>
      getAccountStub(env).getAccountStateRpc(),
    ).catch(() => ({ ownerId: null }));
    if (accountState.ownerId) {
      const ownerId = accountState.ownerId;
      await doRpcJson('vault.setNativeVaultKey', () =>
        getVaultStub(env).setNativeVaultKeyRpc(
          JSON.stringify({
            accountId: ownerId,
            kdf: key.kdf,
            check: key.check,
            createdAt: key.createdAt,
            seedIfMissing: true,
          }),
        ),
      ).catch(() => undefined);
      return { ...key, accountId: accountState.ownerId };
    }
    return key;
  } catch (error) {
    if (!(error instanceof DOError) || error.status !== 404) throw error;
  }

  // Legacy v0.1.0 fallback: seed VaultDO from AccountDO /vault-key once, idempotently.
  let legacy: VaultKeyDTO;
  try {
    legacy = await doRpcJson<VaultKeyDTO>('account.getVaultKey', () => getAccountStub(env).getVaultKeyRpc());
  } catch (error) {
    if (error instanceof DOError && error.status === 404) {
      throw new ApiError(404, 'vault_key_missing', 'The vault has not been initialized');
    }
    throw error;
  }
  const seeded = await doRpcJson<VaultKeyDTO>('vault.setNativeVaultKey', () =>
    getVaultStub(env).setNativeVaultKeyRpc(
      JSON.stringify({
        accountId: legacy.accountId,
        kdf: legacy.kdf,
        check: legacy.check,
        createdAt: legacy.createdAt,
        seedIfMissing: true,
      }),
    ),
  );
  return {
    ...seeded,
    accountId: seeded.accountId ?? legacy.accountId,
  };
}

async function withLegacyMigrationRetry<T>(
  env: Env,
  identityId: string | undefined,
  action: () => Promise<T>,
): Promise<T> {
  try {
    return await action();
  } catch (error) {
    if (error instanceof DOError && error.code === 'legacy_migration_required') {
      await ensureLegacyVaultMigrated(env, identityId);
      return action();
    }
    throw error;
  }
}

async function ensureLegacyVaultMigrated(env: Env, identityId?: string): Promise<number> {
  const unscoped = !identityId;
  let targetIds: string[];
  if (identityId) {
    targetIds = [identityId];
  } else {
    const identities = await doRpc('account.listIdentities', () => getAccountStub(env).listIdentitiesRpc());
    targetIds = identities.map((i) => i.id);
  }

  const vaultStub = getVaultStub(env);
  if (targetIds.length === 0) {
    if (unscoped) {
      await doRpcJson('vault.markLegacyMigrationComplete', () => vaultStub.markLegacyMigrationCompleteRpc());
    }
    return 0;
  }

  const { pending, legacyMigrationComplete } = await doRpcJson<{
    pending: string[];
    legacyMigrationComplete?: boolean;
  }>('vault.pendingLegacyImports', () =>
    vaultStub.pendingLegacyImportsRpc(JSON.stringify({ identityIds: targetIds, unscoped })),
  );
  if (pending.length === 0 || legacyMigrationComplete) return 0;

  let importedTotal = 0;
  for (const id of pending) {
    // Do NOT swallow transient IdentityDO errors here, or we could falsely mark
    // an unreachable legacy identity as imported with 0 items (F2 crash-safety).
    const exported = await doRpcJson<{
      identityId: string | null;
      items: VaultItemDTO[];
      tombstones: Array<{ id: string; revision: number; deletedAt: string }>;
    }>('identity.exportLegacyVault', () =>
      getIdentityStub(env, id).exportLegacyVaultRpc(),
    );
    const imported = await doRpcJson<{
      importedItems: number;
      importedTombstones: number;
      count: number;
      revision: number;
    }>('vault.importLegacyVault', () =>
      vaultStub.importLegacyVaultRpc(
        JSON.stringify({
          identityId: id,
          items: exported.items,
          tombstones: exported.tombstones,
        }),
      ),
    );
    const deltaCount = imported.importedItems + imported.importedTombstones;
    importedTotal += deltaCount;
    if (deltaCount > 0) {
      await syncIdentityVaultCount(env, id, imported.count);
    }
  }

  if (unscoped) {
    await doRpcJson('vault.markLegacyMigrationComplete', () => vaultStub.markLegacyMigrationCompleteRpc());
  }
  return importedTotal;
}

async function broadcastVaultChange(
  env: Env,
  revision: number,
  itemId: string | undefined,
  bwSynced: boolean,
): Promise<void> {
  await broadcastRealtime(env, { type: 'vault.changed', revision, scope: 'clavis', itemId });
  if (bwSynced) {
    await broadcastRealtime(env, { type: 'vault.changed', revision, scope: 'bitwarden', itemId });
  }
}

export default vault;
