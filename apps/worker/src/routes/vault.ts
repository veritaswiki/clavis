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
import { DOError, doJson } from '../lib/do';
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
  const res = await doJson<{ ok: boolean; hasBridgeKey: boolean }>(
    getVaultStub(c.env),
    '/bridge-key',
    {
      method: 'PUT',
      body: JSON.stringify(body),
    },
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
  await ensureLegacyVaultMigrated(c.env);
  // Single authoritative transaction inside VaultDO commits re-encrypted items, bridgeKey,
  // KDF descriptor, and check blob atomically (F1).
  const migrated = await doJson<{
    ok: boolean;
    revision: number;
    migratedCount: number;
    vaultKey: VaultKeyDTO;
  }>(getVaultStub(c.env), '/native/migrate-kdf', {
    method: 'POST',
    body: JSON.stringify({
      kdf: body.kdf,
      check: body.check,
      expectedRevision: body.expectedRevision,
      items: body.items,
      bridgeKey: body.bridgeKey,
    }),
  });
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
  await ensureLegacyVaultMigrated(c.env, identityId ?? undefined);
  const path = identityId
    ? `/native/items?identityId=${encodeURIComponent(identityId)}`
    : '/native/items';
  const result = await doJson<{ items: VaultItemDTO[]; revision: number }>(
    getVaultStub(c.env),
    path,
  );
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
  await ensureLegacyVaultMigrated(c.env, identityId ?? undefined);
  const since = c.req.query('since') ?? '0';
  const qs = new URLSearchParams({ since });
  if (identityId) qs.set('identityId', identityId);
  if (c.req.query('includePending') === '1') qs.set('includePending', '1');
  const delta = await doJson<VaultSyncDeltaDTO>(
    getVaultStub(c.env),
    `/native/delta?${qs.toString()}`,
  );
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
  await ensureLegacyVaultMigrated(c.env, identity.id);
  const result = await doJson<{
    item: VaultItemDTO;
    count: number;
    revision: number;
    bwSynced: boolean;
  }>(getVaultStub(c.env), '/native/items', {
    method: 'POST',
    body: JSON.stringify({
      id: body.id,
      identityId: identity.id,
      kind: body.kind,
      blob: body.blob,
      syncCipher: body.syncCipher ?? null,
      reconcileFromCipher: body.reconcileFromCipher ?? false,
      baseRevision: body.baseRevision,
    }),
  });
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
  await ensureLegacyVaultMigrated(c.env, identity.id);
  const ifMatchRev = parseIfMatchRevision(c.req.header('if-match'));
  const baseRevision = body.baseRevision ?? ifMatchRev ?? undefined;
  const result = await doJson<{
    item: VaultItemDTO;
    count: number;
    revision: number;
    bwSynced: boolean;
  }>(getVaultStub(c.env), `/native/items/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify({
      identityId: identity.id,
      kind: body.kind,
      blob: body.blob,
      baseRevision,
      syncCipher: body.syncCipher ?? null,
      reconcileOnly: body.reconcileOnly ?? false,
    }),
  });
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
  await ensureLegacyVaultMigrated(c.env, identity.id);
  const baseRevParam = c.req.query('baseRevision');
  const ifMatchRev = parseIfMatchRevision(c.req.header('if-match'));
  const qs = new URLSearchParams({ identityId: identity.id });
  if (baseRevParam) {
    qs.set('baseRevision', baseRevParam);
  } else if (ifMatchRev !== null) {
    qs.set('baseRevision', String(ifMatchRev));
  }
  const result = await doJson<{
    ok: boolean;
    count: number;
    revision: number;
    bwSynced: boolean;
    removedR2Keys?: string[];
  }>(getVaultStub(c.env), `/native/items/${encodeURIComponent(id)}?${qs.toString()}`, {
    method: 'DELETE',
  });
  for (const r2Key of result.removedR2Keys ?? []) {
    await c.env.MAIL_BUCKET.delete(r2Key).catch(() => undefined);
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
    const key = await doJson<VaultKeyDTO>(getVaultStub(env), '/native/key');
    if (key.accountId) return key;
    const accountState = await doJson<{ ownerId?: string | null }>(
      getAccountStub(env),
      '/state',
    ).catch(() => ({ ownerId: null }));
    if (accountState.ownerId) {
      await doJson(getVaultStub(env), '/native/key', {
        method: 'POST',
        body: JSON.stringify({
          accountId: accountState.ownerId,
          kdf: key.kdf,
          check: key.check,
          createdAt: key.createdAt,
          seedIfMissing: true,
        }),
      }).catch(() => undefined);
      return { ...key, accountId: accountState.ownerId };
    }
    return key;
  } catch (error) {
    if (!(error instanceof DOError) || error.status !== 404) throw error;
  }

  // Legacy v0.1.0 fallback: seed VaultDO from AccountDO /vault-key once, idempotently.
  let legacy: VaultKeyDTO;
  try {
    legacy = await doJson<VaultKeyDTO>(getAccountStub(env), '/vault-key');
  } catch (error) {
    if (error instanceof DOError && error.status === 404) {
      throw new ApiError(404, 'vault_key_missing', 'The vault has not been initialized');
    }
    throw error;
  }
  const seeded = await doJson<VaultKeyDTO>(getVaultStub(env), '/native/key', {
    method: 'POST',
    body: JSON.stringify({
      accountId: legacy.accountId,
      kdf: legacy.kdf,
      check: legacy.check,
      createdAt: legacy.createdAt,
      seedIfMissing: true,
    }),
  });
  return {
    ...seeded,
    accountId: seeded.accountId ?? legacy.accountId,
  };
}

async function ensureLegacyVaultMigrated(env: Env, identityId?: string): Promise<void> {
  let targetIds: string[];
  if (identityId) {
    targetIds = [identityId];
  } else {
    const identities = await doJson<IdentityDTO[]>(getAccountStub(env), '/identities');
    targetIds = identities.map((i) => i.id);
  }
  if (targetIds.length === 0) return;

  const { pending } = await doJson<{ pending: string[] }>(
    getVaultStub(env),
    '/native/legacy-pending',
    {
      method: 'POST',
      body: JSON.stringify({ identityIds: targetIds }),
    },
  );
  if (pending.length === 0) return;

  for (const id of pending) {
    // Do NOT swallow transient IdentityDO errors here, or we could falsely mark
    // an unreachable legacy identity as imported with 0 items (F2 crash-safety).
    const exported = await doJson<{
      identityId: string | null;
      items: VaultItemDTO[];
      tombstones: Array<{ id: string; revision: number; deletedAt: string }>;
    }>(getIdentityStub(env, id), '/vault/export');
    const imported = await doJson<{
      importedItems: number;
      importedTombstones: number;
      count: number;
      revision: number;
    }>(getVaultStub(env), '/native/import-legacy', {
      method: 'POST',
      body: JSON.stringify({
        identityId: id,
        items: exported.items,
        tombstones: exported.tombstones,
      }),
    });
    if (imported.importedItems > 0 || imported.importedTombstones > 0) {
      await syncIdentityVaultCount(env, id, imported.count);
    }
  }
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
